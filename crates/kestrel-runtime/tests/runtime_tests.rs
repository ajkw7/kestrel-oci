use kestrel_cgroups::{DeviceAccess, DeviceKind, DeviceRule, ResourceLimits};
use kestrel_oci::{ContainerConfig, Platform, StoredImageMetadata};
use kestrel_runtime::{
    oci_cpu_shares_to_weight, parse_signal, ContainerCreateConfig, ContainerRuntime,
    ContainerStatus, ContainerStdio, CreateFromBundleOpts, ExecSpec, NamespaceType, OciSpec,
    Rlimit, RuntimeError, SecurityConfig, SimulatedContainerRuntime,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn sample_image(layer_dir: PathBuf) -> StoredImageMetadata {
    StoredImageMetadata {
        reference: "localhost:5000/demo/app:v1".to_string(),
        manifest_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
            .to_string(),
        config_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000002"
            .to_string(),
        layer_digests: vec![
            "sha256:0000000000000000000000000000000000000000000000000000000000000003".to_string(),
        ],
        lower_dirs: vec![layer_dir],
        total_size_bytes: 128,
        config: ContainerConfig {
            entrypoint: Some(vec!["/bin/app".to_string()]),
            cmd: Some(vec!["--serve".to_string()]),
            env: Some(vec!["MODE=prod".to_string()]),
            working_dir: Some("/app".to_string()),
            ..ContainerConfig::default()
        },
        platform: Platform::default(),
        pulled_at: "2026-12-19T00:00:00Z".to_string(),
    }
}

#[test]
fn builds_oci_spec_with_rootless_mappings() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ContainerCreateConfig {
        id: "web-01".to_string(),
        image: sample_image(PathBuf::from("/layers/l1")),
        command: None,
        args: Some(vec!["--port=9090".to_string()]),
        env: vec!["MODE=staging".to_string(), "PORT=9090".to_string()],
        cwd: None,
        hostname: Some("web-host".to_string()),
        resources: ResourceLimits::from_k8s_spec(Some("500m"), Some("128Mi"), Some(32))?,
        device_rules: Vec::new(),
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts: Vec::new(),
        readonly_rootfs: true,
        rootless: true,
        annotations: BTreeMap::new(),
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    };

    let spec = OciSpec::from_image_and_config(&cfg, PathBuf::from("/tmp/merged"))?;
    assert_eq!(spec.oci_version, "1.0.2");
    assert_eq!(spec.hostname, "web-host");
    assert_eq!(spec.process.args, vec!["/bin/app", "--port=9090"]);
    assert_eq!(spec.process.cwd, "/app");
    assert!(spec.process.env.contains(&"MODE=staging".to_string()));
    assert!(!spec.process.env.contains(&"MODE=prod".to_string()));
    assert!(spec.root.readonly);
    assert!(spec
        .linux
        .namespaces
        .iter()
        .any(|n| n.ns_type == NamespaceType::User));
    assert_eq!(spec.linux.uid_mappings.len(), 1);
    assert_eq!(spec.linux.gid_mappings.len(), 1);
    Ok(())
}

#[test]
fn simulated_runtime_full_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let layer = tmp.path().join("layer0");
    fs::create_dir_all(layer.join("app"))?;
    fs::write(layer.join("app/hello.txt"), "hello-kestrel")?;

    let rt = SimulatedContainerRuntime::open(tmp.path().join("state"))?;
    let mut annotations = BTreeMap::new();
    annotations.insert("kestrel.io/workload".to_string(), "default/api".to_string());

    let state = rt.run_container(ContainerCreateConfig {
        id: "api-0".to_string(),
        image: sample_image(layer),
        command: None,
        args: None,
        env: vec!["FOO=bar".to_string()],
        cwd: None,
        hostname: Some("api-0".to_string()),
        resources: ResourceLimits::from_k8s_spec(Some("250m"), Some("64Mi"), Some(16))?,
        device_rules: Vec::new(),
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts: Vec::new(),
        readonly_rootfs: false,
        rootless: false,
        annotations,
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    })?;

    assert_eq!(state.status, ContainerStatus::Running);
    assert!(state.pid.is_some());

    // OverlayFS merged rootfs contains image layer file.
    let merged = state
        .overlay_merged
        .as_ref()
        .ok_or("missing overlay_merged")?;
    assert_eq!(
        fs::read_to_string(merged.join("app/hello.txt"))?,
        "hello-kestrel"
    );

    // Cgroups v2 limit files were created.
    let cg = state.cgroup_path.as_ref().ok_or("missing cgroup_path")?;
    assert_eq!(fs::read_to_string(cg.join("cpu.max"))?, "25000 100000\n");
    assert_eq!(
        fs::read_to_string(cg.join("memory.max"))?,
        format!("{}\n", 64 * 1024 * 1024)
    );
    assert_eq!(fs::read_to_string(cg.join("pids.max"))?, "16\n");

    let stats = rt.container_stats("api-0")?;
    assert_eq!(stats.pids_current, 1);

    let logs = rt.container_logs("api-0")?;
    assert!(logs.contains("started container=api-0"));

    // Filter by annotation.
    let owned = rt
        .state_store()
        .list_by_annotation("kestrel.io/workload", "default/api")?;
    assert_eq!(owned.len(), 1);

    // Stop & delete cleans up cgroup & overlay directories.
    let stopped = rt.stop_container("api-0", 5)?;
    assert_eq!(stopped.status, ContainerStatus::Stopped);

    rt.delete_container("api-0", false)?;
    assert!(!cg.exists());
    assert!(!merged.exists());
    assert!(rt.list_containers(true)?.is_empty());
    Ok(())
}

/// Container managers leave the field out where nobody asked, and also for `false`.
#[test]
fn only_an_explicit_no_turns_no_new_privileges_off() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    for (setting, expected) in [
        ("", true),
        (r#", "noNewPrivileges": null"#, true),
        (r#", "noNewPrivileges": true"#, true),
        (r#", "noNewPrivileges": false"#, false),
    ] {
        let process = format!(r#"{{ "args": ["true"]{setting} }}"#);
        let raw = format!(r#"{{ "process": {process}, "root": {{ "path": "rootfs" }} }}"#);
        let spec = OciSpec::from_oci_json(&raw)?;
        assert_eq!(spec.process.no_new_privileges, expected, "{setting}");
        // What Kestrel writes itself says the same.
        let again = OciSpec::from_oci_json(&serde_json::to_string(&spec)?)?;
        assert_eq!(again.process.no_new_privileges, expected, "{setting}");

        // On request, silence means no.
        fs::write(tmp.path().join("config.json"), &raw)?;
        for (allowed, strict) in [(false, expected), (true, setting.ends_with("true"))] {
            let spec = OciSpec::load_from_bundle_with(tmp.path(), allowed)?;
            assert_eq!(
                spec.process.no_new_privileges, strict,
                "{allowed} {setting}"
            );
        }

        // A command cannot turn it off, only on.
        let file = tmp.path().join("process.json");
        fs::write(&file, &process)?;
        let exec = kestrel_runtime::load_process_json(&file)?;
        assert_eq!(exec.no_new_privileges, setting.ends_with("true"));
    }
    Ok(())
}

#[test]
fn parses_containerd_style_oci_config_json() -> Result<(), Box<dyn std::error::Error>> {
    let raw = r#"{
        "ociVersion": "1.0.2",
        "hostname": "pod-sandbox-1",
        "process": {
            "terminal": true,
            "user": { "uid": 1000, "gid": 1000 },
            "args": ["/bin/sh", "-c", "echo hi"],
            "env": ["PATH=/bin:/usr/bin"],
            "cwd": "/work",
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": ["CAP_NET_BIND_SERVICE"],
                "effective": ["CAP_NET_BIND_SERVICE"],
                "permitted": ["CAP_NET_BIND_SERVICE"]
            }
        },
        "root": { "path": "rootfs", "readonly": true },
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec"] }
        ],
        "linux": {
            "cgroupsPath": "kubepods-burstable-pod1.slice:cri-containerd:ctr1",
            "resources": {
                "cpu": { "shares": 1024, "quota": 50000, "period": 100000 },
                "memory": { "limit": 268435456, "swap": 268435456 },
                "pids": { "limit": 128 }
            },
            "namespaces": [
                { "type": "pid" },
                { "type": "network", "path": "/proc/1234/ns/net" },
                { "type": "ipc", "path": "/proc/1234/ns/ipc" }
            ],
            "maskedPaths": ["/proc/kcore"],
            "readonlyPaths": ["/proc/sys"]
        },
        "annotations": {
            "io.kubernetes.cri.sandbox-id": "sb-1",
            "io.kubernetes.cri.image-name": "docker.io/library/alpine:3.20"
        }
    }"#;

    let spec = OciSpec::from_oci_json(raw)?;
    assert_eq!(spec.hostname, "pod-sandbox-1");
    assert!(spec.process.terminal);
    assert_eq!(spec.process.uid, 1000);
    assert_eq!(spec.process.gid, 1000);
    assert_eq!(spec.process.cwd, "/work");
    assert!(spec.root.readonly);
    assert_eq!(spec.linux.resources.cpu_quota_us, Some(50_000));
    assert_eq!(spec.linux.resources.cpu_period_us, 100_000);
    assert_eq!(
        spec.linux.resources.cpu_weight,
        Some(oci_cpu_shares_to_weight(1024))
    );
    assert_eq!(spec.linux.resources.memory_max_bytes, Some(268_435_456));
    assert_eq!(spec.linux.resources.pids_max, Some(128));
    assert_eq!(
        spec.linux.namespaces[1].path.as_deref(),
        Some("/proc/1234/ns/net")
    );
    assert_eq!(spec.linux.masked_paths, vec!["/proc/kcore"]);
    assert_eq!(spec.linux.readonly_paths, vec!["/proc/sys"]);
    Ok(())
}

#[test]
fn split_bundle_create_start_exec_kill_delete_preserves_rootfs(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let bundle = tmp.path().join("bundle");
    let rootfs = bundle.join("rootfs");
    fs::create_dir_all(&rootfs)?;
    fs::write(rootfs.join("marker.txt"), "keep-me")?;

    let config_json = r#"{
        "ociVersion": "1.0.2",
        "process": {
            "args": ["/bin/sleep", "3600"],
            "cwd": "/"
        },
        "root": { "path": "rootfs", "readonly": false },
        "linux": {
            "cgroupsPath": "/kubepods/burstable/pod1/ctr1",
            "resources": {
                "memory": { "limit": 67108864 }
            }
        },
        "annotations": {
            "io.kubernetes.cri.image-name": "alpine:3.20"
        }
    }"#;
    fs::write(bundle.join("config.json"), config_json)?;

    let pid_file = tmp.path().join("ctr1.pid");
    let rt = SimulatedContainerRuntime::open(tmp.path().join("state"))?;

    let created = rt.create_from_bundle(CreateFromBundleOpts {
        id: "ctr1".to_string(),
        bundle: bundle.clone(),
        pid_file: Some(pid_file.clone()),
        console_socket: None,
        systemd_cgroup: false,
        inherit_stdio: false,
        no_pivot: false,
        allow_privilege_escalation: false,
    })?;
    assert_eq!(created.status, ContainerStatus::Created);
    assert!(created.external_rootfs);
    let pid_text = fs::read_to_string(&pid_file)?;
    assert_eq!(
        pid_text.trim().parse::<u32>()?,
        created.pid.ok_or("missing pid")?
    );

    let oci_state = created.to_oci_state_json();
    assert_eq!(oci_state["status"], "created");
    assert_eq!(oci_state["id"], "ctr1");

    let started = rt.start_container("ctr1")?;
    assert_eq!(started.status, ContainerStatus::Running);
    assert!(started.started_at.is_some());

    let exec_out = rt.exec_in_container(
        "ctr1",
        ExecSpec {
            args: vec!["echo".to_string(), "hello".to_string(), "cri".to_string()],
            ..ExecSpec::default()
        },
    )?;
    assert_eq!(exec_out.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&exec_out.stdout), "hello cri\n");

    let updated = ResourceLimits::from_k8s_spec(None, Some("128Mi"), None)?;
    rt.update_resources("ctr1", &updated)?;
    let cg = created.cgroup_path.as_ref().ok_or("missing cgroup path")?;
    assert_eq!(
        fs::read_to_string(cg.join("memory.max"))?,
        format!("{}\n", 128 * 1024 * 1024)
    );

    rt.kill_container("ctr1", parse_signal("SIGTERM")?, false)?;
    let stopped = rt.inspect_container("ctr1")?;
    assert_eq!(stopped.status, ContainerStatus::Stopped);

    rt.delete_container("ctr1", false)?;
    assert!(rt.list_containers(true)?.is_empty());
    // External bundle rootfs MUST still exist after delete.
    assert_eq!(fs::read_to_string(rootfs.join("marker.txt"))?, "keep-me");
    Ok(())
}

#[test]
fn parses_posix_signals() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(parse_signal("TERM")?, 15);
    assert_eq!(parse_signal("SIGTERM")?, 15);
    assert_eq!(parse_signal("sigkill")?, 9);
    assert_eq!(parse_signal("9")?, 9);
    assert_eq!(parse_signal("0")?, 0);
    assert_eq!(parse_signal("HUP")?, 1);
    // Stop signals of common images: Apache httpd, systemd and PHP-FPM.
    assert_eq!(parse_signal("SIGWINCH")?, 28);
    assert_eq!(parse_signal("SIGRTMIN+3")?, 37);
    assert_eq!(parse_signal("SIGQUIT")?, 3);
    assert_eq!(parse_signal("SIGPWR")?, 30);
    assert_eq!(parse_signal("rtmin")?, 34);
    assert_eq!(parse_signal("RTMAX-1")?, 63);
    for invalid in [
        "RTMIN+31", "RTMAX-31", "RTMIN-1", "RTMAX+1", "RTMIN3", "RTMIN++3",
    ] {
        assert!(parse_signal(invalid).is_err(), "{invalid}");
    }
    assert!(parse_signal("BOGUS").is_err());
    assert!(parse_signal("99").is_err());
    Ok(())
}

#[test]
fn security_settings_reach_the_oci_spec() -> Result<(), Box<dyn std::error::Error>> {
    let rootfs = TempDir::new()?;
    fs::create_dir(rootfs.path().join("etc"))?;
    fs::write(
        rootfs.path().join("etc/passwd"),
        "app:x:101:102::/:/bin/sh\n",
    )?;
    fs::write(rootfs.path().join("etc/group"), "logs:x:7:app\n")?;
    let build = |rootless: bool, image_user: &str, security: SecurityConfig| {
        let mut image = sample_image(PathBuf::from("/layers/l1"));
        image.config.user = Some(image_user.to_string());
        OciSpec::from_image_and_config(
            &ContainerCreateConfig {
                id: "c".to_string(),
                image,
                command: None,
                args: None,
                env: Vec::new(),
                cwd: None,
                hostname: None,
                resources: ResourceLimits::default(),
                device_rules: Vec::new(),
                namespaces: ContainerCreateConfig::default_namespaces(),
                pid_namespace_of: None,
                network_namespace: None,
                ipc_namespace: None,
                mounts: Vec::new(),
                readonly_rootfs: false,
                rootless,
                annotations: BTreeMap::new(),
                security,
                stdio: ContainerStdio::default(),
            },
            rootfs.path().to_path_buf(),
        )
    };
    let strings =
        |items: &[&str]| -> Vec<String> { items.iter().copied().map(String::from).collect() };

    // Defaults: root, seven capabilities, the usual paths hidden.
    let spec = build(false, "", SecurityConfig::default())?;
    assert_eq!((spec.process.uid, spec.process.gid), (0, 0));
    assert_eq!(spec.process.capabilities.bounding.len(), 7);
    assert!(spec.linux.masked_paths.contains(&"/proc/kcore".to_string()));
    assert!(spec.linux.readonly_paths.contains(&"/proc/sys".to_string()));

    let spec = build(false, "app", SecurityConfig::default())?;
    assert_eq!((spec.process.uid, spec.process.gid), (101, 102));
    assert_eq!(spec.process.additional_gids, [7]);

    let nofile = Rlimit {
        kind: "RLIMIT_NOFILE".to_string(),
        soft: 64,
        hard: 128,
    };
    let spec = build(
        false,
        "app",
        SecurityConfig {
            user: Some("1000:1001".to_string()),
            supplemental_groups: vec![2000],
            cap_add: strings(&["NET_RAW", "CAP_KILL"]),
            cap_drop: strings(&["ALL", "KILL"]),
            masked_paths: strings(&["/proc/secret"]),
            rlimits: vec![nofile.clone()],
            ..SecurityConfig::default()
        },
    )?;
    assert_eq!((spec.process.uid, spec.process.gid), (1000, 1001));
    assert_eq!(spec.process.additional_gids, [2000]);
    assert_eq!(spec.process.capabilities.bounding, ["CAP_NET_RAW"]);
    assert_eq!(spec.linux.masked_paths, ["/proc/secret"]);
    assert_eq!(spec.process.rlimits, std::slice::from_ref(&nofile));
    // exec reads the settings back from config.json.
    let reloaded = OciSpec::from_oci_json(&serde_json::to_string(&spec)?)?;
    assert_eq!(reloaded, spec);

    let invalid = |rootless, security| {
        matches!(
            build(rootless, "", security),
            Err(RuntimeError::InvalidConfig(_))
        )
    };
    assert!(invalid(
        false,
        SecurityConfig {
            cap_add: strings(&["TYPO"]),
            ..Default::default()
        }
    ));
    assert!(invalid(
        false,
        SecurityConfig {
            user: Some("ghost".to_string()),
            ..Default::default()
        }
    ));
    let unknown = Rlimit {
        kind: "RLIMIT_TYPO".to_string(),
        ..nofile
    };
    assert!(invalid(
        false,
        SecurityConfig {
            rlimits: vec![unknown],
            ..Default::default()
        }
    ));
    assert!(invalid(
        true,
        SecurityConfig {
            user: Some("1000".to_string()),
            ..Default::default()
        }
    ));
    assert_eq!(
        build(true, "app", SecurityConfig::default())?.process.uid,
        0
    );
    Ok(())
}

#[test]
fn names_bundle_settings_it_does_not_implement() -> Result<(), Box<dyn std::error::Error>> {
    let raw = r#"{
        "process": {
            "args": ["/bin/true"], "apparmorProfile": "", "selinuxLabel": "x",
            "rlimits": [{ "type": "RLIMIT_NOFILE", "soft": 1024, "hard": 1024 }]
        },
        "root": { "path": "rootfs" },
        "linux": { "seccomp": { "defaultAction": "SCMP_ACT_ERRNO" } }
    }"#;
    let spec = OciSpec::from_oci_json(raw)?;
    assert_eq!(
        spec.ignored_settings,
        ["linux.seccomp", "process.selinuxLabel"]
    );
    assert_eq!(spec.process.rlimits.len(), 1);
    Ok(())
}

#[test]
fn reads_all_resources_of_a_bundle() -> Result<(), Box<dyn std::error::Error>> {
    let load = |resources: &str| {
        OciSpec::from_oci_json(&format!(
            r#"{{ "process": {{ "args": ["/bin/true"] }}, "root": {{ "path": "rootfs" }},
                 "linux": {{ "resources": {resources} }} }}"#
        ))
        .map(|spec| spec.linux.resources)
    };
    let limits = load(
        r#"{ "cpu": { "cpus": "0-3", "mems": "0", "shares": 1024 },
             "memory": { "limit": 2000, "reservation": 1000, "swap": 3000 },
             "pids": { "limit": -1 },
             "hugepageLimits": [{ "pageSize": "2MB", "limit": 4194304 }],
             "unified": { "memory.high": "1500" },
             "blockIO": {
                 "weight": 500, "weightDevice": null,
                 "throttleReadBpsDevice": [{ "major": 8, "minor": 0, "rate": 100 }],
                 "throttleWriteBpsDevice": [{ "major": 8, "minor": 16, "rate": 200 }],
                 "throttleReadIOPSDevice": [{ "major": 8, "minor": 0, "rate": 300 }],
                 "throttleWriteIOPSDevice": [{ "major": 8, "minor": 0, "rate": 0 }]
             } }"#,
    )?;
    assert_eq!(limits.cpuset_cpus.as_deref(), Some("0-3"));
    assert_eq!(limits.cpuset_mems.as_deref(), Some("0"));
    assert_eq!(limits.memory_max_bytes, Some(2000));
    assert_eq!(limits.memory_swap_max_bytes, Some(1000));
    assert_eq!(limits.pids_max, Some(u64::MAX));
    assert_eq!(limits.hugepage_limits["2MB"], 4_194_304);
    assert_eq!(limits.unified["memory.high"], "1500");
    assert_eq!(limits.unified["memory.low"], "1000");
    assert_eq!(limits.io_weight, Some(500));
    let lines: Vec<_> = limits
        .io_limits
        .iter()
        .filter_map(kestrel_cgroups::IoDeviceLimit::to_cgroup_line)
        .collect();
    assert_eq!(lines, ["8:0 rbps=100 riops=300 wiops=max", "8:16 wbps=200"]);

    // What the bundle says about a file of cgroup v2 comes first, and -1 is no limit.
    let limits = load(r#"{ "memory": { "reservation": -1 }, "unified": { "memory.low": "7" } }"#)?;
    assert_eq!(limits.unified["memory.low"], "7");
    let limits = load(r#"{ "memory": { "reservation": -1 } }"#)?;
    assert_eq!(limits.unified["memory.low"], "max");

    // Go writes missing lists and objects as null.
    for empty in [
        "null",
        "{}",
        r#"{ "cpu": null, "memory": null, "pids": null, "hugepageLimits": null, "unified": null, "blockIO": null }"#,
        r#"{ "cpu": { "cpus": "", "mems": "" }, "blockIO": { "throttleReadBpsDevice": null } }"#,
    ] {
        assert_eq!(load(empty)?, ResourceLimits::default(), "{empty}");
    }
    // A container must not run without the limits that were asked for.
    assert!(load(r#"{ "memory": { "limit": "1Gi" } }"#).is_err());
    assert!(load(r#"{ "cpu_period_us": "x" }"#).is_err());
    Ok(())
}

#[test]
fn reads_the_device_rules_of_a_bundle() -> Result<(), Box<dyn std::error::Error>> {
    let load = |devices: &str| {
        OciSpec::from_oci_json(&format!(
            r#"{{ "process": {{ "args": ["/bin/true"] }}, "root": {{ "path": "rootfs" }},
                 "linux": {{ "resources": {{ "devices": {devices} }} }} }}"#
        ))
    };
    // The first is what containerd starts with.
    let spec = load(
        r#"[{ "allow": false, "access": "rwm" },
            { "allow": true, "type": "c", "major": 10, "minor": 229, "access": "rw" },
            { "allow": true, "type": "b", "major": 8, "minor": -1 }]"#,
    )?;
    let read_write = DeviceAccess {
        read: true,
        write: true,
        mknod: false,
    };
    let rule = |allow, kind, major, minor, access| DeviceRule {
        allow,
        kind,
        major,
        minor,
        access,
    };
    assert_eq!(
        spec.linux.device_rules,
        [
            rule(false, None, None, None, DeviceAccess::ALL),
            rule(
                true,
                Some(DeviceKind::Char),
                Some(10),
                Some(229),
                read_write
            ),
            rule(
                true,
                Some(DeviceKind::Block),
                Some(8),
                None,
                DeviceAccess::ALL
            ),
        ]
    );
    assert_eq!(
        OciSpec::from_oci_json(&serde_json::to_string(&spec)?)?,
        spec
    );

    assert!(load("null")?.linux.device_rules.is_empty());
    for invalid in [r#""type": "x""#, r#""major": -2"#, r#""access": "rx""#] {
        assert!(
            load(&format!(r#"[{{ "allow": true, {invalid} }}]"#)).is_err(),
            "{invalid}"
        );
    }
    Ok(())
}

#[test]
fn refuses_bundle_settings_someone_asked_for() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let rt = SimulatedContainerRuntime::open(tmp.path().join("state"))?;
    let create = |id: &str, profile: &str, sysctl: &str| -> Result<_, Box<dyn std::error::Error>> {
        let bundle = tmp.path().join(id);
        fs::create_dir(&bundle)?;
        let config = format!(
            r#"{{ "process": {{ "args": ["/bin/true"], "apparmorProfile": "{profile}" }},
                 "root": {{ "path": "rootfs" }}, "linux": {{ "sysctl": {{ {sysctl} }} }} }}"#
        );
        fs::write(bundle.join("config.json"), config)?;
        Ok(rt.create_from_bundle(CreateFromBundleOpts {
            id: id.to_string(),
            bundle,
            pid_file: None,
            console_socket: None,
            systemd_cgroup: false,
            inherit_stdio: false,
            no_pivot: false,
            allow_privilege_escalation: false,
        }))
    };
    // What containerd puts on containers by itself must not keep them from running.
    let port = "net.ipv4.ip_unprivileged_port_start";
    create(
        "defaults",
        "cri-containerd.apparmor.d",
        &format!(r#""{port}": "0""#),
    )??;
    create("unconfined", "unconfined", "")??;

    for (id, profile, sysctl, named) in [
        (
            "profile",
            "my-profile",
            String::new(),
            "process.apparmorProfile",
        ),
        (
            "sysctl",
            "",
            r#""kernel.shm_rmid_forced": "1""#.to_string(),
            "linux.sysctl.kernel.shm_rmid_forced",
        ),
        ("port", "", format!(r#""{port}": "80""#), port),
    ] {
        let err = create(id, profile, &sysctl)?
            .err()
            .ok_or(format!("{id} was accepted"))?;
        assert!(matches!(err, RuntimeError::InvalidConfig(_)), "{err}");
        assert!(err.to_string().contains(named), "{err}");
    }
    Ok(())
}

#[test]
fn layers_are_in_use_until_the_container_is_deleted() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let layer = tmp.path().join("layer");
    fs::create_dir(&layer)?;
    let root = tmp.path().join("runtime");
    let rt = SimulatedContainerRuntime::open(&root)?;
    let cfg = ContainerCreateConfig {
        id: "web-01".to_string(),
        image: sample_image(layer.clone()),
        command: None,
        args: None,
        env: Vec::new(),
        cwd: None,
        hostname: None,
        resources: ResourceLimits::default(),
        device_rules: Vec::new(),
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts: Vec::new(),
        readonly_rootfs: false,
        rootless: false,
        annotations: BTreeMap::new(),
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    };
    assert!(rt.state_store().lower_dirs_in_use()?.is_empty());
    rt.run_container(cfg)?;
    rt.stop_container("web-01", 0)?;
    let restarted = SimulatedContainerRuntime::open(&root)?;
    assert_eq!(restarted.state_store().lower_dirs_in_use()?, [layer]);

    // Containers from earlier versions have no record. Theirs are unknown rather than unused.
    let record = root.join("containers/web-01/lower_dirs.json");
    fs::remove_file(&record)?;
    assert!(restarted.state_store().lower_dirs_in_use().is_err());
    fs::write(&record, "[")?;
    assert!(restarted.state_store().lower_dirs_in_use().is_err());

    restarted.delete_container("web-01", true)?;
    assert!(restarted.state_store().lower_dirs_in_use()?.is_empty());
    Ok(())
}

/// Nobody could delete a container that was never recorded, and its layers would stay in use.
#[test]
fn a_failed_creation_leaves_nothing() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let layer = tmp.path().join("layer");
    fs::create_dir(&layer)?;
    let rt = SimulatedContainerRuntime::open(tmp.path().join("runtime"))?;
    let cfg = |id: &str, resources, layers| ContainerCreateConfig {
        id: id.to_string(),
        image: StoredImageMetadata {
            lower_dirs: layers,
            ..sample_image(layer.clone())
        },
        command: None,
        args: None,
        env: Vec::new(),
        cwd: None,
        hostname: None,
        resources,
        device_rules: Vec::new(),
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts: Vec::new(),
        readonly_rootfs: false,
        rootless: false,
        annotations: BTreeMap::new(),
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    };
    let invalid = || ResourceLimits {
        cpu_weight: Some(0),
        ..ResourceLimits::default()
    };
    let failed = rt.create_container(cfg("cgroup", invalid(), vec![layer.clone()]));
    assert!(matches!(failed, Err(RuntimeError::Cgroup(_))), "{failed:?}");
    let failed = rt.run_container(cfg("overlay", ResourceLimits::default(), Vec::new()));
    assert!(
        matches!(failed, Err(RuntimeError::Overlay(_))),
        "{failed:?}"
    );
    assert!(rt.state_store().lower_dirs_in_use()?.is_empty());
    assert_eq!(
        fs::read_dir(tmp.path().join("runtime/containers"))?.count(),
        0
    );

    // One that exists is not affected by another attempt at its name.
    rt.run_container(cfg(
        "cgroup",
        ResourceLimits::default(),
        vec![layer.clone()],
    ))?;
    let failed = rt.create_container(cfg("cgroup", invalid(), vec![layer.clone()]));
    assert!(
        matches!(failed, Err(RuntimeError::AlreadyExists(_))),
        "{failed:?}"
    );
    assert_eq!(
        rt.inspect_container("cgroup")?.status,
        ContainerStatus::Running
    );
    assert_eq!(rt.state_store().lower_dirs_in_use()?, [layer]);
    Ok(())
}

/// A failed attempt cleans up after itself, and must not take the files of another one at the same
/// name that succeeds.
#[test]
fn simultaneous_creations_do_not_harm_each_other() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let layer = tmp.path().join("layer");
    fs::create_dir(&layer)?;
    let root = tmp.path().join("runtime");
    let cfg = |id: &str, valid: bool| ContainerCreateConfig {
        id: id.to_string(),
        image: sample_image(layer.clone()),
        command: None,
        args: None,
        env: Vec::new(),
        cwd: None,
        hostname: None,
        resources: ResourceLimits {
            cpu_weight: (!valid).then_some(0),
            ..ResourceLimits::default()
        },
        device_rules: Vec::new(),
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts: Vec::new(),
        readonly_rootfs: false,
        rootless: false,
        annotations: BTreeMap::new(),
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    };
    for round in 0..20 {
        let id = format!("web-{round}");
        let barrier = std::sync::Barrier::new(6);
        let created = std::thread::scope(|scope| {
            let attempts: Vec<_> = (0..6)
                .map(|n| {
                    let (id, barrier, cfg, root) = (&id, &barrier, &cfg, &root);
                    scope.spawn(move || {
                        // Each has its own runtime, as the daemon and the command line do.
                        let rt = SimulatedContainerRuntime::open(root);
                        barrier.wait();
                        rt.and_then(|rt| rt.create_container(cfg(id, n % 2 == 0)))
                            .is_ok()
                    })
                })
                .collect();
            attempts
                .into_iter()
                .map(|a| a.join())
                .filter(|ok| matches!(ok, Ok(true)))
                .count()
        });
        assert_eq!(created, 1, "{id}");
        let rt = SimulatedContainerRuntime::open(&root)?;
        assert_eq!(rt.inspect_container(&id)?.status, ContainerStatus::Created);
        let dir = rt.state_store().container_dir(&id)?;
        for file in ["config.json", "lower_dirs.json", "overlay"] {
            assert!(dir.join(file).exists(), "{id}: {file}");
        }
    }
    Ok(())
}

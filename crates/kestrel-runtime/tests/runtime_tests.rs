use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ContainerConfig, Platform, StoredImageMetadata};
use kestrel_runtime::{
    oci_cpu_shares_to_weight, parse_signal, ContainerCreateConfig, ContainerRuntime,
    ContainerStatus, CreateFromBundleOpts, ExecSpec, NamespaceType, OciSpec,
    SimulatedContainerRuntime,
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
        namespaces: ContainerCreateConfig::default_namespaces(),
        mounts: Vec::new(),
        readonly_rootfs: true,
        rootless: true,
        annotations: BTreeMap::new(),
    };

    let spec = OciSpec::from_image_and_config(&cfg, PathBuf::from("/tmp/merged"));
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
        namespaces: ContainerCreateConfig::default_namespaces(),
        mounts: Vec::new(),
        readonly_rootfs: false,
        rootless: false,
        annotations,
    })?;

    assert_eq!(state.status, ContainerStatus::Running);
    assert!(state.pid.is_some());

    // OverlayFS merged rootfs contains image layer file.
    let merged = state.overlay_merged.as_ref().ok_or("missing overlay_merged")?;
    assert_eq!(fs::read_to_string(merged.join("app/hello.txt"))?, "hello-kestrel");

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
fn split_bundle_create_start_exec_kill_delete_preserves_rootfs() -> Result<(), Box<dyn std::error::Error>> {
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
    })?;
    assert_eq!(created.status, ContainerStatus::Created);
    assert!(created.external_rootfs);
    let pid_text = fs::read_to_string(&pid_file)?;
    assert_eq!(pid_text.trim().parse::<u32>()?, created.pid.ok_or("missing pid")?);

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
    assert!(parse_signal("BOGUS").is_err());
    assert!(parse_signal("99").is_err());
    Ok(())
}

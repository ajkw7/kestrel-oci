//! Runs real containers through `LinuxContainerRuntime`.
//!
//! Each test starts itself again inside an unprivileged user, mount and PID namespace, so no root
//! is needed and nothing reaches the host. The cgroup hierarchy there is a plain tmpfs.
#![cfg(target_os = "linux")]

use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ContainerConfig, Platform, StoredImageMetadata};
use kestrel_overlayfs::{LinuxOverlayBackend, OverlayBackend, OverlayLayout};
use kestrel_runtime::{
    AppArmorConfig, ContainerCreateConfig, ContainerRuntime, ContainerStatus, ContainerStdio,
    CreateFromBundleOpts, ExecAttachOpts, ExecSpec, LinuxContainerRuntime, MountSpec,
    NamespaceType, OciSpec, OciState, Rlimit, RuntimeError, SeccompConfig, SecurityConfig,
    StreamingExecHandle,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

/// In the command line of the runtime's helper, and so of init until it runs the user's program.
const HELPER: &str = "kestrel-container-helper";

/// Run `body` inside new namespaces. Returns without running it, and says so, where the kernel
/// does not allow unprivileged user namespaces.
fn in_namespaces(test: &str, body: fn(&LinuxContainerRuntime, &Path) -> TestResult) -> TestResult {
    const INNER: &str = "KESTREL_TEST_IN_NAMESPACES";
    if std::env::var_os(INNER).is_none() {
        let unshare = [
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--mount-proc",
        ];
        if !Command::new("unshare")
            .args(unshare)
            .arg("true")
            .status()
            .is_ok_and(|s| s.success())
        {
            eprintln!("SKIPPED {test}: unprivileged user namespaces are not available");
            return Ok(());
        }
        let status = Command::new("unshare")
            .args(unshare)
            .arg(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(INNER, "1")
            .status()?;
        assert!(status.success(), "{test} failed inside the namespaces");
        return Ok(());
    }

    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "cgroup", "/sys/fs/cgroup"])
        .status()?;
    assert!(mounted.success());
    let tmp = TempDir::new()?;
    let rt = LinuxContainerRuntime::open(tmp.path().join("state"))?
        .with_helper(env!("CARGO_BIN_EXE_kestrel-init"));
    body(&rt, tmp.path())
}

/// A container running `script` in the host's shell, whose directories are bind-mounted.
fn shell_container(
    tmp: &Path,
    id: &str,
    script: &str,
) -> Result<ContainerCreateConfig, Box<dyn Error>> {
    let layer = tmp.join("layer");
    fs::create_dir_all(&layer)?;
    let mounts = ["/bin", "/usr", "/lib", "/lib64"]
        .iter()
        .filter(|dir| Path::new(dir).exists())
        .map(|dir| MountSpec {
            destination: (*dir).to_string(),
            fs_type: "bind".to_string(),
            source: (*dir).to_string(),
            options: vec!["rbind".to_string()],
        })
        .collect();
    Ok(ContainerCreateConfig {
        id: id.to_string(),
        image: StoredImageMetadata {
            reference: "test/shell:v1".to_string(),
            manifest_digest: String::new(),
            config_digest: String::new(),
            layer_digests: Vec::new(),
            lower_dirs: vec![layer],
            total_size_bytes: 0,
            config: ContainerConfig::default(),
            platform: Platform::default(),
            pulled_at: String::new(),
        },
        command: Some(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
        ]),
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
        mounts,
        readonly_rootfs: false,
        rootless: false,
        annotations: BTreeMap::new(),
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    })
}

fn wait_for_output(
    rt: &LinuxContainerRuntime,
    id: &str,
    needle: &str,
) -> Result<String, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let logs = rt.container_logs(id)?;
        if logs.contains(needle) {
            return Ok(logs);
        }
        if Instant::now() > deadline {
            let stderr = fs::read_to_string(rt.state_store().stderr_log_path(id)?)?;
            return Err(format!("no '{needle}' in {logs:?}; stderr: {stderr}").into());
        }
        sleep(Duration::from_millis(20));
    }
}

fn wait_for_exit(rt: &LinuxContainerRuntime, id: &str) -> Result<OciState, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let state = rt.inspect_container(id)?;
        if state.status == ContainerStatus::Stopped {
            return Ok(state);
        }
        if Instant::now() > deadline {
            return Err(format!("container '{id}' did not exit").into());
        }
        sleep(Duration::from_millis(20));
    }
}

const SHOW_LIMITS: &str = "grep -E '^(Cap|NoNewPrivs|Groups)' /proc/self/status";

#[test]
fn exec_gets_the_containers_capabilities() -> TestResult {
    in_namespaces("exec_gets_the_containers_capabilities", |rt, tmp| {
        let script = format!("{SHOW_LIMITS}; echo ready; exec sleep 60");
        rt.run_container(shell_container(tmp, "caps", &script)?)?;
        let init = wait_for_output(rt, "caps", "ready")?.replace("ready\n", "");
        // chown, dac_override, fowner, kill, setgid, setuid, net_bind_service
        assert!(init.contains("CapBnd:\t00000000000004eb\n"), "{init}");
        assert!(init.contains("NoNewPrivs:\t1\n"), "{init}");

        let exec = |spec: ExecSpec| -> Result<String, Box<dyn Error>> {
            let out = rt.exec_in_container("caps", spec)?;
            assert_eq!(out.exit_code, 0, "{}", String::from_utf8_lossy(&out.stderr));
            Ok(String::from_utf8(out.stdout)?)
        };
        let args: Vec<String> = ["/bin/sh", "-c", SHOW_LIMITS].map(String::from).to_vec();
        let same = exec(ExecSpec {
            args: args.clone(),
            ..ExecSpec::default()
        })?;
        assert_eq!(same, init);

        // A process spec may ask for less, never for more.
        let narrowed = exec(ExecSpec {
            args,
            capabilities: Some(vec!["CAP_KILL".to_string(), "CAP_SYS_ADMIN".to_string()]),
            ..ExecSpec::default()
        })?;
        assert!(
            narrowed.contains("CapEff:\t0000000000000020\n"),
            "{narrowed}"
        );
        rt.delete_container("caps", true)?;
        Ok(())
    })
}

#[test]
fn port_forward_reaches_the_pod_and_not_the_node() -> TestResult {
    if !Path::new("/usr/bin/python3").exists() {
        eprintln!("SKIPPED port_forward_reaches_the_pod_and_not_the_node: needs python3");
        return Ok(());
    }
    in_namespaces(
        "port_forward_reaches_the_pod_and_not_the_node",
        |rt, tmp| {
            let serve = "import socket\ns = socket.create_server(('127.0.0.1', 8080))\nprint('ready', flush=True)\n\
                     c, _ = s.accept()\nc.sendall(b'from the pod')\nc.close()\ns.accept()";
            let mut cfg = shell_container(tmp, "server", "")?;
            cfg.command = Some(["/usr/bin/python3", "-c", serve].map(String::from).to_vec());
            cfg.annotations.insert(
                "io.kubernetes.cri.sandbox-id".to_string(),
                "pod".to_string(),
            );
            rt.run_container(cfg)?;
            wait_for_output(rt, "server", "ready")?;

            let mut answer = String::new();
            rt.connect_to_sandbox("pod", 8080)?
                .read_to_string(&mut answer)?;
            assert_eq!(answer, "from the pod");

            let node_service = TcpListener::bind("127.0.0.1:0")?;
            let node_port = node_service.local_addr()?.port();
            assert!(rt.connect_to_sandbox("pod", node_port).is_err());
            assert!(rt.connect_to_sandbox("other-pod", node_port).is_err());

            // A container on the node's network gets no forward at all.
            let mut cfg = shell_container(tmp, "host-net", "echo ready; exec sleep 60")?;
            cfg.namespaces.retain(|ns| *ns != NamespaceType::Network);
            // Mounting sysfs needs a network namespace owned by the test's user namespace.
            cfg.mounts.push(MountSpec {
                destination: "/sys".to_string(),
                fs_type: "tmpfs".to_string(),
                source: "tmpfs".to_string(),
                options: Vec::new(),
            });
            cfg.annotations.insert(
                "io.kubernetes.cri.sandbox-id".to_string(),
                "host-pod".to_string(),
            );
            rt.run_container(cfg)?;
            wait_for_output(rt, "host-net", "ready")?;
            let refused = rt.connect_to_sandbox("host-pod", node_port);
            assert!(refused.is_err_and(|e| e.to_string().contains("shares the node's network")));

            rt.delete_container("server", true)?;
            rt.delete_container("host-net", true)?;
            Ok(())
        },
    )
}

#[test]
fn exit_codes_are_recorded() -> TestResult {
    in_namespaces("exit_codes_are_recorded", |rt, tmp| {
        rt.run_container(shell_container(tmp, "fails", "exit 3")?)?;
        assert_eq!(wait_for_exit(rt, "fails")?.exit_code, Some(3));
        // Stopping it afterwards does not change that.
        assert_eq!(rt.stop_container("fails", 1)?.exit_code, Some(3));

        rt.run_container(shell_container(tmp, "succeeds", "exit 0")?)?;
        assert_eq!(wait_for_exit(rt, "succeeds")?.exit_code, Some(0));

        let mut cfg = shell_container(tmp, "no-pid-namespace", "kill -SEGV $$")?;
        cfg.namespaces.retain(|ns| *ns != NamespaceType::Pid);
        rt.run_container(cfg)?;
        assert_eq!(
            wait_for_exit(rt, "no-pid-namespace")?.exit_code,
            Some(128 + 11)
        );

        let trap = "trap 'exit 7' TERM; echo ready; while :; do sleep 0.1; done";
        rt.run_container(shell_container(tmp, "graceful", trap)?)?;
        wait_for_output(rt, "graceful", "ready")?;
        assert_eq!(rt.stop_container("graceful", 20)?.exit_code, Some(7));

        rt.run_container(shell_container(
            tmp,
            "stubborn",
            "trap '' TERM; echo ready; exec sleep 60",
        )?)?;
        wait_for_output(rt, "stubborn", "ready")?;
        assert_eq!(rt.stop_container("stubborn", 0)?.exit_code, Some(128 + 9));
        Ok(())
    })
}

#[test]
fn security_settings_are_enforced() -> TestResult {
    in_namespaces("security_settings_are_enforced", |rt, tmp| {
        let script = "grep CapBnd /proc/self/status; ulimit -n; ulimit -Hn; \
                      wc -c < /proc/timer_list; \
                      (echo x > /proc/sys/kernel/domainname) 2>&1; echo ready; exec sleep 60";
        let mut cfg = shell_container(tmp, "secure", script)?;
        cfg.security = SecurityConfig {
            cap_add: vec!["NET_RAW".to_string()],
            cap_drop: vec!["ALL".to_string()],
            rlimits: vec![Rlimit {
                kind: "RLIMIT_NOFILE".to_string(),
                soft: 64,
                hard: 128,
            }],
            ..SecurityConfig::default()
        };
        rt.run_container(cfg)?;
        let out = wait_for_output(rt, "secure", "ready")?;
        assert!(
            out.starts_with("CapBnd:\t0000000000002000\n64\n128\n0\n"),
            "{out}"
        );
        assert!(out.contains("Read-only file system"), "{out}");

        let exec = rt.exec_in_container(
            "secure",
            ExecSpec {
                args: ["/bin/sh", "-c", "ulimit -n"].map(String::from).to_vec(),
                ..ExecSpec::default()
            },
        )?;
        assert_eq!(exec.stdout, b"64\n");
        rt.delete_container("secure", true)?;
        Ok(())
    })
}

/// containerd's shim adopts orphans, so it can only collect the exit code of its container if no
/// process of ours stays behind as the parent. Here the test itself is PID 1 and adopts them.
#[test]
fn bundle_containers_are_left_to_the_caller() -> TestResult {
    in_namespaces("bundle_containers_are_left_to_the_caller", |rt, tmp| {
        let bundle = tmp.join("bundle");
        fs::create_dir_all(bundle.join("rootfs"))?;
        let cfg = shell_container(tmp, "bundled", "echo ready; exec sleep 60")?;
        let spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
        fs::write(bundle.join("config.json"), serde_json::to_string(&spec)?)?;
        let created = rt.create_from_bundle(CreateFromBundleOpts {
            id: "bundled".to_string(),
            bundle,
            pid_file: None,
            console_socket: None,
            systemd_cgroup: false,
            inherit_stdio: false,
            no_pivot: false,
            allow_privilege_escalation: false,
        })?;
        rt.start_container("bundled")?;
        wait_for_output(rt, "bundled", "ready")?;

        let pid = created.pid.ok_or("no PID")?;
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        assert!(status.contains("\nPPid:\t1\n"), "{status}");
        rt.kill_container("bundled", 9, false)?;
        Ok(())
    })
}

/// As containerd's shim creates a container with a terminal. Without a PID namespace of its own, init is
/// a child of the caller from the beginning.
#[test]
fn bundle_containers_get_a_terminal_of_the_caller() -> TestResult {
    in_namespaces(
        "bundle_containers_get_a_terminal_of_the_caller",
        |rt, tmp| {
            for own_pid_namespace in [true, false] {
                let bundle = tmp.join("bundle");
                fs::create_dir_all(bundle.join("rootfs"))?;
                let script = "test -t 0 && test -t 1 && echo ready; read line < /dev/tty; echo \"got $line\"; exit 6";
                let mut cfg = shell_container(tmp, "tty", script)?;
                if !own_pid_namespace {
                    cfg.namespaces.retain(|ns| *ns != NamespaceType::Pid);
                }
                let mut spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
                spec.process.terminal = true;
                fs::write(bundle.join("config.json"), serde_json::to_string(&spec)?)?;
                let socket = tmp.join("console.sock");
                let _ = fs::remove_file(&socket);
                let listener = UnixListener::bind(&socket)?;
                let pid_file = tmp.join("init.pid");
                let created = rt.create_from_bundle(CreateFromBundleOpts {
                    id: "tty".to_string(),
                    bundle,
                    pid_file: Some(pid_file.clone()),
                    console_socket: Some(socket),
                    systemd_cgroup: false,
                    inherit_stdio: true,
                    no_pivot: false,
                    allow_privilege_escalation: false,
                })?;
                let pid: i32 = fs::read_to_string(&pid_file)?.parse()?;
                assert_eq!(created.pid, u32::try_from(pid).ok());
                let mut terminal = receive_file(&listener)?;
                rt.start_container("tty")?;
                terminal.write_all(b"hello\n")?;
                let mut shown = Vec::new();
                // Reading fails once no process has the terminal open.
                let _ = terminal.read_to_end(&mut shown);
                let shown = String::from_utf8_lossy(&shown);
                assert!(
                    shown.contains("ready") && shown.contains("got hello"),
                    "{shown}"
                );
                assert_eq!(reap(pid)?, 6);
                rt.delete_container("tty", true)?;
            }
            Ok(())
        },
    )
}

#[test]
fn bind_mounts_keep_their_restrictions() -> TestResult {
    in_namespaces("bind_mounts_keep_their_restrictions", |rt, tmp| {
        let data = tmp.join("data");
        fs::create_dir(&data)?;
        let script = "grep -E ' /(data|proc/sys) ' /proc/self/mountinfo; echo ready; exec sleep 60";
        let mut cfg = shell_container(tmp, "mounts", script)?;
        let options = ["bind", "nosuid", "nodev", "noexec", "ro"]
            .map(String::from)
            .to_vec();
        cfg.mounts.push(MountSpec {
            destination: "/proc".to_string(),
            fs_type: "proc".to_string(),
            source: "proc".to_string(),
            options: options[1..4].to_vec(),
        });
        cfg.mounts.push(MountSpec {
            destination: "/data".to_string(),
            fs_type: "bind".to_string(),
            source: data.display().to_string(),
            options,
        });
        rt.run_container(cfg)?;
        let out = wait_for_output(rt, "mounts", "ready")?;
        // `/proc/sys` is made read-only and inherits the rest from `/proc`.
        assert_eq!(out.matches(" ro,nosuid,nodev,noexec").count(), 2, "{out}");
        rt.delete_container("mounts", true)?;
        Ok(())
    })
}

#[test]
fn a_reused_pid_is_not_entered() -> TestResult {
    in_namespaces("a_reused_pid_is_not_entered", |rt, tmp| {
        let state = rt.run_container(shell_container(tmp, "gone", "echo ready; exec sleep 60")?)?;
        wait_for_output(rt, "gone", "ready")?;
        // As if the container had exited and its PID now belonged to a later process.
        let mut stale = state.clone();
        stale.pid_start_time = state.pid_start_time.map(|time| time + 1);
        assert!(stale.pid_start_time.is_some());
        rt.state_store().save(&stale)?;
        let args = vec!["/bin/true".to_string()];
        assert!(rt
            .exec_in_container(
                "gone",
                ExecSpec {
                    args,
                    ..ExecSpec::default()
                }
            )
            .is_err());
        assert_eq!(
            rt.inspect_container("gone")?.status,
            ContainerStatus::Stopped
        );
        rt.state_store().save(&state)?;
        rt.delete_container("gone", true)?;
        Ok(())
    })
}

#[test]
fn exec_timeout_leaves_nothing_running() -> TestResult {
    in_namespaces("exec_timeout_leaves_nothing_running", |rt, tmp| {
        rt.run_container(shell_container(tmp, "slow", "echo ready; exec sleep 60")?)?;
        wait_for_output(rt, "slow", "ready")?;
        let args = ["/bin/sh", "-c", "sleep 54321 & sleep 54321"]
            .map(String::from)
            .to_vec();
        let timeout = Some(Duration::from_secs(2));
        let result = rt.exec_in_container(
            "slow",
            ExecSpec {
                args,
                timeout,
                ..ExecSpec::default()
            },
        );
        assert!(
            matches!(result, Err(RuntimeError::ExecTimeout(_))),
            "{result:?}"
        );
        wait_until_gone("54321")?;
        rt.delete_container("slow", true)?;
        Ok(())
    })
}

/// The seccomp filter must hold in init and in `exec`, for root and for other users.
#[test]
fn seccomp_profiles_are_enforced() -> TestResult {
    in_namespaces("seccomp_profiles_are_enforced", |rt, tmp| {
        let state = "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status";
        let enforced = "NoNewPrivs:\t1\nSeccomp:\t2\n";
        // Needs no capability, so only the filter can prevent it.
        let user_namespace = "unshare --user true 2>&1 || echo refused";

        let script = format!("{state}; {user_namespace}; echo ready; exec sleep 60");
        let mut cfg = shell_container(tmp, "default", &script)?;
        cfg.security.seccomp = SeccompConfig::RuntimeDefault;
        // As kubelet may ask for on hosts without AppArmor, too.
        if !Path::new("/sys/module/apparmor").exists() {
            cfg.security.apparmor = AppArmorConfig::RuntimeDefault;
        }
        rt.run_container(cfg)?;
        let out = wait_for_output(rt, "default", "ready")?;
        assert!(
            out.starts_with(enforced) && out.contains("refused"),
            "{out}"
        );

        let shell = |script: &str| ExecSpec {
            args: ["/bin/sh", "-c", script].map(String::from).to_vec(),
            ..ExecSpec::default()
        };
        let exec = rt.exec_in_container("default", shell(&format!("{state}; {user_namespace}")))?;
        let out = String::from_utf8(exec.stdout)?;
        assert!(
            out.starts_with(enforced) && out.contains("refused"),
            "{out}"
        );
        rt.delete_container("default", true)?;

        // Without a profile the same command works: it is the filter that refuses it.
        let script = format!("{user_namespace}; echo ready; exec sleep 60");
        rt.run_container(shell_container(tmp, "unconfined", &script)?)?;
        let out = wait_for_output(rt, "unconfined", "ready")?;
        assert!(!out.contains("refused"), "{out}");
        rt.delete_container("unconfined", true)?;

        // A profile's own error code. `mkdirat` for C libraries without `mkdir`.
        let profile = r#"{ "defaultAction": "SCMP_ACT_ALLOW", "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [{ "names": ["mkdir", "mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 28 }] }"#;
        let mut cfg = shell_container(tmp, "custom", "mkdir /x 2>&1; echo ready")?;
        cfg.security.seccomp = SeccompConfig::Profile(serde_json::from_str(profile)?);
        rt.run_container(cfg)?;
        let out = wait_for_output(rt, "custom", "ready")?;
        assert!(out.contains("No space left on device"), "{out}");
        wait_for_exit(rt, "custom")?;
        rt.delete_container("custom", true)?;
        Ok(())
    })
}

#[test]
fn sysctls_are_set_in_the_containers_namespaces() -> TestResult {
    in_namespaces("sysctls_are_set_in_the_containers_namespaces", |rt, tmp| {
        let backlog = "/proc/sys/net/core/somaxconn";
        let before = fs::read_to_string(backlog)?;
        let script =
            format!("cat {backlog} /proc/sys/kernel/shm_rmid_forced; echo ready; exec sleep 60");
        let mut cfg = shell_container(tmp, "tuned", &script)?;
        for (name, value) in [
            ("net.core.somaxconn", "123"),
            ("kernel.shm_rmid_forced", "1"),
        ] {
            cfg.security
                .sysctls
                .insert(name.to_string(), value.to_string());
        }
        rt.run_container(cfg)?;
        let out = wait_for_output(rt, "tuned", "ready")?;
        assert!(out.starts_with("123\n1\n"), "{out}");
        assert_eq!(fs::read_to_string(backlog)?, before);
        rt.delete_container("tuned", true)?;
        Ok(())
    })
}

/// What a bundle asks for and cannot get stops it before anything is created.
#[test]
fn bundles_run_with_their_security_settings_or_not_at_all() -> TestResult {
    in_namespaces(
        "bundles_run_with_their_security_settings_or_not_at_all",
        |rt, tmp| {
            let create = |id: &str, process: serde_json::Value, linux: serde_json::Value| {
                let bundle = tmp.join(id);
                fs::create_dir_all(bundle.join("rootfs"))?;
                let script = "grep Seccomp: /proc/self/status; echo ready; exec sleep 60";
                let cfg = shell_container(tmp, id, script)?;
                let spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
                let mut json = serde_json::to_value(&spec)?;
                for (part, extra) in [("process", process), ("linux", linux)] {
                    for (key, value) in extra.as_object().into_iter().flatten() {
                        json[part][key] = value.clone();
                    }
                }
                fs::write(bundle.join("config.json"), json.to_string())?;
                Ok::<_, Box<dyn Error>>(rt.create_from_bundle(CreateFromBundleOpts {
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
            let none = || serde_json::json!({});

            let log_all = serde_json::json!({ "seccomp": { "defaultAction": "SCMP_ACT_ALLOW" } });
            create("filtered", none(), log_all)??;
            rt.start_container("filtered")?;
            assert_eq!(
                wait_for_output(rt, "filtered", "ready")?,
                "Seccomp:\t2\nready\n"
            );
            rt.kill_container("filtered", 9, false)?;

            // containerd's own profile on a host without AppArmor, and its default sysctls.
            if !Path::new("/sys/module/apparmor").exists() {
                let defaults = serde_json::json!({ "sysctl": { "net.ipv4.ping_group_range": "0 2147483647",
                                                          "net.ipv4.ip_unprivileged_port_start": "0" } });
                let profile = serde_json::json!({ "apparmorProfile": "cri-containerd.apparmor.d" });
                create("defaults", profile, defaults)??;
                rt.start_container("defaults")?;
                wait_for_output(rt, "defaults", "ready")?;
                rt.kill_container("defaults", 9, false)?;
            }

            let notify = serde_json::json!({ "seccomp": { "defaultAction": "SCMP_ACT_NOTIFY" } });
            let swappiness = serde_json::json!({ "sysctl": { "vm.swappiness": "1" } });
            let profile = serde_json::json!({ "apparmorProfile": "no-such-profile" });
            for (id, process, linux, named) in [
                ("notify", none(), notify, "SCMP_ACT_NOTIFY"),
                ("sysctl", none(), swappiness, "vm.swappiness"),
                ("apparmor", profile, none(), "no-such-profile"),
            ] {
                let err = create(id, process, linux)?
                    .err()
                    .ok_or(format!("{id} was accepted"))?;
                assert!(matches!(err, RuntimeError::InvalidConfig(_)), "{err}");
                assert!(err.to_string().contains(named), "{err}");
                assert!(matches!(
                    rt.inspect_container(id),
                    Err(RuntimeError::NotFound(_))
                ));
            }
            Ok(())
        },
    )
}

/// Whether setuid programs then work takes a second user, see `image_layers_tests.rs`.
#[test]
fn new_privileges_are_only_possible_on_request() -> TestResult {
    in_namespaces("new_privileges_are_only_possible_on_request", |rt, tmp| {
        const SHOW: &str = "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status; \
            while read -r _ _ _ _ at options _; do [ \"$at\" = / ] && echo \"$options\"; done \
            < /proc/self/mountinfo";
        for allowed in [false, true] {
            let id = format!("allowed-{allowed}");
            let mut cfg = shell_container(tmp, &id, &format!("{SHOW}; echo ready; sleep 60"))?;
            cfg.security.allow_new_privileges = allowed;
            cfg.security.seccomp = SeccompConfig::RuntimeDefault;
            rt.run_container(cfg)?;
            let out = wait_for_output(rt, &id, "ready")?;
            let expected = format!("NoNewPrivs:\t{}\nSeccomp:\t2\n", u8::from(!allowed));
            assert!(out.starts_with(&expected), "{out}");
            assert_eq!(out.contains("nosuid"), !allowed, "{out}");
            assert!(out.contains("nodev"), "{out}");

            // The mount on the host stays as strict.
            let mounts = fs::read_to_string("/proc/self/mountinfo")?;
            let merged = format!("/{id}/overlay/merged ");
            let mount = mounts.lines().find(|line| line.contains(&merged));
            assert!(
                mount.is_some_and(|m| m.contains("nosuid,nodev")),
                "{mounts}"
            );

            for strict in [false, true] {
                let exec = ExecSpec {
                    args: ["/bin/sh", "-c", SHOW].map(String::from).to_vec(),
                    no_new_privileges: strict,
                    ..ExecSpec::default()
                };
                let out = String::from_utf8(rt.exec_in_container(&id, exec)?.stdout)?;
                let expected = u8::from(!allowed || strict);
                let expected = format!("NoNewPrivs:\t{expected}\nSeccomp:\t2\n");
                assert!(out.starts_with(&expected), "{out}");
            }
            rt.delete_container(&id, true)?;
        }
        Ok(())
    })
}

/// containerd leaves out `false`.
#[test]
fn bundles_without_the_setting_can_be_allowed_new_privileges() -> TestResult {
    let test = "bundles_without_the_setting_can_be_allowed_new_privileges";
    in_namespaces(test, |rt, tmp| {
        const SHOW: &str = "grep NoNewPrivs /proc/self/status";
        for (id, setting, allowed, expected) in [
            ("default", None, false, 1),
            ("allowed", None, true, 0),
            ("strict", Some(true), true, 1),
        ] {
            let bundle = tmp.join(id);
            fs::create_dir_all(bundle.join("rootfs"))?;
            let cfg = shell_container(tmp, id, &format!("{SHOW}; echo ready; exec sleep 60"))?;
            let spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
            let mut json = serde_json::to_value(&spec)?;
            json["process"]["noNewPrivileges"] = setting.into();
            fs::write(bundle.join("config.json"), json.to_string())?;
            rt.create_from_bundle(CreateFromBundleOpts {
                id: id.to_string(),
                bundle,
                pid_file: None,
                console_socket: None,
                systemd_cgroup: false,
                inherit_stdio: false,
                no_pivot: false,
                allow_privilege_escalation: allowed,
            })?;
            rt.start_container(id)?;
            let expected = format!("NoNewPrivs:\t{expected}\n");
            let out = wait_for_output(rt, id, "ready")?;
            assert_eq!(out, format!("{expected}ready\n"), "{id}");
            // Commands get the same, though they are started without the option.
            let exec = ExecSpec {
                args: ["/bin/sh", "-c", SHOW].map(String::from).to_vec(),
                ..ExecSpec::default()
            };
            let out = String::from_utf8(rt.exec_in_container(id, exec)?.stdout)?;
            assert_eq!(out, expected, "{id}");
            rt.delete_container(id, true)?;
        }
        Ok(())
    })
}

#[test]
fn logs_can_be_limited() -> TestResult {
    in_namespaces("logs_can_be_limited", |rt, tmp| {
        const MIB: u64 = 1 << 20;
        let rt = match rt.clone().with_log_limit(2 * MIB) {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("SKIPPED logs_can_be_limited: {err}");
                return Ok(());
            }
        };
        assert!(rt.clone().with_log_limit(0).is_err());
        let script = "head -c 9437184 /dev/zero | tr '\\0' x; echo; echo short >&2; echo end";
        for (id, sandbox) in [("limited", None), ("pods", Some("pod"))] {
            let mut cfg = shell_container(tmp, id, script)?;
            if let Some(pod) = sandbox {
                let key = "io.kubernetes.cri.sandbox-id".to_string();
                cfg.annotations.insert(key, pod.to_string());
            }
            rt.run_container(cfg)?;
            wait_for_exit(&rt, id)?;
            let logs = rt.container_logs(id)?;
            assert!(logs.contains("xxx\nend\n"), "{id}");
            let (out, err) = rt.container_log_paths(id)?;
            assert_eq!(fs::metadata(&out)?.len(), 9 * MIB + 5);
            assert_eq!(fs::read_to_string(err)?, "short\n");
            if sandbox.is_none() {
                // The limit and at most one step more.
                let kept = logs.len() as u64;
                assert!((2 * MIB..=3 * MIB + 6).contains(&kept), "{kept}");
                assert!(!logs.contains('\0'));
                assert!(fs::metadata(&out)?.blocks() * 512 < 4 * MIB);
            } else {
                assert!(logs.len() as u64 > 9 * MIB);
            }
            rt.delete_container(id, true)?;
        }
        Ok(())
    })
}

/// Containers from the first version have no record of their layers.
#[test]
fn layers_without_a_record_are_found_among_the_mounts() -> TestResult {
    in_namespaces(
        "layers_without_a_record_are_found_among_the_mounts",
        |rt, tmp| {
            let mut cfg = shell_container(tmp, "old", "exec sleep 60")?;
            let layers = [tmp.join("top"), tmp.join("layer")];
            fs::create_dir(&layers[0])?;
            cfg.image.lower_dirs = layers.to_vec();
            rt.run_container(cfg)?;
            let dir = tmp.join("state/containers/old");
            fs::remove_file(dir.join("lower_dirs.json"))?;
            assert!(rt.state_store().lower_dirs_in_use().is_err());
            assert_eq!(rt.lower_dirs_in_use()?, layers);

            // Only the container's own mount is left, as if the daemon had had a mount namespace of its
            // own that ended with it.
            let merged = dir.join("overlay/merged");
            let unmount = || Command::new("umount").arg("-l").arg(&merged).status();
            assert!(unmount()?.success());
            // It is seen at `/`, but still knows its directories.
            assert_eq!(rt.lower_dirs_in_use()?, layers);

            // Not mounted anywhere that can be seen from here, which may not be everywhere.
            rt.stop_container("old", 0)?;
            assert!(rt.lower_dirs_in_use().is_err());
            rt.delete_container("old", true)?;
            assert!(rt.lower_dirs_in_use()?.is_empty());
            Ok(())
        },
    )
}

#[test]
fn creating_fails_if_init_cannot_set_up_the_container() -> TestResult {
    in_namespaces(
        "creating_fails_if_init_cannot_set_up_the_container",
        |rt, tmp| {
            let missing = |id: &str| -> Result<ContainerCreateConfig, Box<dyn Error>> {
                let mut cfg = shell_container(tmp, id, "true")?;
                cfg.command = Some(vec!["no-such-program".to_string()]);
                Ok(cfg)
            };
            // A container created meanwhile holds copies of descriptors until it is started.
            rt.create_container(shell_container(
                tmp,
                "waiting",
                "echo ready; exec sleep 60",
            )?)?;
            let err = rt
                .create_container(missing("typo")?)
                .err()
                .ok_or("it was created")?;
            assert!(
                err.to_string()
                    .contains("'no-such-program' not found in $PATH"),
                "{err}"
            );

            let mut cfg = shell_container(tmp, "mount", "true")?;
            cfg.mounts.push(MountSpec {
                destination: "/data".to_string(),
                fs_type: "no-such-fs".to_string(),
                source: "none".to_string(),
                options: Vec::new(),
            });
            let err = rt.create_container(cfg).err().ok_or("it was created")?;
            assert!(err.to_string().contains("mount"), "{err}");
            // Nothing is left of them, so the names can be used again.
            for id in ["typo", "mount"] {
                assert!(matches!(
                    rt.inspect_container(id),
                    Err(RuntimeError::NotFound(_))
                ));
            }
            rt.create_container(shell_container(tmp, "typo", "true")?)?;
            rt.start_container("typo")?;
            assert_eq!(wait_for_exit(rt, "typo")?.exit_code, Some(0));
            rt.start_container("waiting")?;
            wait_for_output(rt, "waiting", "ready")?;
            rt.delete_container("waiting", true)?;
            Ok(())
        },
    )
}

#[test]
fn dev_has_the_usual_links() -> TestResult {
    in_namespaces("dev_has_the_usual_links", |rt, tmp| {
        let links = "for l in fd stdin stdout stderr ptmx; do echo $l=$(readlink /dev/$l); done";
        let expected = "fd=/proc/self/fd\nstdin=/proc/self/fd/0\nstdout=/proc/self/fd/1\n\
                        stderr=/proc/self/fd/2\nptmx=pts/ptmx\n";
        let mount = |destination: &str, fs_type: &str, source: &Path, options: &[&str]| MountSpec {
            destination: destination.to_string(),
            fs_type: fs_type.to_string(),
            source: source.display().to_string(),
            options: options.iter().map(|o| (*o).to_string()).collect(),
        };
        let run =
            |id: &str, script: &str, mounts: Vec<MountSpec>| -> Result<String, Box<dyn Error>> {
                let mut cfg = shell_container(tmp, id, &format!("{script}; echo ready"))?;
                cfg.mounts.extend(mounts);
                rt.run_container(cfg)?;
                let out = wait_for_output(rt, id, "ready")?;
                wait_for_exit(rt, id)?;
                rt.delete_container(id, true)?;
                Ok(out)
            };

        // The image's own `/dev` leads elsewhere and must not matter.
        let outside = tmp.join("outside");
        fs::create_dir(&outside)?;
        let layer = tmp.join("layer/dev");
        fs::create_dir_all(&layer)?;
        std::os::unix::fs::symlink(outside.join("made-by-image"), layer.join("fd"))?;
        std::os::unix::fs::symlink(&outside, layer.join("pts"))?;

        // Kubelet mounts a file below `/dev`.
        let message = tmp.join("message");
        fs::write(&message, "")?;
        let script = format!(
            "{links}; echo through > /dev/stdout; exec 3<>/dev/ptmx && ls /dev/pts; echo bye > /dev/termination-log"
        );
        let out = run(
            "plain",
            &script,
            vec![mount("/dev/termination-log", "none", &message, &["bind"])],
        )?;
        assert!(out.starts_with(expected), "{out}");
        assert!(out.contains("through\n") && out.contains("\n0\n"), "{out}");
        assert_eq!(fs::read_to_string(&message)?, "bye\n");

        // As in containerd's bundles, with a file of the bundle's in the place of a link.
        let tmpfs = mount(
            "/dev/",
            "tmpfs",
            Path::new("tmpfs"),
            &["nosuid", "mode=755"],
        );
        let own = mount("/dev/stdin", "bind", &message, &["bind"]);
        let out = run(
            "bundle",
            &format!("{links}; cat /dev/stdin; test -c /dev/null && echo null"),
            vec![tmpfs, own],
        )?;
        assert!(
            out.starts_with(&expected.replace("/proc/self/fd/0", "")),
            "{out}"
        );
        assert!(out.contains("bye\nnull\n"), "{out}");

        // A directory of the host's as `/dev` gets nothing but a private devpts, if it has a place for one.
        let host_dev = tmp.join("host-dev");
        fs::create_dir_all(host_dev.join("pts"))?;
        // Needed to mask paths, and always there on a host.
        fs::write(host_dev.join("null"), "")?;
        let bind = mount("/dev", "bind", &host_dev, &["rbind"]);
        let out = run("host", "ls /dev; ls /dev/pts", vec![bind])?;
        assert_eq!(out, "null\npts\nptmx\nready\n");
        assert_eq!(fs::read_dir(&host_dev)?.count(), 2);

        // Nor does a volume that a link in the image puts there.
        std::os::unix::fs::symlink("/dev", tmp.join("layer/data"))?;
        let volume = tmp.join("volume");
        fs::create_dir(&volume)?;
        fs::write(volume.join("null"), "")?;
        let out = run(
            "volume",
            "ls /dev",
            vec![mount("/data", "bind", &volume, &["bind"])],
        )?;
        assert_eq!(out, "null\nready\n");
        assert_eq!(fs::read_dir(&volume)?.count(), 1);
        assert_eq!(fs::read_dir(&outside)?.count(), 0);

        // The log is complete, and writing to the link does not empty it.
        let out = run("bulk", "seq 100000; echo through > /dev/stdout", Vec::new())?;
        let expected: String = (1..=100_000).map(|n| format!("{n}\n")).collect();
        assert!(out == expected + "through\nready\n", "{} bytes", out.len());
        Ok(())
    })
}

/// Pretends that the host has AppArmor and SELinux by mounting over what the runtime looks at. The
/// kernel then refuses the profile and the label only in the new process, right before it runs the
/// command. That must not go ahead unconfined.
#[test]
fn nothing_runs_if_the_kernel_refuses_its_confinement() -> TestResult {
    if Path::new("/proc/self/attr/exec").exists() && fs::read("/proc/self/attr/current").is_ok() {
        eprintln!("SKIPPED nothing_runs_if_the_kernel_refuses_its_confinement: needs a host without these modules");
        return Ok(());
    }
    in_namespaces(
        "nothing_runs_if_the_kernel_refuses_its_confinement",
        |rt, tmp| {
            let bundle = |id: &str,
                          key: &str,
                          value: &str|
             -> Result<CreateFromBundleOpts, Box<dyn Error>> {
                let bundle = tmp.join(id);
                fs::create_dir_all(bundle.join("rootfs"))?;
                let cfg = shell_container(tmp, id, "echo ready; exec sleep 60")?;
                let mut json = serde_json::to_value(OciSpec::from_image_and_config(
                    &cfg,
                    bundle.join("rootfs"),
                )?)?;
                json["process"][key] = value.into();
                fs::write(bundle.join("config.json"), json.to_string())?;
                Ok(CreateFromBundleOpts {
                    id: id.to_string(),
                    bundle,
                    pid_file: None,
                    console_socket: None,
                    systemd_cgroup: false,
                    inherit_stdio: false,
                    no_pivot: false,
                    allow_privilege_escalation: false,
                })
            };
            let default_profile = ("apparmorProfile", "cri-containerd.apparmor.d");
            let label = ("selinuxLabel", "system_u:system_r:container_t:s0:c1,c2");
            // Runs, as this host has no AppArmor yet. A label is refused outright.
            rt.create_from_bundle(bundle("before", default_profile.0, default_profile.1)?)?;
            rt.start_container("before")?;
            wait_for_output(rt, "before", "ready")?;
            assert!(rt
                .create_from_bundle(bundle("label", label.0, label.1)?)
                .is_err());

            for dir in ["/sys/module", "/sys/fs"] {
                assert!(Command::new("mount")
                    .args(["-t", "tmpfs", "fake", dir])
                    .status()?
                    .success());
            }
            fs::create_dir_all("/sys/module/apparmor/parameters")?;
            fs::write("/sys/module/apparmor/parameters/enabled", "Y\n")?;
            fs::create_dir_all("/sys/fs/selinux")?;
            fs::write("/sys/fs/selinux/enforce", "1")?;
            fs::create_dir_all("/sys/fs/cgroup")?;

            let shell = |script: &str| ExecSpec {
                args: ["/bin/sh", "-c", script].map(String::from).to_vec(),
                ..ExecSpec::default()
            };
            let exec = rt.exec_in_container("before", shell("echo ran"))?;
            assert_eq!((exec.stdout.as_slice(), exec.exit_code), (&b""[..], 127));
            assert!(
                String::from_utf8_lossy(&exec.stderr).contains("cri-containerd.apparmor.d")
                    || String::from_utf8_lossy(&exec.stderr).contains("attr/exec")
            );
            let detached = ExecAttachOpts {
                detach: true,
                ..Default::default()
            };
            assert!(rt
                .exec_attached("before", shell("echo ran"), detached)
                .is_err());

            for (id, (key, value)) in [("apparmor", default_profile), ("selinux", label)] {
                // Only init notices, but creating the container fails, and says why.
                let err = rt
                    .create_from_bundle(bundle(id, key, value)?)
                    .err()
                    .ok_or("it was created")?;
                assert!(
                    err.to_string().contains(value) || err.to_string().contains("attr/exec"),
                    "{err}"
                );
                assert!(matches!(
                    rt.inspect_container(id),
                    Err(RuntimeError::NotFound(_))
                ));
            }
            Ok(())
        },
    )
}

#[test]
fn containers_share_the_pid_namespace_of_a_pause_container() -> TestResult {
    in_namespaces(
        "containers_share_the_pid_namespace_of_a_pause_container",
        |rt, tmp| {
            let pause = rt.run_pause_container("pod")?;
            let pause_pid = pause.pid.ok_or("no PID")?;
            let namespace = |state: &OciState| {
                fs::read_link(format!("/proc/{}/ns/pid", state.pid.unwrap_or(0)))
            };
            let shared = |id: &str, script: &str| -> Result<OciState, Box<dyn Error>> {
                let mut cfg = shell_container(tmp, id, script)?;
                cfg.pid_namespace_of = Some("pod".to_string());
                Ok(rt.run_container(cfg)?)
            };

            let first = shared("first", "echo ready; exec sleep 54321")?;
            wait_for_output(rt, "first", "ready")?;
            assert_eq!(namespace(&first)?, namespace(&pause)?);
            assert_ne!(namespace(&first)?, fs::read_link("/proc/self/ns/pid")?);
            // It sees the others, and cannot end the pause process.
            let script =
                "for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline; echo; done; kill -9 1; \
                      (sleep 0.2 & exec true); sleep 1; grep -h '^State' /proc/[0-9]*/status; \
                      sleep 65431 & echo all-''done; while [ ! -e /end ]; do sleep 0.05; done";
            shared("second", script)?;
            // Not as in the script, which is in the output as well.
            let out = wait_for_output(rt, "second", "all-done")?;
            assert!(
                out.contains("/pause") && out.contains("sleep 54321"),
                "{out}"
            );
            assert!(
                !out.contains("zombie"),
                "the pause process must reap orphans: {out}"
            );
            assert!(fs::read_link(format!("/proc/{pause_pid}/exe"))?.ends_with("pause"));

            // What a container leaves running does not end by itself here. A tmpfs does not list the
            // processes in a cgroup, so the test does.
            let in_cgroup = |id: &str, pids: &[u32]| -> TestResult {
                let procs = rt
                    .inspect_container(id)?
                    .cgroup_path
                    .ok_or("no cgroup")?
                    .join("cgroup.procs");
                let lines: Vec<String> = pids.iter().map(u32::to_string).collect();
                Ok(fs::write(procs, lines.join("\n"))?)
            };
            let leftover = wait_for_process("sleep\x0065431")?;
            in_cgroup("second", &[leftover])?;
            // Not through `exec`, which would overwrite that file.
            fs::write(
                rt.inspect_container("second")?
                    .overlay_merged
                    .ok_or("no rootfs")?
                    .join("end"),
                "",
            )?;
            assert_eq!(wait_for_exit(rt, "second")?.exit_code, Some(0));
            wait_until_gone("sleep\x0065431")?;
            assert!(
                find_process("sleep\x0054321").is_some(),
                "another container was hit"
            );

            // Without the monitor, as if it had been killed, stopping and deleting do the same.
            for (script, delete) in [
                ("sleep 65432 & echo ready", false),
                ("sleep 65433 & echo ready", true),
            ] {
                let id = if delete { "deleted" } else { "stopped" };
                shared(id, script)?;
                wait_for_output(rt, id, "ready")?;
                wait_for_exit(rt, id)?;
                let needle = script[..11].replace(' ', "\0");
                in_cgroup(id, &[wait_for_process(&needle)?])?;
                if delete {
                    rt.delete_container(id, true)?;
                } else {
                    rt.stop_container(id, 1)?;
                }
                assert!(
                    find_process(&needle).is_none(),
                    "{id}: {needle} is still running"
                );
            }

            // The namespace ends with the pause process, and nothing can join it any more.
            rt.stop_container("pod", 0)?;
            assert_eq!(wait_for_exit(rt, "first")?.exit_code, Some(128 + 9));
            assert!(
                matches!(shared("late", "true"), Err(err) if err.to_string().contains("not running"))
            );
            for id in ["first", "second", "stopped", "pod"] {
                rt.delete_container(id, true)?;
            }
            Ok(())
        },
    )
}

/// Receive a descriptor as containerd's shim does.
#[allow(unsafe_code)]
fn receive_file(listener: &UnixListener) -> Result<fs::File, Box<dyn Error>> {
    let (socket, _) = listener.accept()?;
    let mut byte = [0u8; 1];
    let mut control = [0u64; 8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: all pointers in `msg` lead to live buffers of the given sizes.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control);
        if libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null() || (*header).cmsg_type != libc::SCM_RIGHTS {
            return Err("no descriptor was sent".into());
        }
        Ok(fs::File::from_raw_fd(
            libc::CMSG_DATA(header)
                .cast::<libc::c_int>()
                .read_unaligned(),
        ))
    }
}

/// Reap an orphan that this process adopted and return its exit code.
#[allow(unsafe_code)]
fn reap(pid: i32) -> Result<i32, Box<dyn Error>> {
    let mut status = 0;
    // SAFETY: `status` is valid to write to.
    if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(libc::WEXITSTATUS(status))
}

/// containerd runs `exec --detach --pid-file`, with `--console-socket` for a terminal. Its shim
/// then waits for the process in the PID file, which it must have adopted.
#[test]
fn detached_exec_is_left_to_the_caller() -> TestResult {
    in_namespaces("detached_exec_is_left_to_the_caller", |rt, tmp| {
        rt.run_container(shell_container(tmp, "attach", "echo ready; exec sleep 60")?)?;
        wait_for_output(rt, "attach", "ready")?;
        let shell = |script: &str| ExecSpec {
            args: ["/bin/sh", "-c", script].map(String::from).to_vec(),
            ..ExecSpec::default()
        };
        let pid_file = tmp.join("run/exec.pid");
        let detached = || ExecAttachOpts {
            pid_file: Some(pid_file.clone()),
            detach: true,
            ..Default::default()
        };
        let pid = || -> Result<i32, Box<dyn Error>> { Ok(fs::read_to_string(&pid_file)?.parse()?) };

        assert_eq!(
            rt.exec_attached("attach", shell("exit 4"), ExecAttachOpts::default())?,
            4
        );

        // Returns while the command runs, which is in the container and in its cgroup.
        assert_eq!(
            rt.exec_attached(
                "attach",
                shell("[ $(cat /proc/1/comm) = sleep ] && sleep 1; exit 5"),
                detached()
            )?,
            0
        );
        assert!(Path::new(&format!("/proc/{}", pid()?)).exists());
        assert_eq!(reap(pid()?)?, 5);

        let socket = tmp.join("console.sock");
        let listener = UnixListener::bind(&socket)?;
        let mut spec = shell(
            "test -t 0 && test -t 1 && tty; read line < /dev/tty; echo \"got $line\"; exit 6",
        );
        spec.terminal = true;
        let opts = ExecAttachOpts {
            console_socket: Some(socket),
            ..detached()
        };
        assert_eq!(rt.exec_attached("attach", spec.clone(), opts)?, 0);
        let mut terminal = receive_file(&listener)?;
        terminal.write_all(b"hello\n")?;
        let mut shown = Vec::new();
        // Reading fails once no process has the terminal open.
        let _ = terminal.read_to_end(&mut shown);
        let shown = String::from_utf8_lossy(&shown);
        assert!(
            shown.contains("/dev/pts/0") && shown.contains("got hello"),
            "{shown}"
        );
        assert_eq!(reap(pid()?)?, 6);

        // As runc: containerd learns from the exit code that the command never ran.
        fs::remove_file(&pid_file)?;
        let missing = ExecSpec {
            args: vec!["/no/such".to_string()],
            ..ExecSpec::default()
        };
        let err = rt
            .exec_attached("attach", missing, detached())
            .err()
            .ok_or("it ran")?;
        assert!(err.to_string().contains("/no/such"), "{err}");
        assert!(!pid_file.exists());
        assert!(
            rt.exec_attached("attach", spec, detached()).is_err(),
            "nobody gets the terminal"
        );
        rt.delete_container("attach", true)?;
        Ok(())
    })
}

#[test]
fn init_does_not_outlive_a_failed_creation() -> TestResult {
    in_namespaces("init_does_not_outlive_a_failed_creation", |rt, tmp| {
        let bundle = tmp.join("bundle");
        fs::create_dir_all(bundle.join("rootfs"))?;
        let cfg = shell_container(tmp, "unborn", "exec sleep 60")?;
        let spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
        fs::write(bundle.join("config.json"), serde_json::to_string(&spec)?)?;
        let created = rt.create_from_bundle(CreateFromBundleOpts {
            id: "unborn".to_string(),
            bundle,
            // A directory cannot be written, which is only noticed after the fork.
            pid_file: Some(tmp.to_path_buf()),
            console_socket: None,
            systemd_cgroup: false,
            inherit_stdio: false,
            no_pivot: false,
            allow_privilege_escalation: false,
        });
        assert!(created.is_err());
        wait_until_gone(HELPER)
    })
}

/// Nobody could delete a container that was never recorded, and its layers would stay in use.
#[test]
fn a_failed_creation_leaves_nothing_mounted() -> TestResult {
    in_namespaces("a_failed_creation_leaves_nothing_mounted", |rt, tmp| {
        let containers = rt.state_store().root().join("containers");
        let check = |failed: Result<OciState, RuntimeError>, reason: &str| -> TestResult {
            let err = failed.err().ok_or("it was created")?.to_string();
            assert!(err.contains(reason), "{err}");
            let mounts = fs::read_to_string("/proc/self/mountinfo")?;
            let mounts: Vec<_> = mounts
                .lines()
                .filter(|m| m.contains(&*containers.to_string_lossy()))
                .collect();
            assert!(mounts.is_empty(), "after {err:?}: {mounts:?}");
            assert_eq!(
                rt.state_store().lower_dirs_in_use()?,
                [""; 0].map(PathBuf::from),
                "after {err:?}"
            );
            let left: Vec<_> = fs::read_dir(&containers)?
                .flatten()
                .map(|e| e.path())
                .collect();
            assert!(left.is_empty(), "after {err:?}: {left:?}");
            assert!(
                !Path::new("/sys/fs/cgroup/kestrel.slice/failed").exists(),
                "after {err:?}"
            );
            Ok(())
        };
        type Create =
            fn(&LinuxContainerRuntime, ContainerCreateConfig) -> Result<OciState, RuntimeError>;
        let create: [Create; 2] = [
            |rt, cfg| rt.create_container(cfg),
            |rt, cfg| rt.run_container(cfg),
        ];
        for create in create {
            let cfg = || shell_container(tmp, "failed", "exec sleep 60");
            let mut invalid = cfg()?;
            invalid.resources.cpu_weight = Some(0);
            check(create(rt, invalid), "weight")?;

            let mut no_layer = cfg()?;
            no_layer.image.lower_dirs = vec![tmp.join("missing")];
            check(create(rt, no_layer), "mount failed")?;

            let mut no_namespace = cfg()?;
            no_namespace.network_namespace = Some(tmp.join("missing"));
            check(create(rt, no_namespace), "cannot open the namespace")?;

            // Only noticed after the fork, on the way into the namespaces.
            let mut no_namespace = cfg()?;
            fs::write(tmp.join("file"), "")?;
            no_namespace.network_namespace = Some(tmp.join("file"));
            check(create(rt, no_namespace), "could not enter its namespaces")?;

            // Only noticed when init already waits.
            let pids = Path::new("/sys/fs/cgroup/kestrel.slice/failed/cgroup.procs");
            fs::create_dir_all(pids)?;
            check(create(rt, cfg()?), "cgroup.procs")?;
            wait_until_gone(HELPER)?;
        }

        // The failures do not affect others, nor another attempt.
        rt.run_container(shell_container(tmp, "failed", "echo ready; exec sleep 60")?)?;
        wait_for_output(rt, "failed", "ready")?;
        assert_eq!(rt.state_store().lower_dirs_in_use()?, [tmp.join("layer")]);
        rt.delete_container("failed", true)?;
        Ok(())
    })
}

/// Deleting through a mount would empty the container's files, and leave the mount behind.
#[test]
fn nothing_is_deleted_through_a_mount() -> TestResult {
    const TEST: &str = "nothing_is_deleted_through_a_mount";
    const STATE: &str = "KESTREL_TEST_STATE";
    if let Some(state) = std::env::var_os(STATE) {
        let rt =
            LinuxContainerRuntime::open(state)?.with_helper(env!("CARGO_BIN_EXE_kestrel-init"));
        let deleted = rt.delete_container("web", true);
        let kept = rt
            .state_store()
            .container_dir("web")?
            .join("overlay/merged/kept");
        assert!(kept.exists());
        assert!(
            matches!(deleted, Err(RuntimeError::Overlay(_))),
            "{deleted:?}"
        );
        rt.inspect_container("web")?;
        return Ok(());
    }
    in_namespaces(TEST, |rt, tmp| {
        rt.run_container(shell_container(tmp, "web", "echo x > /kept; echo ready")?)?;
        wait_for_output(rt, "web", "ready")?;
        wait_for_exit(rt, "web")?;
        // In a namespace with less privileges, mounts from outside cannot be unmounted.
        let status = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount"])
            .arg(std::env::current_exe()?)
            .args(["--exact", TEST, "--nocapture"])
            .env(STATE, rt.state_store().root())
            .status()?;
        assert!(status.success());

        // As when a creation that failed in an earlier version was repeated.
        let overlay = rt.state_store().container_dir("web")?.join("overlay");
        let layout = OverlayLayout::new(overlay.clone(), vec![tmp.join("layer")]);
        LinuxOverlayBackend.mount(&layout)?;
        rt.delete_container("web", true)?;
        let mounts = fs::read_to_string("/proc/self/mountinfo")?;
        assert!(!mounts.contains("/containers/web/"), "{mounts}");
        assert!(!overlay.exists());
        Ok(())
    })
}

/// A process other than this one with `needle` in its command line.
fn find_process(needle: &str) -> Option<u32> {
    fs::read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let pid = entry.file_name().to_string_lossy().parse::<u32>().ok()?;
        let cmdline = fs::read(entry.path().join("cmdline")).unwrap_or_default();
        let found = pid != std::process::id() && String::from_utf8_lossy(&cmdline).contains(needle);
        found.then_some(pid)
    })
}

/// Like `find_process`, for one that a shell has forked but that may not have called `execve` yet.
fn wait_for_process(needle: &str) -> Result<u32, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pid) = find_process(needle) {
            return Ok(pid);
        }
        if Instant::now() > deadline {
            return Err(format!("{needle:?} is not running").into());
        }
        sleep(Duration::from_millis(10));
    }
}

/// Wait until no process but this one has `needle` in its command line.
fn wait_until_gone(needle: &str) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut found = false;
        for entry in fs::read_dir("/proc")? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            // A process may be gone by now. The command line of a zombie is empty.
            let cmdline = fs::read(format!("/proc/{name}/cmdline")).unwrap_or_default();
            let other = name
                .parse::<u32>()
                .is_ok_and(|pid| pid != std::process::id());
            found |= other && String::from_utf8_lossy(&cmdline).contains(needle);
        }
        if !found {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("a process with '{needle}' is still running").into());
        }
        sleep(Duration::from_millis(20));
    }
}

/// Read until the end or until `until` says that it is enough.
fn read_stream(
    stream: &mut dyn Read,
    until: impl Fn(&str) -> bool,
) -> Result<String, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(String::from_utf8_lossy(&data).into_owned()),
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {}
            Err(err) => return Err(err.into()),
        }
        let text = String::from_utf8_lossy(&data);
        if until(&text) {
            return Ok(text.into_owned());
        }
    }
    Err(format!("not enough in {:?}", String::from_utf8_lossy(&data)).into())
}

fn write_stream(stream: &mut dyn Write, mut data: &[u8]) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !data.is_empty() {
        match stream.write(data) {
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut && Instant::now() < deadline => {
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn shell_exec(script: &str, terminal: bool) -> ExecSpec {
    let args = ["/bin/sh", "-c", script].map(String::from).to_vec();
    ExecSpec {
        args,
        terminal,
        ..ExecSpec::default()
    }
}

#[test]
fn stdin_of_a_command_ends_with_the_client() -> TestResult {
    in_namespaces("stdin_of_a_command_ends_with_the_client", |rt, tmp| {
        rt.run_container(shell_container(tmp, "web", "echo ready; exec sleep 60")?)?;
        wait_for_output(rt, "web", "ready")?;
        let mut first = rt.start_streaming_exec("web", shell_exec("wc -c", false))?;
        // Neither a later command nor a container that waits for its start may keep it open.
        let second = rt.start_streaming_exec("web", shell_exec("sleep 60", false))?;
        rt.create_container(shell_container(tmp, "waiting", "true")?)?;

        // More than a pipe holds.
        let mut stdin = first.stdin.take().ok_or("no stdin")?;
        write_stream(&mut *stdin, &[b'x'; 300_000])?;
        drop(stdin);
        let out = read_stream(&mut *first.stdout.take().ok_or("no stdout")?, |_| false)?;
        assert_eq!(out.trim(), "300000");
        assert_eq!((first.wait)()?, 0);

        (second.cancel)();
        assert_eq!((second.wait)()?, 128 + 9);
        rt.delete_container("waiting", true)?;
        rt.delete_container("web", true)?;
        Ok(())
    })
}

#[test]
fn commands_get_a_terminal() -> TestResult {
    in_namespaces("commands_get_a_terminal", |rt, tmp| {
        rt.run_container(shell_container(tmp, "web", "echo ready; exec sleep 60")?)?;
        wait_for_output(rt, "web", "ready")?;
        let script = "tty; echo $TERM; read go; stty size; trap 'echo resized' WINCH; echo set; \
            while ! read line; do :; done; echo got $line; exit 3";
        let StreamingExecHandle {
            stdin,
            stdout,
            stderr,
            resize,
            wait,
            ..
        } = rt.start_streaming_exec("web", shell_exec(script, true))?;
        let (mut stdin, mut stdout) = (stdin.ok_or("no stdin")?, stdout.ok_or("no stdout")?);
        assert!(stderr.is_none());
        let out = read_stream(&mut *stdout, |out| out.contains("xterm"))?;
        assert!(out.contains("/dev/pts/"), "{out}");
        resize(100, 30)?;
        write_stream(&mut *stdin, b"go\n")?;
        let out = read_stream(&mut *stdout, |out| out.contains("set"))?;
        assert!(out.contains("30 100"), "{out}");
        write_stream(&mut *stdin, b"typed\n")?;
        let out = read_stream(&mut *stdout, |_| false)?;
        assert!(out.contains("got typed"), "{out}");
        assert_eq!(wait()?, 3);

        // The client leaves.
        let handle =
            rt.start_streaming_exec("web", shell_exec("trap '' HUP; sleep 987654", true))?;
        wait_for_process("987654")?;
        (handle.cancel)();
        wait_until_gone("987654")?;
        assert_eq!((handle.wait)()?, 128 + 9);

        let missing = ExecSpec {
            args: vec!["/no/such".to_string()],
            terminal: true,
            ..ExecSpec::default()
        };
        let err = rt
            .start_streaming_exec("web", missing)
            .err()
            .ok_or("it ran")?;
        assert!(err.to_string().contains("/no/such"), "{err}");
        rt.delete_container("web", true)?;
        Ok(())
    })
}

#[test]
fn commands_get_the_containers_environment_and_directory() -> TestResult {
    in_namespaces(
        "commands_get_the_containers_environment_and_directory",
        |rt, tmp| {
            let mut cfg = shell_container(tmp, "web", "echo ready; exec sleep 60")?;
            cfg.env = vec!["A=container".to_string(), "B=container".to_string()];
            cfg.cwd = Some("/usr".to_string());
            rt.run_container(cfg)?;
            wait_for_output(rt, "web", "ready")?;
            let run = |change: fn(&mut ExecSpec)| -> Result<String, Box<dyn Error>> {
                let mut spec = shell_exec("echo $A-$B-$PWD", false);
                spec.env = vec!["B=command".to_string()];
                change(&mut spec);
                Ok(String::from_utf8(
                    rt.exec_in_container("web", spec)?.stdout,
                )?)
            };
            assert_eq!(run(|_| {})?, "container-command-/usr\n");
            assert_eq!(
                run(|spec| spec.cwd = Some("/bin".to_string()))?,
                "container-command-/bin\n"
            );
            // As with the full specification that containerd passes to `kestrel-runc exec`.
            assert_eq!(run(|spec| spec.clean_env = true)?, "-command-/usr\n");
            // Programs rely on SIGPIPE to end quietly.
            let out = rt.exec_in_container(
                "web",
                shell_exec("yes | head -n 1; grep SigIgn /proc/self/status", false),
            )?;
            assert_eq!(
                String::from_utf8(out.stdout)?,
                "y\nSigIgn:\t0000000000000000\n"
            );
            assert_eq!(String::from_utf8(out.stderr)?, "");
            rt.delete_container("web", true)?;
            Ok(())
        },
    )
}

#[test]
fn clients_attach_to_stdin() -> TestResult {
    in_namespaces("clients_attach_to_stdin", |rt, tmp| {
        let start = |id: &str, stdio: ContainerStdio, script: &str| -> TestResult {
            let mut cfg = shell_container(tmp, id, script)?;
            cfg.stdio = stdio;
            rt.create_container(cfg)?;
            rt.start_container(id)?;
            Ok(())
        };
        let echo = "echo ready; while read line; do echo \"got $line\"; done; echo end";
        let stdin = ContainerStdio {
            stdin: true,
            ..ContainerStdio::default()
        };

        // Without one, it is at its end.
        start("none", ContainerStdio::default(), echo)?;
        wait_for_output(rt, "none", "end")?;

        // It stays open between clients, also with another runtime, as after a restart of the daemon.
        start("open", stdin, echo)?;
        wait_for_output(rt, "open", "ready")?;
        for text in ["one", "two"] {
            let rt = LinuxContainerRuntime::open(rt.state_store().root())?
                .with_helper(env!("CARGO_BIN_EXE_kestrel-init"));
            let mut client = rt.attach_container("open")?.stdin.ok_or("no stdin")?;
            write_stream(&mut *client, format!("{text}\n").as_bytes())?;
            drop(client);
            wait_for_output(&rt, "open", &format!("got {text}"))?;
        }
        assert!(!rt.container_logs("open")?.contains("end"));

        // It ends with the first client.
        start(
            "once",
            ContainerStdio {
                stdin_once: true,
                ..stdin
            },
            echo,
        )?;
        let mut client = rt.attach_container("once")?.stdin.ok_or("no stdin")?;
        assert!(rt.attach_container("once")?.stdin.is_none());
        write_stream(&mut *client, b"three\n")?;
        drop(client);
        assert!(wait_for_output(rt, "once", "end")?.contains("got three"));

        for id in ["none", "open", "once"] {
            rt.delete_container(id, true)?;
        }
        Ok(())
    })
}

#[test]
fn containers_run_on_a_terminal() -> TestResult {
    in_namespaces("containers_run_on_a_terminal", |rt, tmp| {
        for stdin in [true, false] {
            let mut cfg = shell_container(
                tmp,
                "tty",
                "tty; echo $TERM; echo err >&2; read line; stty size; exit 4",
            )?;
            cfg.stdio = ContainerStdio {
                terminal: true,
                stdin,
                stdin_once: true,
            };
            rt.create_container(cfg)?;
            rt.start_container("tty")?;
            let out = wait_for_output(rt, "tty", "err")?;
            assert!(out.contains("/dev/pts/0") && out.contains("xterm"), "{out}");
            let client = rt.attach_container("tty")?;
            client.resize.ok_or("no terminal")?(80, 25)?;
            // Terminals do not end with a client.
            let next = rt.attach_container("tty")?;
            assert!(next.resize.is_some());
            assert_eq!(next.stdin.is_some(), stdin);
            if let Some(mut input) = client.stdin {
                write_stream(&mut *input, b"go\n")?;
                drop(input);
                assert!(wait_for_output(rt, "tty", "25 80")?.contains("go"));
                assert_eq!(wait_for_exit(rt, "tty")?.exit_code, Some(4));
            }
            rt.delete_container("tty", true)?;
        }
        Ok(())
    })
}

#[test]
fn containers_start_in_the_cgroup_of_their_pod() -> TestResult {
    in_namespaces("containers_start_in_the_cgroup_of_their_pod", |rt, tmp| {
        let parents = [
            ("/kubepods/burstable/pod1", "kubepods/burstable/pod1/web"),
            (
                "kubepods-pod2.slice",
                "kubepods.slice/kubepods-pod2.slice/cri-web.scope",
            ),
        ];
        for (parent, dir) in parents {
            let mut cfg = shell_container(tmp, "web", "exec sleep 60")?;
            cfg.annotations.insert(
                "io.kubernetes.cri.cgroup-parent".to_string(),
                parent.to_string(),
            );
            cfg.resources
                .unified
                .insert("memory.high".to_string(), "1000000".to_string());
            let dir = Path::new("/sys/fs/cgroup").join(dir);
            let state = rt.run_container(cfg)?;
            assert_eq!(state.cgroup_path.as_deref(), Some(dir.as_path()));
            assert_eq!(fs::read_to_string(dir.join("memory.high"))?, "1000000\n");
            rt.delete_container("web", true)?;
            assert!(!dir.exists());
        }
        Ok(())
    })
}

#[test]
fn the_oom_score_applies_to_containers_and_commands() -> TestResult {
    in_namespaces(
        "the_oom_score_applies_to_containers_and_commands",
        |rt, tmp| {
            let show = "cat /proc/self/oom_score_adj";
            let mut cfg =
                shell_container(tmp, "web", &format!("{show}; echo ready; exec sleep 60"))?;
            cfg.security.oom_score_adj = Some(900);
            rt.run_container(cfg)?;
            assert_eq!(wait_for_output(rt, "web", "ready")?, "900\nready\n");
            assert_eq!(
                rt.exec_in_container("web", shell_exec(show, false))?.stdout,
                b"900\n"
            );
            rt.delete_container("web", true)?;
            Ok(())
        },
    )
}

#[test]
fn read_only_volumes_are_so_all_the_way_down() -> TestResult {
    in_namespaces("read_only_volumes_are_so_all_the_way_down", |rt, tmp| {
        let volume = tmp.join("volume");
        fs::create_dir_all(volume.join("below"))?;
        mount(&["-t", "tmpfs", "below"], &volume.join("below"))?;
        let mut cfg = shell_container(
            tmp,
            "web",
            "touch /volume/a || echo top; touch /volume/below/a || echo below; echo ready; exec sleep 60",
        )?;
        cfg.mounts.push(volume_at(&volume, &["rbind", "ro"]));
        rt.run_container(cfg)?;
        assert_eq!(wait_for_output(rt, "web", "ready")?, "top\nbelow\nready\n");
        // Only for the container.
        fs::write(volume.join("below/a"), "")?;
        rt.delete_container("web", true)?;
        Ok(())
    })
}

fn mount(args: &[&str], target: &Path) -> TestResult {
    let status = Command::new("mount").args(args).arg(target).status()?;
    assert!(status.success(), "mount {args:?}");
    Ok(())
}

fn volume_at(source: &Path, options: &[&str]) -> MountSpec {
    MountSpec {
        destination: "/volume".to_string(),
        fs_type: "none".to_string(),
        source: source.display().to_string(),
        options: options.iter().map(|option| (*option).to_string()).collect(),
    }
}

#[test]
fn mounts_travel_as_volumes_ask() -> TestResult {
    in_namespaces("mounts_travel_as_volumes_ask", |rt, tmp| {
        let volume = tmp.join("volume");
        fs::create_dir_all(&volume)?;
        mount(&["-t", "tmpfs", "volume"], &volume)?;
        for (name, both_ways, ok) in [
            ("--make-private", false, false),
            ("--make-shared", true, true),
        ] {
            mount(&[name], &volume)?;
            assert_eq!(
                rt.check_mount_propagation(&volume.join("."), both_ways)
                    .is_ok(),
                ok,
                "{name}"
            );
        }
        for dir in ["host", "inside"] {
            fs::create_dir_all(volume.join(dir))?;
        }
        let script = "echo ready; read go; ls /volume/host; \
            mount -t tmpfs in /volume/inside && touch /volume/inside/b; echo done; exec sleep 60";
        for (option, comes_in, goes_out) in [
            ("rprivate", false, false),
            ("rslave", true, false),
            ("rshared", true, true),
        ] {
            let before = fs::read_to_string("/proc/self/mountinfo")?;
            let mut cfg = shell_container(tmp, "web", script)?;
            cfg.stdio.stdin = true;
            cfg.security.cap_add = vec!["SYS_ADMIN".to_string()];
            cfg.mounts.push(volume_at(&volume, &["rbind", option]));
            rt.run_container(cfg)?;
            wait_for_output(rt, "web", "ready")?;
            mount(&["-t", "tmpfs", "host"], &volume.join("host"))?;
            fs::write(volume.join("host/a"), "")?;
            let mut stdin = rt.attach_container("web")?.stdin.ok_or("no stdin")?;
            write_stream(&mut *stdin, b"go\n")?;
            let out = wait_for_output(rt, "web", "done")?;
            assert_eq!(out.contains("a\n"), comes_in, "{option}: {out}");
            assert_eq!(volume.join("inside/b").exists(), goes_out, "{option}");
            for dir in ["host", "inside"] {
                let _ = Command::new("umount")
                    .arg(volume.join(dir))
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            rt.delete_container("web", true)?;
            // Nothing else has reached the host, nor been unmounted there.
            assert_eq!(
                fs::read_to_string("/proc/self/mountinfo")?,
                before,
                "{option}"
            );
        }
        Ok(())
    })
}

#[test]
fn what_interrupted_creations_left_is_removed() -> TestResult {
    in_namespaces("what_interrupted_creations_left_is_removed", |rt, tmp| {
        rt.run_container(shell_container(tmp, "web", "echo ready; exec sleep 60")?)?;
        rt.create_container(shell_container(tmp, "left", "true")?)?;
        // As if the daemon had been killed before it saved the state.
        let pid = rt.inspect_container("left")?.pid.ok_or("no pid")?;
        rt.kill_container("left", 9, false)?;
        wait_for_exit(rt, "left")?;
        assert!(!Path::new("/proc")
            .join(pid.to_string())
            .join("root")
            .exists());
        let dir = rt.state_store().container_dir("left")?;
        fs::remove_file(dir.join("state.json"))?;
        rt.clean_up_unfinished()?;
        assert!(!dir.exists());
        assert_eq!(rt.state_store().lower_dirs_in_use()?.len(), 1);
        rt.exec_in_container("web", shell_exec("true", false))?;
        rt.delete_container("web", true)?;
        Ok(())
    })
}

#[test]
fn a_failed_bundle_creation_leaves_nothing() -> TestResult {
    in_namespaces("a_failed_bundle_creation_leaves_nothing", |rt, tmp| {
        let bundle = tmp.join("bundle");
        fs::create_dir_all(bundle.join("rootfs"))?;
        fs::write(
            bundle.join("config.json"),
            r#"{ "process": { "args": ["/bin/true"], "cwd": "/" }, "root": { "path": "rootfs" },
                "linux": { "cgroupsPath": "/pods/failed",
                    "namespaces": [{ "type": "mount" }, { "type": "network", "path": "/no/such" }] } }"#,
        )?;
        let opts = CreateFromBundleOpts {
            id: "failed".to_string(),
            bundle,
            pid_file: None,
            console_socket: None,
            systemd_cgroup: false,
            inherit_stdio: false,
            no_pivot: false,
            allow_privilege_escalation: false,
        };
        let err = rt.create_from_bundle(opts).err().ok_or("it was created")?;
        assert!(err.to_string().contains("/no/such"), "{err}");
        assert!(!rt.state_store().container_dir("failed")?.exists());
        assert!(!Path::new("/sys/fs/cgroup/pods/failed").exists());
        Ok(())
    })
}

#[test]
fn commands_do_not_run_outside_the_containers_cgroup() -> TestResult {
    in_namespaces(
        "commands_do_not_run_outside_the_containers_cgroup",
        |rt, tmp| {
            let state =
                rt.run_container(shell_container(tmp, "web", "echo ready; exec sleep 60")?)?;
            wait_for_output(rt, "web", "ready")?;
            // Refuses to be written, also by root.
            let procs = state.cgroup_path.ok_or("no cgroup")?.join("cgroup.procs");
            fs::remove_file(&procs)?;
            fs::create_dir(&procs)?;
            let started = rt.exec_in_container("web", shell_exec("echo ran", false));
            assert!(started.is_err(), "{started:?}");
            fs::remove_dir(&procs)?;
            rt.exec_in_container("web", shell_exec("true", false))?;
            rt.delete_container("web", true)?;
            Ok(())
        },
    )
}

#[allow(unsafe_code)]
fn exchange(a: &CStr, b: &CStr) {
    let (cwd, flags) = (libc::AT_FDCWD, libc::RENAME_EXCHANGE);
    // SAFETY: both paths are NUL-terminated.
    let rc = unsafe { libc::syscall(libc::SYS_renameat2, cwd, a.as_ptr(), cwd, b.as_ptr(), flags) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

/// As another container that shares the volume could do.
#[test]
fn a_volume_that_changes_does_not_lead_mounts_to_the_host() -> TestResult {
    in_namespaces(
        "a_volume_that_changes_does_not_lead_mounts_to_the_host",
        |rt, tmp| {
            let volume = tmp.join("volume");
            let host = tmp.join("host");
            fs::create_dir_all(volume.join("dir"))?;
            fs::create_dir(&host)?;
            std::os::unix::fs::symlink(&host, volume.join("link"))?;
            let name = |name| CString::new(volume.join(name).into_os_string().into_vec());
            let (dir, link) = (name("dir")?, name("link")?);
            let stop = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|scope| -> TestResult {
                scope.spawn(|| {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        exchange(&dir, &link);
                    }
                });
                let run = || -> TestResult {
                    for _ in 0..60 {
                        let mut cfg = shell_container(tmp, "web", "true")?;
                        cfg.mounts.push(volume_at(&volume, &["rbind"]));
                        for i in 0..20 {
                            cfg.mounts.push(MountSpec {
                                destination: format!("/volume/dir/{i}"),
                                fs_type: "tmpfs".to_string(),
                                source: "tmpfs".to_string(),
                                options: Vec::new(),
                            });
                        }
                        // It may fail while the volume changes.
                        if rt.create_container(cfg).is_ok() {
                            rt.delete_container("web", true)?;
                        }
                        if fs::read_dir(&host)?.next().is_some() {
                            return Err("something was created on the host".into());
                        }
                    }
                    Ok(())
                };
                let result = run();
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                result
            })
        },
    )
}

/// Bundles of containerd ask for `cgroup`, also on hosts that only have version 2.
#[test]
fn bundles_get_the_cgroups_of_version_2() -> TestResult {
    in_namespaces("bundles_get_the_cgroups_of_version_2", |rt, tmp| {
        let bundle = tmp.join("bundle");
        fs::create_dir_all(bundle.join("rootfs"))?;
        let script = "grep ' /sys/fs/cgroup ' /proc/self/mountinfo; echo ready; exec sleep 60";
        let mut cfg = shell_container(tmp, "bundled", script)?;
        cfg.namespaces.push(NamespaceType::Cgroup);
        cfg.namespaces.dedup();
        let spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
        let mut json = serde_json::to_value(&spec)?;
        let mounts = json["mounts"].as_array_mut().ok_or("no mounts")?;
        mounts.retain(|mount| mount["destination"] != "/sys/fs/cgroup");
        mounts.push(
            serde_json::json!({ "destination": "/sys/fs/cgroup", "type": "cgroup",
            "source": "cgroup", "options": ["nosuid", "noexec", "nodev", "relatime", "ro"] }),
        );
        fs::write(bundle.join("config.json"), json.to_string())?;
        rt.create_from_bundle(CreateFromBundleOpts {
            id: "bundled".to_string(),
            bundle,
            pid_file: None,
            console_socket: None,
            systemd_cgroup: false,
            inherit_stdio: false,
            no_pivot: false,
            allow_privilege_escalation: false,
        })?;
        rt.start_container("bundled")?;
        let out = wait_for_output(rt, "bundled", "ready")?;
        assert!(out.contains(" - cgroup2 "), "{out}");
        rt.kill_container("bundled", 9, false)?;
        Ok(())
    })
}

#[test]
fn images_can_have_many_layers() -> TestResult {
    in_namespaces("images_can_have_many_layers", |rt, tmp| {
        let mut cfg = shell_container(tmp, "web", "ls /layers | wc -l; echo ready; exec sleep 60")?;
        for i in 0..126 {
            let layer = tmp.join(format!("{i:064}"));
            fs::create_dir_all(layer.join("layers"))?;
            fs::write(layer.join("layers").join(i.to_string()), "")?;
            cfg.image.lower_dirs.push(layer);
        }
        rt.run_container(cfg)?;
        assert_eq!(wait_for_output(rt, "web", "ready")?, "126\nready\n");
        rt.delete_container("web", true)?;
        Ok(())
    })
}

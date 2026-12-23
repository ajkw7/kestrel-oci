use kestrel_daemon::proto::v1::{
    runtime_service_client::RuntimeServiceClient, ContainerLogsRequest, ContainerStatsRequest,
    DeleteContainerRequest, HealthRequest, InspectContainerRequest, ListContainersRequest,
    ListImagesRequest, NamespacePolicy, PullImageRequest, RemoveImageRequest, ResourceLimits,
    RunContainerRequest, SimulateCrashRequest,
};
use kestrel_daemon::{
    start_server, BoundEndpoint, KestrelRuntimeService, ListenEndpoint, RuntimeBackend,
};
use kestrel_oci::{ContainerConfig, ImageStore, MockImageFile, MockRegistry};
use kestrel_runtime::SimulatedContainerRuntime;
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::watch;

#[tokio::test]
async fn grpc_tcp_full_runtime_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, reg_handle) = MockRegistry::start(false).await?;
    registry
        .publish_image(
            "acme/app",
            "v1",
            ContainerConfig {
                entrypoint: Some(vec!["/bin/app".to_string()]),
                ..ContainerConfig::default()
            },
            vec![vec![MockImageFile::text("app/version", "v1\n")]],
        )
        .await?;

    let tmp = TempDir::new()?;
    let image_store = ImageStore::open(tmp.path().join("images"))?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let svc = KestrelRuntimeService::new(image_store, RuntimeBackend::Simulated(rt));

    let (tx, rx) = watch::channel(false);
    let (bound, srv_handle) =
        start_server(ListenEndpoint::parse("tcp://127.0.0.1:0")?, svc, rx).await?;

    let addr = match bound {
        BoundEndpoint::Tcp(a) => format!("http://{a}"),
        #[cfg(unix)]
        BoundEndpoint::Unix(_) => return Err("unexpected unix endpoint".into()),
    };

    let mut client = RuntimeServiceClient::connect(addr).await?;

    let health = client.health(HealthRequest {}).await?.into_inner();
    assert_eq!(health.status, "SERVING");
    assert_eq!(health.runtime_mode, "simulated");

    let img_ref = format!("{}/acme/app:v1", registry.registry_host());
    let pulled = client
        .pull_image(PullImageRequest {
            image: img_ref.clone(),
            insecure_http: true,
            os: "linux".to_string(),
            architecture: "amd64".to_string(),
            variant: None,
        })
        .await?
        .into_inner();
    assert!(pulled.image.is_some());

    let images = client.list_images(ListImagesRequest {}).await?.into_inner();
    assert_eq!(images.images.len(), 1);

    let mut annotations = HashMap::new();
    annotations.insert("kestrel.io/workload".to_string(), "default/app".to_string());

    let run = client
        .run_container(RunContainerRequest {
            id: "ctr-1".to_string(),
            image: img_ref.clone(),
            command: Vec::new(),
            has_command: false,
            args: Vec::new(),
            has_args: false,
            env: vec!["ENV=test".to_string()],
            cwd: None,
            hostname: Some("app-0".to_string()),
            resources: Some(ResourceLimits {
                cpu: Some("250m".to_string()),
                memory: Some("128Mi".to_string()),
                pids_max: Some(32),
            }),
            namespaces: Some(NamespacePolicy {
                pid: true,
                mount: true,
                ipc: true,
                uts: true,
                network: true,
                rootless: false,
            }),
            mounts: Vec::new(),
            readonly_rootfs: false,
            annotations,
            insecure_http: true,
        })
        .await?
        .into_inner();
    let state = run.state.ok_or("missing container state")?;
    assert_eq!(state.status, "running");

    let listed = client
        .list_containers(ListContainersRequest {
            include_stopped: false,
        })
        .await?
        .into_inner();
    assert_eq!(listed.containers.len(), 1);

    let inspected = client
        .inspect_container(InspectContainerRequest {
            id: "ctr-1".to_string(),
        })
        .await?
        .into_inner();
    assert_eq!(inspected.state.ok_or("missing state")?.id, "ctr-1");

    let logs = client
        .container_logs(ContainerLogsRequest {
            id: "ctr-1".to_string(),
        })
        .await?
        .into_inner();
    assert!(logs.logs.contains("ctr-1"));

    let stats = client
        .container_stats(ContainerStatsRequest {
            id: "ctr-1".to_string(),
        })
        .await?
        .into_inner();
    assert_eq!(stats.pids_current, 1);

    let crashed = client
        .simulate_crash(SimulateCrashRequest {
            id: "ctr-1".to_string(),
            exit_code: 137,
        })
        .await?
        .into_inner();
    let crashed_state = crashed.state.ok_or("missing crashed state")?;
    assert_eq!(crashed_state.status, "stopped");
    assert_eq!(crashed_state.exit_code, Some(137));

    client
        .delete_container(DeleteContainerRequest {
            id: "ctr-1".to_string(),
            force: true,
        })
        .await?;

    let after_del = client
        .list_containers(ListContainersRequest {
            include_stopped: true,
        })
        .await?
        .into_inner();
    assert!(after_del.containers.is_empty());

    client
        .remove_image(RemoveImageRequest { image: img_ref })
        .await?;
    let images_after = client.list_images(ListImagesRequest {}).await?.into_inner();
    assert!(images_after.images.is_empty());

    let _ = tx.send(true);
    srv_handle.await??;
    reg_handle.abort();
    Ok(())
}

/// The runtime starts `kestreld` anew as its helper, which must happen before anything else.
#[cfg(target_os = "linux")]
#[test]
fn the_daemon_can_be_the_helper() -> Result<(), Box<dyn std::error::Error>> {
    // Without its socket.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kestreld"))
        .args(["kestrel-container-helper", "c1"])
        .stdin(std::process::Stdio::null())
        .output()?;
    assert_eq!(out.status.code(), Some(126));
    assert!(
        String::from_utf8_lossy(&out.stderr).starts_with("[kestrel] "),
        "{out:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
struct Daemon(std::process::Child, String);

#[cfg(target_os = "linux")]
impl Daemon {
    /// Starts a real `kestreld`, which is its own helper.
    async fn start(
        state: &std::path::Path,
    ) -> Result<(Self, RuntimeServiceClient<tonic::transport::Channel>), Box<dyn std::error::Error>>
    {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_kestreld"))
            .args(["--disable-cri", "--listen"])
            .arg(format!("tcp://127.0.0.1:{port}"))
            .arg("--state-dir")
            .arg(state)
            .stdout(std::process::Stdio::null())
            .spawn()?;
        let daemon = Self(child, format!("http://127.0.0.1:{port}"));
        for _ in 0..200 {
            if let Ok(client) = RuntimeServiceClient::connect(daemon.1.clone()).await {
                return Ok((daemon, client));
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Err("kestreld does not answer".into())
    }
}

#[cfg(target_os = "linux")]
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_real_daemon_runs_containers_that_outlive_it() -> Result<(), Box<dyn std::error::Error>> {
    // Again in namespaces of its own, where it may mount without root.
    const INNER: &str = "KESTREL_TEST_IN_NAMESPACES";
    if std::env::var_os(INNER).is_none() {
        let unshare = "--user --map-root-user --mount --pid --fork --kill-child --mount-proc";
        let unshare = || {
            let mut command = std::process::Command::new("unshare");
            command.args(unshare.split(' '));
            command
        };
        if !unshare().arg("true").status().is_ok_and(|s| s.success()) {
            eprintln!("SKIPPED: unprivileged user namespaces are not available");
            return Ok(());
        }
        let test = "a_real_daemon_runs_containers_that_outlive_it";
        let status = unshare()
            .arg(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(INNER, "1")
            .status()?;
        assert!(status.success(), "failed inside the namespaces");
        return Ok(());
    }
    let mounted = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "cgroup", "/sys/fs/cgroup"])
        .status()?;
    assert!(mounted.success());

    let (registry, reg_handle) = MockRegistry::start(false).await?;
    registry
        .publish_image(
            "acme/app",
            "v1",
            ContainerConfig::default(),
            vec![vec![MockImageFile::text("app/version", "v1\n")]],
        )
        .await?;
    let tmp = TempDir::new()?;
    let (daemon, mut client) = Daemon::start(tmp.path()).await?;
    let mounts = ["/bin", "/usr", "/lib", "/lib64"]
        .into_iter()
        .filter(|dir| std::path::Path::new(dir).exists())
        .map(|dir| kestrel_daemon::proto::v1::MountSpec {
            source: dir.to_string(),
            destination: dir.to_string(),
            fs_type: "bind".to_string(),
            options: vec!["rbind".to_string()],
        })
        .collect();
    let script = "cat /app/version; while [ ! -e /go ]; do sleep 0.05; done; echo later; exit 7";
    client
        .run_container(RunContainerRequest {
            id: "ctr-1".to_string(),
            image: format!("{}/acme/app:v1", registry.registry_host()),
            command: ["/bin/sh", "-c", script].map(String::from).to_vec(),
            has_command: true,
            namespaces: Some(NamespacePolicy {
                pid: true,
                mount: true,
                ipc: true,
                uts: true,
                network: true,
                rootless: false,
            }),
            mounts,
            insecure_http: true,
            ..RunContainerRequest::default()
        })
        .await?;
    let inspect = InspectContainerRequest {
        id: "ctr-1".to_string(),
    };
    let state = client.inspect_container(inspect.clone()).await?;
    let state = state.into_inner().state.ok_or("missing state")?;
    assert_eq!(state.status, "running");

    // The monitor goes on without `kestreld`, and keeps the output and the exit code.
    drop(daemon);
    let pid = state.pid.ok_or("missing PID")?;
    std::fs::write(format!("/proc/{pid}/root/go"), "")?;
    let (_daemon, mut client) = Daemon::start(tmp.path()).await?;
    for _ in 0..200 {
        let state = client.inspect_container(inspect.clone()).await?;
        let state = state.into_inner().state.ok_or("missing state")?;
        if state.status == "stopped" {
            assert_eq!(state.exit_code, Some(7));
            let request = ContainerLogsRequest {
                id: "ctr-1".to_string(),
            };
            let logs = client.container_logs(request).await?.into_inner().logs;
            assert_eq!(logs, "v1\nlater\n");
            client
                .delete_container(DeleteContainerRequest {
                    id: "ctr-1".to_string(),
                    force: true,
                })
                .await?;
            reg_handle.abort();
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Err("the container does not end".into())
}

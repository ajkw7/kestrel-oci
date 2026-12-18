use kestrel_daemon::proto::v1::{
    runtime_service_client::RuntimeServiceClient, ContainerLogsRequest, ContainerStatsRequest,
    DeleteContainerRequest, HealthRequest, InspectContainerRequest, ListContainersRequest,
    ListImagesRequest, NamespacePolicy, PullImageRequest, RemoveImageRequest, ResourceLimits,
    RunContainerRequest, SimulateCrashRequest,
};
use kestrel_daemon::{start_server, BoundEndpoint, KestrelRuntimeService, ListenEndpoint, RuntimeBackend};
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

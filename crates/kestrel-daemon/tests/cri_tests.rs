use kestrel_daemon::proto::cri_v1::{
    image_service_client::ImageServiceClient, runtime_service_client::RuntimeServiceClient,
    ContainerConfig, ContainerFilter, ContainerMetadata, ContainerState, ContainerStatsRequest,
    CreateContainerRequest, ExecSyncRequest, ImageFsInfoRequest, ImageSpec, ImageStatusRequest,
    LinuxContainerConfig, LinuxContainerResources, ListContainersRequest, ListImagesRequest,
    ListPodSandboxRequest, PodSandboxConfig, PodSandboxMetadata, PodSandboxState,
    PodSandboxStatsRequest, PodSandboxStatusRequest, PullImageRequest, RemoveContainerRequest,
    RemoveImageRequest, RemovePodSandboxRequest, RunPodSandboxRequest, StartContainerRequest,
    StatusRequest, StopContainerRequest, StopPodSandboxRequest, UpdateContainerResourcesRequest,
    VersionRequest,
};
use kestrel_daemon::proto::v1::{runtime_service_client::RuntimeServiceClient as KestrelClient, HealthRequest};
use kestrel_daemon::{
    start_server_with_cri, BoundEndpoint, KestrelCriService, KestrelRuntimeService, ListenEndpoint,
    RuntimeBackend,
};
use kestrel_oci::{ContainerConfig as OciContainerConfig, ImageStore, MockImageFile, MockRegistry};
use kestrel_runtime::SimulatedContainerRuntime;
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::watch;

#[tokio::test]
async fn cri_v1_full_lifecycle_coexists_with_kestrel_service() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, reg_handle) = MockRegistry::start(false).await?;
    registry
        .publish_image(
            "acme/criapp",
            "v1",
            OciContainerConfig {
                entrypoint: Some(vec!["/bin/criapp".to_string()]),
                ..OciContainerConfig::default()
            },
            vec![vec![MockImageFile::text("app/info", "cri-v1\n")]],
        )
        .await?;

    let tmp = TempDir::new()?;
    let image_store = ImageStore::open(tmp.path().join("images"))?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let backend = RuntimeBackend::Simulated(rt);
    let kestrel_svc = KestrelRuntimeService::new(image_store.clone(), backend.clone());
    let cri_svc = KestrelCriService::new(image_store, backend, tmp.path().join("cri"), true);

    let (tx, rx) = watch::channel(false);
    let (bound, srv_handle) =
        start_server_with_cri(ListenEndpoint::parse("tcp://127.0.0.1:0")?, kestrel_svc, Some(cri_svc), rx)
            .await?;

    let addr = match bound {
        BoundEndpoint::Tcp(a) => format!("http://{a}"),
        #[cfg(unix)]
        BoundEndpoint::Unix(_) => return Err("unexpected unix endpoint".into()),
    };

    let mut cri_rt = RuntimeServiceClient::connect(addr.clone()).await?;
    let mut cri_img = ImageServiceClient::connect(addr.clone()).await?;
    let mut kestrel_client = KestrelClient::connect(addr).await?;

    // Kestrel native RPC coexists on the same port.
    let health = kestrel_client.health(HealthRequest {}).await?.into_inner();
    assert_eq!(health.status, "SERVING");

    // CRI Version & Status.
    let ver = cri_rt
        .version(VersionRequest {
            version: "0.1.0".to_string(),
        })
        .await?
        .into_inner();
    assert_eq!(ver.runtime_name, "kestrel");
    assert_eq!(ver.runtime_api_version, "v1");

    let status = cri_rt
        .status(StatusRequest { verbose: true })
        .await?
        .into_inner();
    assert!(status
        .runtime_handlers
        .iter()
        .any(|h| h.name == "kestrel"));

    // CRI ImageService.
    let img_ref = format!("{}/acme/criapp:v1", registry.registry_host());
    let pulled = cri_img
        .pull_image(PullImageRequest {
            image: Some(ImageSpec {
                image: img_ref.clone(),
                annotations: HashMap::new(),
                runtime_handler: "kestrel".to_string(),
            }),
            auth: None,
            sandbox_config: None,
        })
        .await?
        .into_inner();
    assert!(pulled.image_ref.starts_with("sha256:"));

    let imgs = cri_img
        .list_images(ListImagesRequest { filter: None })
        .await?
        .into_inner();
    assert_eq!(imgs.images.len(), 1);

    let img_status = cri_img
        .image_status(ImageStatusRequest {
            image: Some(ImageSpec {
                image: img_ref.clone(),
                annotations: HashMap::new(),
                runtime_handler: String::new(),
            }),
            verbose: false,
        })
        .await?
        .into_inner();
    assert!(img_status.image.is_some());

    let fs_info = cri_img.image_fs_info(ImageFsInfoRequest {}).await?.into_inner();
    assert_eq!(fs_info.image_filesystems.len(), 1);

    // Unknown runtime_handler rejected.
    let log_dir = tmp.path().join("pod-logs");
    let bad = cri_rt
        .run_pod_sandbox(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "bad-pod".to_string(),
                    uid: "uid-bad".to_string(),
                    namespace: "default".to_string(),
                    attempt: 0,
                }),
                log_directory: log_dir.display().to_string(),
                ..PodSandboxConfig::default()
            }),
            runtime_handler: "unknown-handler".to_string(),
        })
        .await;
    assert!(bad.is_err());

    // RunPodSandbox with runtime_handler = "kestrel".
    let mut sb_labels = HashMap::new();
    sb_labels.insert("app".to_string(), "demo".to_string());
    let sb_id = cri_rt
        .run_pod_sandbox(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "demo-pod".to_string(),
                    uid: "uid-1".to_string(),
                    namespace: "default".to_string(),
                    attempt: 0,
                }),
                hostname: "demo-pod".to_string(),
                log_directory: log_dir.display().to_string(),
                labels: sb_labels,
                ..PodSandboxConfig::default()
            }),
            runtime_handler: "kestrel".to_string(),
        })
        .await?
        .into_inner()
        .pod_sandbox_id;

    let sb_status = cri_rt
        .pod_sandbox_status(PodSandboxStatusRequest {
            pod_sandbox_id: sb_id.clone(),
            verbose: false,
        })
        .await?
        .into_inner()
        .status
        .ok_or("missing sandbox status")?;
    assert_eq!(sb_status.state, PodSandboxState::SandboxReady as i32);
    assert_eq!(sb_status.runtime_handler, "kestrel");

    let sbs = cri_rt
        .list_pod_sandbox(ListPodSandboxRequest { filter: None })
        .await?
        .into_inner();
    assert_eq!(sbs.items.len(), 1);

    // CreateContainer -> CONTAINER_CREATED.
    let ctr_id = cri_rt
        .create_container(CreateContainerRequest {
            pod_sandbox_id: sb_id.clone(),
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "app".to_string(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: img_ref.clone(),
                    annotations: HashMap::new(),
                    runtime_handler: "kestrel".to_string(),
                }),
                log_path: "app/0.log".to_string(),
                linux: Some(LinuxContainerConfig {
                    resources: Some(LinuxContainerResources {
                        cpu_quota: 25_000,
                        cpu_period: 100_000,
                        memory_limit_in_bytes: 67_108_864,
                        ..LinuxContainerResources::default()
                    }),
                    security_context: None,
                }),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        })
        .await?
        .into_inner()
        .container_id;

    let created_list = cri_rt
        .list_containers(ListContainersRequest {
            filter: Some(ContainerFilter {
                id: ctr_id.clone(),
                pod_sandbox_id: sb_id.clone(),
                ..ContainerFilter::default()
            }),
        })
        .await?
        .into_inner();
    assert_eq!(created_list.containers.len(), 1);
    assert_eq!(
        created_list.containers[0].state,
        ContainerState::ContainerCreated as i32
    );

    // StartContainer -> CONTAINER_RUNNING + CRI log line written.
    cri_rt
        .start_container(StartContainerRequest {
            container_id: ctr_id.clone(),
        })
        .await?;
    let log_file = log_dir.join("app/0.log");
    assert!(fs::read_to_string(&log_file)?.contains("stdout F"));

    // ExecSync.
    let exec_res = cri_rt
        .exec_sync(ExecSyncRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["echo".to_string(), "cri-exec-ok".to_string()],
            timeout: 10,
        })
        .await?
        .into_inner();
    assert_eq!(exec_res.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&exec_res.stdout), "cri-exec-ok\n");

    // UpdateContainerResources updates cgroup memory.max.
    cri_rt
        .update_container_resources(UpdateContainerResourcesRequest {
            container_id: ctr_id.clone(),
            linux: Some(LinuxContainerResources {
                memory_limit_in_bytes: 134_217_728,
                ..LinuxContainerResources::default()
            }),
            annotations: HashMap::new(),
        })
        .await?;
    let mem_max_path = tmp
        .path()
        .join("runtime")
        .join("cgroups")
        .join("kestrel.slice")
        .join(&ctr_id)
        .join("memory.max");
    assert_eq!(fs::read_to_string(mem_max_path)?, "134217728\n");

    // Stats.
    let c_stats = cri_rt
        .container_stats(ContainerStatsRequest {
            container_id: ctr_id.clone(),
        })
        .await?
        .into_inner();
    assert!(c_stats.stats.is_some());

    let sb_stats = cri_rt
        .pod_sandbox_stats(PodSandboxStatsRequest {
            pod_sandbox_id: sb_id.clone(),
        })
        .await?
        .into_inner();
    assert!(sb_stats.stats.is_some());

    // Stop & Remove container + sandbox + image.
    cri_rt
        .stop_container(StopContainerRequest {
            container_id: ctr_id.clone(),
            timeout: 5,
        })
        .await?;
    cri_rt
        .remove_container(RemoveContainerRequest {
            container_id: ctr_id,
        })
        .await?;
    cri_rt
        .stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: sb_id.clone(),
        })
        .await?;
    cri_rt
        .remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: sb_id,
        })
        .await?;
    cri_img
        .remove_image(RemoveImageRequest {
            image: Some(ImageSpec {
                image: img_ref,
                annotations: HashMap::new(),
                runtime_handler: String::new(),
            }),
        })
        .await?;

    let _ = tx.send(true);
    srv_handle.await??;
    reg_handle.abort();
    Ok(())
}

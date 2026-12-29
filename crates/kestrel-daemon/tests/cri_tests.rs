use futures_util::StreamExt;
use kestrel_daemon::proto::cri_v1::{
    image_service_client::ImageServiceClient, image_service_server::ImageService,
    runtime_service_client::RuntimeServiceClient, runtime_service_server::RuntimeService,
    AttachRequest, AuthConfig, ContainerConfig, ContainerFilter, ContainerMetadata, ContainerState,
    ContainerStatsRequest, ContainerStatus, ContainerStatusRequest, CreateContainerRequest,
    ExecRequest, ExecSyncRequest, ImageFsInfoRequest, ImageSpec, ImageStatusRequest,
    LinuxContainerConfig, LinuxContainerResources, LinuxContainerSecurityContext,
    LinuxPodSandboxConfig, LinuxSandboxSecurityContext, ListContainersRequest, ListImagesRequest,
    ListPodSandboxRequest, NamespaceMode, NamespaceOption, PodSandboxConfig, PodSandboxMetadata,
    PodSandboxState, PodSandboxStatsRequest, PodSandboxStatusRequest, PortForwardRequest,
    PullImageRequest, RemoveContainerRequest, RemoveImageRequest, RemovePodSandboxRequest,
    ReopenContainerLogRequest, RunPodSandboxRequest, SeLinuxOption, SecurityProfile,
    StartContainerRequest, StatusRequest, StopContainerRequest, StopPodSandboxRequest,
    UpdateContainerResourcesRequest, UserNamespace, VersionRequest,
};
use kestrel_daemon::proto::v1::{
    runtime_service_client::RuntimeServiceClient as KestrelClient, HealthRequest,
};
use kestrel_daemon::{
    start_server_with_cri, BoundEndpoint, KestrelCriService, KestrelRuntimeService, ListenEndpoint,
    RuntimeBackend,
};
use kestrel_oci::{ContainerConfig as OciContainerConfig, ImageStore, MockImageFile, MockRegistry};
use kestrel_runtime::{
    ContainerRuntime, NamespaceType, OciSpec, SeccompProfile, SimulatedContainerRuntime,
};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::watch;

#[tokio::test]
async fn cri_v1_full_lifecycle_coexists_with_kestrel_service(
) -> Result<(), Box<dyn std::error::Error>> {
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
    let (bound, srv_handle) = start_server_with_cri(
        ListenEndpoint::parse("tcp://127.0.0.1:0")?,
        kestrel_svc,
        Some(cri_svc),
        rx,
    )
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
    assert!(status.runtime_handlers.iter().any(|h| h.name == "kestrel"));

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

    let fs_info = cri_img
        .image_fs_info(ImageFsInfoRequest {})
        .await?
        .into_inner();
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

#[tokio::test]
async fn cri_streaming_exec_attach_and_port_forward() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let (registry, reg_handle) = MockRegistry::start(false).await?;
    registry
        .publish_image(
            "acme/streamapp",
            "v1",
            OciContainerConfig {
                entrypoint: Some(vec!["/bin/streamapp".to_string()]),
                ..OciContainerConfig::default()
            },
            vec![vec![MockImageFile::text("app/info", "stream\n")]],
        )
        .await?;

    let tmp = TempDir::new()?;
    let image_store = ImageStore::open(tmp.path().join("images"))?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let backend = RuntimeBackend::Simulated(Arc::clone(&rt));
    let kestrel_svc = KestrelRuntimeService::new(image_store.clone(), backend.clone());
    let cri_svc = KestrelCriService::new(image_store, backend, tmp.path().join("cri"), true);

    let (tx, rx) = watch::channel(false);
    let (bound, srv_handle) = start_server_with_cri(
        ListenEndpoint::parse("tcp://127.0.0.1:0")?,
        kestrel_svc,
        Some(cri_svc),
        rx,
    )
    .await?;

    let addr = match bound {
        BoundEndpoint::Tcp(a) => format!("http://{a}"),
        #[cfg(unix)]
        BoundEndpoint::Unix(_) => return Err("unexpected unix endpoint".into()),
    };

    let mut cri_rt = RuntimeServiceClient::connect(addr.clone()).await?;
    let mut cri_img = ImageServiceClient::connect(addr).await?;
    let img_ref = format!("{}/acme/streamapp:v1", registry.registry_host());
    cri_img
        .pull_image(PullImageRequest {
            image: Some(ImageSpec {
                image: img_ref.clone(),
                annotations: HashMap::new(),
                runtime_handler: "kestrel".to_string(),
            }),
            auth: None,
            sandbox_config: None,
        })
        .await?;

    let sb_id = cri_rt
        .run_pod_sandbox(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "stream-pod".to_string(),
                    uid: "uid-stream".to_string(),
                    namespace: "default".to_string(),
                    attempt: 0,
                }),
                log_directory: tmp.path().join("pod-logs").display().to_string(),
                ..PodSandboxConfig::default()
            }),
            runtime_handler: "kestrel".to_string(),
        })
        .await?
        .into_inner()
        .pod_sandbox_id;

    let ctr_id = cri_rt
        .create_container(CreateContainerRequest {
            pod_sandbox_id: sb_id.clone(),
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "app".to_string(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: img_ref,
                    annotations: HashMap::new(),
                    runtime_handler: "kestrel".to_string(),
                }),
                log_path: "app/0.log".to_string(),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        })
        .await?
        .into_inner()
        .container_id;

    // Validation: exec before start must fail.
    let err_not_running = cri_rt
        .exec(ExecRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["echo".to_string(), "nope".to_string()],
            tty: false,
            stdin: false,
            stdout: true,
            stderr: false,
        })
        .await;
    assert!(err_not_running.is_err());

    cri_rt
        .start_container(StartContainerRequest {
            container_id: ctr_id.clone(),
        })
        .await?;

    // Validation: tty + stderr must fail; empty cmd must fail.
    assert!(cri_rt
        .exec(ExecRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["echo".to_string()],
            tty: true,
            stdin: false,
            stdout: true,
            stderr: true,
        })
        .await
        .is_err());
    assert!(cri_rt
        .exec(ExecRequest {
            container_id: ctr_id.clone(),
            cmd: vec![],
            tty: false,
            stdin: false,
            stdout: true,
            stderr: false,
        })
        .await
        .is_err());

    // 1. Streaming Exec round-trip.
    let exec_url = cri_rt
        .exec(ExecRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["echo".to_string(), "hello-stream".to_string()],
            tty: false,
            stdin: false,
            stdout: true,
            stderr: true,
        })
        .await?
        .into_inner()
        .url;

    assert!(
        exec_url.starts_with("http://"),
        "expected http:// URL, got {exec_url}"
    );
    let exec_ws_url = exec_url.replacen("http://", "ws://", 1);

    let (mut ws, _) = tokio_tungstenite::connect_async(&exec_ws_url).await?;
    let mut stdout_buf = Vec::new();
    let mut status_buf = Vec::new();
    while let Some(msg) = ws.next().await {
        match msg? {
            WsMsg::Binary(data) => {
                if let Some((&ch, body)) = data.split_first() {
                    if ch == 1 {
                        stdout_buf.extend_from_slice(body);
                    } else if ch == 3 {
                        status_buf.extend_from_slice(body);
                    }
                }
            }
            WsMsg::Close(_) => break,
            _ => {}
        }
    }
    assert_eq!(String::from_utf8_lossy(&stdout_buf), "hello-stream\n");
    assert!(String::from_utf8_lossy(&status_buf).contains("\"status\":\"Success\""));

    // Token is single-use.
    assert!(tokio_tungstenite::connect_async(&exec_ws_url)
        .await
        .is_err());

    // 2. Attach shows what the container writes from then on, and not what it wrote before.
    let attach_url = cri_rt
        .attach(AttachRequest {
            container_id: ctr_id.clone(),
            stdin: false,
            tty: false,
            stdout: true,
            stderr: true,
        })
        .await?
        .into_inner()
        .url;
    assert!(
        attach_url.starts_with("http://"),
        "expected http:// URL, got {attach_url}"
    );
    let attach_ws_url = attach_url.replacen("http://", "ws://", 1);
    let (mut aws, _) = tokio_tungstenite::connect_async(&attach_ws_url).await?;
    let (container_log, _) = rt.container_log_paths(&ctr_id)?;
    let earlier = std::fs::read_to_string(&container_log)?;
    assert!(!earlier.is_empty());
    let mut attach_out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while attach_out.is_empty() && std::time::Instant::now() < deadline {
        // Again and again, as it is unknown when the server starts to look.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&container_log)?
            .write_all(b"new line\n")?;
        let next = tokio::time::timeout(std::time::Duration::from_millis(200), aws.next()).await;
        if let Ok(Some(Ok(WsMsg::Binary(data)))) = next {
            if let Some((&1, body)) = data.split_first() {
                attach_out.extend_from_slice(body);
            }
        }
    }
    let _ = aws.close(None).await;
    assert!(
        attach_out.starts_with(b"new line\n"),
        "{:?}",
        String::from_utf8_lossy(&attach_out)
    );

    // 3. Simulated pods have no network, so a forward could only reach the node's own services.
    let node_service = TcpListener::bind("127.0.0.1:0").await?;
    let refused = cri_rt
        .port_forward(PortForwardRequest {
            pod_sandbox_id: sb_id.clone(),
            port: vec![i32::from(node_service.local_addr()?.port())],
        })
        .await;
    assert!(refused.is_err_and(|status| status.code() == tonic::Code::Unimplemented));

    let _ = tx.send(true);
    srv_handle.await??;
    reg_handle.abort();
    Ok(())
}

#[tokio::test]
async fn cri_pull_uses_the_supplied_credentials() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, reg_handle) = MockRegistry::start(true).await?;
    registry.require_login("alice", "s3cret").await;
    registry
        .publish_image("acme/private", "v1", OciContainerConfig::default(), vec![])
        .await?;
    let tmp = TempDir::new()?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let cri = KestrelCriService::new(
        ImageStore::open(tmp.path().join("images"))?,
        RuntimeBackend::Simulated(rt),
        tmp.path().join("cri"),
        true,
    );
    let host = registry.registry_host();
    let pull = |auth: Option<AuthConfig>| {
        cri.pull_image(tonic::Request::new(PullImageRequest {
            image: Some(ImageSpec {
                image: format!("{host}/acme/private:v1"),
                ..ImageSpec::default()
            }),
            auth,
            sandbox_config: None,
        }))
    };
    let login = |password: &str| AuthConfig {
        username: "alice".to_string(),
        password: password.to_string(),
        ..AuthConfig::default()
    };

    assert!(pull(None).await.is_err());
    assert!(pull(Some(login("wrong"))).await.is_err());
    pull(Some(login("s3cret"))).await?;
    pull(Some(AuthConfig {
        auth: "YWxpY2U6czNjcmV0".to_string(), // alice:s3cret
        ..AuthConfig::default()
    }))
    .await?;
    pull(Some(AuthConfig {
        registry_token: "kestrel-mock-token".to_string(),
        ..AuthConfig::default()
    }))
    .await?;

    let refused = pull(Some(AuthConfig {
        identity_token: "refresh".to_string(),
        ..AuthConfig::default()
    }))
    .await;
    assert!(refused.is_err_and(|s| s.code() == tonic::Code::Unimplemented));
    let elsewhere = pull(Some(AuthConfig {
        server_address: "https://other.example/v1/".to_string(),
        ..login("s3cret")
    }))
    .await;
    assert!(elsewhere.is_err_and(|s| s.code() == tonic::Code::InvalidArgument));
    reg_handle.abort();
    Ok(())
}

#[tokio::test]
async fn cri_security_context_is_applied_or_refused() -> Result<(), Box<dyn std::error::Error>> {
    use kestrel_daemon::proto::cri_v1::{
        security_profile::ProfileType, Capability, Int64Value, Ulimit,
    };
    let (registry, reg_handle) = MockRegistry::start(false).await?;
    let config = OciContainerConfig {
        entrypoint: Some(vec!["/bin/app".to_string()]),
        ..OciContainerConfig::default()
    };
    registry
        .publish_image(
            "acme/sec",
            "v1",
            config,
            vec![vec![MockImageFile::text("app", "x")]],
        )
        .await?;
    let tmp = TempDir::new()?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let cri = KestrelCriService::new(
        ImageStore::open(tmp.path().join("images"))?,
        RuntimeBackend::Simulated(rt),
        tmp.path().join("cri"),
        true,
    );
    let sandbox = cri
        .run_pod_sandbox(tonic::Request::new(RunPodSandboxRequest {
            config: Some(PodSandboxConfig::default()),
            runtime_handler: String::new(),
        }))
        .await?
        .into_inner()
        .pod_sandbox_id;
    let image = format!("{}/acme/sec:v1", registry.registry_host());
    let create = |security_context: LinuxContainerSecurityContext| {
        cri.create_container(tonic::Request::new(CreateContainerRequest {
            pod_sandbox_id: sandbox.clone(),
            config: Some(ContainerConfig {
                image: Some(ImageSpec {
                    image: image.clone(),
                    ..ImageSpec::default()
                }),
                linux: Some(LinuxContainerConfig {
                    resources: None,
                    security_context: Some(security_context),
                }),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        }))
    };
    let base = LinuxContainerSecurityContext::default;
    let id = |value| Some(Int64Value { value });
    let profile = |kind: ProfileType| {
        Some(SecurityProfile {
            profile_type: kind as i32,
            localhost_ref: String::new(),
        })
    };

    let created = create(LinuxContainerSecurityContext {
        run_as_user: id(1000),
        run_as_group: id(1001),
        supplemental_groups: vec![2000],
        capabilities: Some(Capability {
            drop_capabilities: vec!["ALL".to_string()],
            ..Capability::default()
        }),
        ulimits: vec![Ulimit {
            name: "nofile".to_string(),
            soft: id(64),
            hard: id(-1),
        }],
        seccomp: profile(ProfileType::RuntimeDefault), // what kubelet sends by default
        apparmor: profile(ProfileType::RuntimeDefault),
        ..base()
    })
    .await?
    .into_inner()
    .container_id;
    let bundle = tmp.path().join("runtime/containers").join(created);
    let spec = kestrel_runtime::OciSpec::load_from_bundle(&bundle)?;
    assert_eq!(
        spec.linux.seccomp,
        Some(SeccompProfile::runtime_default(&[]))
    );
    let process = spec.process;
    assert_eq!(process.apparmor_profile.as_deref(), Some("kestrel-default"));
    assert_eq!((process.uid, process.gid), (1000, 1001));
    assert_eq!(process.additional_gids, [2000]);
    assert!(process.capabilities.bounding.is_empty());
    assert_eq!(
        (process.rlimits[0].soft, process.rlimits[0].hard),
        (64, u64::MAX)
    );

    let localhost = |name: &str| {
        Some(SecurityProfile {
            profile_type: ProfileType::Localhost as i32,
            localhost_ref: name.to_string(),
        })
    };
    let profile_path = tmp.path().join("profile.json");
    let file = profile_path.display().to_string();
    fs::write(&profile_path, r#"{ "defaultAction": "SCMP_ACT_LOG" }"#)?;
    // Older kubelets only fill in the strings.
    for security_context in [
        LinuxContainerSecurityContext {
            seccomp: localhost(&file),
            apparmor: localhost("mine"),
            ..base()
        },
        LinuxContainerSecurityContext {
            seccomp_profile_path: format!("localhost/{file}"),
            apparmor_profile: "localhost/mine".to_string(),
            ..base()
        },
    ] {
        let created = create(security_context).await?.into_inner().container_id;
        let bundle = tmp.path().join("runtime/containers").join(created);
        let spec = kestrel_runtime::OciSpec::load_from_bundle(&bundle)?;
        assert_eq!(
            spec.linux.seccomp,
            Some(serde_json::from_str(
                r#"{ "defaultAction": "SCMP_ACT_LOG" }"#
            )?)
        );
        assert_eq!(spec.process.apparmor_profile.as_deref(), Some("mine"));
    }

    for (what, refused) in [
        (
            "missing profile",
            LinuxContainerSecurityContext {
                seccomp: localhost("/no/such.json"),
                ..base()
            },
        ),
        (
            "privileged",
            LinuxContainerSecurityContext {
                privileged: true,
                ..base()
            },
        ),
        (
            "seccomp",
            LinuxContainerSecurityContext {
                seccomp: profile(ProfileType::Localhost),
                ..base()
            },
        ),
        (
            "apparmor",
            LinuxContainerSecurityContext {
                apparmor: profile(ProfileType::Localhost),
                ..base()
            },
        ),
        (
            "group only",
            LinuxContainerSecurityContext {
                run_as_group: id(5),
                ..base()
            },
        ),
        (
            "unknown user",
            LinuxContainerSecurityContext {
                run_as_username: "ghost".to_string(),
                ..base()
            },
        ),
    ] {
        assert!(create(refused).await.is_err(), "{what} was accepted");
    }
    reg_handle.abort();
    Ok(())
}

/// A CRI service on the simulated runtime, with one image to run.
struct TestCri {
    tmp: TempDir,
    rt: Arc<SimulatedContainerRuntime>,
    cri: KestrelCriService,
    image: String,
}

#[allow(clippy::result_large_err)]
impl TestCri {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let (registry, reg_handle) = MockRegistry::start(false).await?;
        let config = OciContainerConfig {
            entrypoint: Some(vec!["/bin/app".to_string()]),
            ..OciContainerConfig::default()
        };
        registry
            .publish_image(
                "acme/app",
                "v1",
                config,
                vec![vec![MockImageFile::text("app", "x")]],
            )
            .await?;
        let image = format!("{}/acme/app:v1", registry.registry_host());
        let tmp = TempDir::new()?;
        let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
        let cri = Self::open(tmp.path(), &rt)?;
        cri.pull_image(tonic::Request::new(PullImageRequest {
            image: Some(ImageSpec {
                image: image.clone(),
                ..ImageSpec::default()
            }),
            ..PullImageRequest::default()
        }))
        .await?;
        reg_handle.abort();
        Ok(Self {
            tmp,
            rt,
            cri,
            image,
        })
    }

    fn open(
        dir: &std::path::Path,
        rt: &Arc<SimulatedContainerRuntime>,
    ) -> Result<KestrelCriService, Box<dyn std::error::Error>> {
        let images = ImageStore::open(dir.join("images"))?;
        let backend = RuntimeBackend::Simulated(rt.clone());
        Ok(KestrelCriService::new(
            images,
            backend,
            dir.join("cri"),
            true,
        ))
    }

    async fn sandbox(&self, linux: LinuxPodSandboxConfig) -> Result<String, tonic::Status> {
        let config = PodSandboxConfig {
            log_directory: self.tmp.path().join("logs").display().to_string(),
            linux: Some(linux),
            ..PodSandboxConfig::default()
        };
        let request = RunPodSandboxRequest {
            config: Some(config),
            runtime_handler: String::new(),
        };
        Ok(self
            .cri
            .run_pod_sandbox(tonic::Request::new(request))
            .await?
            .into_inner()
            .pod_sandbox_id)
    }

    async fn container(
        &self,
        sandbox: &str,
        security_context: Option<LinuxContainerSecurityContext>,
    ) -> Result<String, tonic::Status> {
        let request = CreateContainerRequest {
            pod_sandbox_id: sandbox.to_string(),
            config: Some(ContainerConfig {
                image: Some(ImageSpec {
                    image: self.image.clone(),
                    ..ImageSpec::default()
                }),
                log_path: "app/0.log".to_string(),
                linux: Some(LinuxContainerConfig {
                    resources: None,
                    security_context,
                }),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        };
        Ok(self
            .cri
            .create_container(tonic::Request::new(request))
            .await?
            .into_inner()
            .container_id)
    }

    async fn start_container(&self, id: &str) -> Result<(), tonic::Status> {
        let request = StartContainerRequest {
            container_id: id.to_string(),
        };
        self.cri
            .start_container(tonic::Request::new(request))
            .await?;
        Ok(())
    }

    async fn status(cri: &KestrelCriService, id: &str) -> Result<ContainerStatus, tonic::Status> {
        let request = ContainerStatusRequest {
            container_id: id.to_string(),
            verbose: false,
        };
        let response = cri
            .container_status(tonic::Request::new(request))
            .await?
            .into_inner();
        response
            .status
            .ok_or_else(|| tonic::Status::internal("no status"))
    }

    /// The log without the times.
    fn log(&self) -> Result<Vec<String>, std::io::Error> {
        let log = fs::read_to_string(self.tmp.path().join("logs/app/0.log"))?;
        Ok(log
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(_, rest)| rest.to_string())
            .collect())
    }
}

fn namespaces(network: NamespaceMode, pid: NamespaceMode, ipc: NamespaceMode) -> NamespaceOption {
    NamespaceOption {
        network: network as i32,
        pid: pid as i32,
        ipc: ipc as i32,
        ..NamespaceOption::default()
    }
}

#[tokio::test]
async fn cri_namespace_options_are_honoured_or_refused() -> Result<(), Box<dyn std::error::Error>> {
    use NamespaceMode::{Container, Node, Pod, Target};
    use NamespaceType::{Ipc, Mount, Network, Pid, Uts};
    let test = TestCri::start().await?;
    let sandbox = |options: NamespaceOption| {
        test.sandbox(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(options),
                // Kubelet asks for this on every sandbox.
                seccomp: Some(SecurityProfile::default()),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        })
    };
    let userns = |mode: NamespaceMode| {
        Some(UserNamespace {
            mode: mode as i32,
            ..UserNamespace::default()
        })
    };

    for (options, expected, has_own_ip) in [
        (
            namespaces(Pod, Container, Pod),
            vec![Pid, Mount, Ipc, Uts, Network],
            true,
        ),
        (
            namespaces(Node, Container, Pod),
            vec![Pid, Mount, Ipc],
            false,
        ),
        (namespaces(Pod, Node, Node), vec![Mount, Uts, Network], true),
        // Current kubelets say explicitly that a pod has no user namespace.
        (
            NamespaceOption {
                userns_options: userns(Node),
                ..namespaces(Node, Container, Node)
            },
            vec![Pid, Mount],
            false,
        ),
    ] {
        let id = sandbox(options.clone()).await?;
        let request = PodSandboxStatusRequest {
            pod_sandbox_id: id.clone(),
            verbose: false,
        };
        let status = test
            .cri
            .pod_sandbox_status(tonic::Request::new(request))
            .await?
            .into_inner();
        let status = status.status.ok_or("no status")?;
        assert_eq!(status.network.is_some_and(|n| !n.ip.is_empty()), has_own_ip);
        let reported = status
            .linux
            .and_then(|l| l.namespaces)
            .and_then(|n| n.options)
            .ok_or("no options")?;
        assert_eq!(
            (reported.network, reported.pid, reported.ipc),
            (options.network, options.pid, options.ipc)
        );

        // The container's own options count, or else those of its pod.
        let own = LinuxContainerSecurityContext {
            namespace_options: Some(options),
            ..LinuxContainerSecurityContext::default()
        };
        for security_context in [Some(own), None] {
            let ctr = test.container(&id, security_context).await?;
            let bundle = test.tmp.path().join("runtime/containers").join(ctr);
            let spec = kestrel_runtime::OciSpec::load_from_bundle(&bundle)?;
            let created: Vec<_> = spec.linux.namespaces.iter().map(|ns| ns.ns_type).collect();
            assert_eq!(created, expected);
        }
    }

    let unimplemented = tonic::Code::Unimplemented;
    for (options, code) in [
        (namespaces(Pod, Target, Pod), tonic::Code::InvalidArgument),
        (
            namespaces(Target, Container, Pod),
            tonic::Code::InvalidArgument,
        ),
        (
            NamespaceOption {
                userns_options: userns(Pod),
                ..namespaces(Pod, Container, Pod)
            },
            unimplemented,
        ),
    ] {
        let err = sandbox(options.clone())
            .await
            .err()
            .ok_or(format!("{options:?} was accepted"))?;
        assert_eq!(err.code(), code, "{err}");
    }
    Ok(())
}

#[tokio::test]
async fn cri_containers_share_a_pid_namespace() -> Result<(), Box<dyn std::error::Error>> {
    use NamespaceMode::{Container, Pod, Target};
    let test = TestCri::start().await?;
    let context = |options: NamespaceOption| {
        Some(LinuxContainerSecurityContext {
            namespace_options: Some(options),
            ..LinuxContainerSecurityContext::default()
        })
    };
    let sandbox = |pid: NamespaceMode| {
        test.sandbox(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(namespaces(Pod, pid, Pod)),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        })
    };
    let target = |id: &str| {
        context(NamespaceOption {
            target_id: id.to_string(),
            ..namespaces(Pod, Target, Pod)
        })
    };
    // Where a container finds its PID namespace: `None` if it gets a new one.
    let joined = |id: &str| -> Result<Option<String>, Box<dyn std::error::Error>> {
        let spec = OciSpec::load_from_bundle(&test.tmp.path().join("runtime/containers").join(id))?;
        let mut pid = spec
            .linux
            .namespaces
            .into_iter()
            .filter(|ns| ns.ns_type == NamespaceType::Pid);
        Ok(pid.next().ok_or("no PID namespace")?.path)
    };
    let path_of = |id: &str| -> Result<Option<String>, Box<dyn std::error::Error>> {
        Ok(test
            .rt
            .inspect_container(id)?
            .pid
            .map(|pid| format!("/proc/{pid}/ns/pid")))
    };
    let state = |id: &str| {
        let request = PodSandboxStatusRequest {
            pod_sandbox_id: id.to_string(),
            verbose: false,
        };
        let status = test.cri.pod_sandbox_status(tonic::Request::new(request));
        async { Ok::<_, tonic::Status>(status.await?.into_inner().status.map(|s| s.state)) }
    };

    // shareProcessNamespace: all containers join the pause process, which is no CRI container.
    let pod = sandbox(Pod).await?;
    for security_context in [context(namespaces(Pod, Pod, Pod)), None] {
        let id = test.container(&pod, security_context).await?;
        assert_eq!(joined(&id)?, path_of(&pod)?);
        assert!(joined(&id)?.is_some());
    }
    let listed = test
        .cri
        .list_containers(tonic::Request::new(ListContainersRequest::default()))
        .await?;
    assert_eq!(listed.into_inner().containers.len(), 2);

    // A pod whose pause process is gone, as after a reboot, is replaced by kubelet.
    assert_eq!(
        state(&pod).await?,
        Some(PodSandboxState::SandboxReady as i32)
    );
    test.rt.simulate_crash(&pod, 137)?;
    assert_eq!(
        state(&pod).await?,
        Some(PodSandboxState::SandboxNotready as i32)
    );
    assert!(test.container(&pod, None).await.is_err());
    test.cri
        .stop_pod_sandbox(tonic::Request::new(StopPodSandboxRequest {
            pod_sandbox_id: pod.clone(),
        }))
        .await?;
    test.cri
        .remove_pod_sandbox(tonic::Request::new(RemovePodSandboxRequest {
            pod_sandbox_id: pod.clone(),
        }))
        .await?;
    assert!(
        test.rt.inspect_container(&pod).is_err(),
        "the pause process was left behind"
    );

    // kubectl debug --target
    let pod = sandbox(Container).await?;
    let app = test.container(&pod, None).await?;
    let code = |result: Result<String, tonic::Status>| result.err().map(|e| e.code());
    assert_eq!(
        code(test.container(&pod, target(&app)).await),
        Some(tonic::Code::FailedPrecondition)
    );
    test.start_container(&app).await?;
    let debug = test.container(&pod, target(&app)).await?;
    assert_eq!(joined(&debug)?, path_of(&app)?);
    assert_eq!(joined(&app)?, None);

    // Not into other pods, and not into a pod's namespace that does not exist.
    let other = sandbox(Container).await?;
    let invalid = Some(tonic::Code::InvalidArgument);
    assert_eq!(code(test.container(&other, target(&app)).await), invalid);
    assert_eq!(code(test.container(&pod, target("")).await), invalid);
    assert_eq!(
        code(
            test.container(&other, context(namespaces(Pod, Pod, Pod)))
                .await
        ),
        invalid
    );
    Ok(())
}

#[tokio::test]
async fn cri_refuses_selinux_labels_and_node_wide_sysctls() -> Result<(), Box<dyn std::error::Error>>
{
    let test = TestCri::start().await?;
    let with_sysctl = |name: &str, network: NamespaceMode| {
        let options = namespaces(network, NamespaceMode::Container, NamespaceMode::Pod);
        test.sandbox(LinuxPodSandboxConfig {
            sysctls: HashMap::from([(name.to_string(), "1024".to_string())]),
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(options),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        })
    };
    for (name, network) in [
        ("vm.swappiness", NamespaceMode::Pod),
        ("net.core.somaxconn", NamespaceMode::Node),
    ] {
        let err = with_sysctl(name, network)
            .await
            .err()
            .ok_or("sysctl was accepted")?;
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains(name), "{err}");
    }
    let sandbox = with_sysctl("net.core.somaxconn", NamespaceMode::Pod).await?;
    let id = test.container(&sandbox, None).await?;
    let spec = OciSpec::load_from_bundle(&test.tmp.path().join("runtime/containers").join(id))?;
    assert_eq!(
        spec.linux
            .sysctl
            .get("net.core.somaxconn")
            .map(String::as_str),
        Some("1024")
    );

    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let label = |level: &str| {
        Some(LinuxContainerSecurityContext {
            selinux_options: Some(SeLinuxOption {
                level: level.to_string(),
                ..SeLinuxOption::default()
            }),
            ..LinuxContainerSecurityContext::default()
        })
    };
    let err = test
        .container(&sandbox, label("s0:c1,c2"))
        .await
        .err()
        .ok_or("label was accepted")?;
    assert_eq!(err.code(), tonic::Code::Unimplemented);
    // An empty label asks for nothing.
    test.container(&sandbox, label("")).await?;
    Ok(())
}

#[test]
fn cri_container_output_and_exit_are_reported() -> Result<(), Box<dyn std::error::Error>> {
    // Each daemon gets its own async runtime, so that shutting that down ends the daemon's log copying.
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    };
    let first = runtime()?;
    let (test, id) = first.block_on(output_until_rotation())?;
    first.shutdown_timeout(Duration::from_secs(10));
    runtime()?.block_on(output_after_restart(test, id))
}

async fn output_until_rotation() -> Result<(TestCri, String), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let id = test.container(&sandbox, None).await?;
    test.start_container(&id).await?;
    let started = test.log()?;
    assert_eq!(started.len(), 1);
    assert!(
        started[0].starts_with("stdout F [kestrel-sim] started container="),
        "{started:?}"
    );
    assert_eq!(TestCri::status(&test.cri, &id).await?.finished_at, 0);

    // Kubelet rotates a log by renaming it and asking for a new one.
    let log = test.tmp.path().join("logs/app/0.log");
    fs::rename(&log, log.with_extension("old"))?;
    let reopen = tonic::Request::new(ReopenContainerLogRequest {
        container_id: id.clone(),
    });
    test.cri.reopen_container_log(reopen).await?;
    assert_eq!(fs::read_to_string(&log)?, "");
    Ok((test, id))
}

async fn output_after_restart(test: TestCri, id: String) -> Result<(), Box<dyn std::error::Error>> {
    // The container writes to stderr and exits without being stopped. A daemon started afterwards
    // reports both, as soon as it is asked.
    fs::write(
        test.rt.state_store().stderr_log_path(&id)?,
        "out of memory\nlast words",
    )?;
    let exited = test.rt.simulate_crash(&id, 7)?;
    let restarted = TestCri::open(test.tmp.path(), &test.rt)?;
    let status = TestCri::status(&restarted, &id).await?;
    let expected = [
        "stdout F [simulated] container exited with code 7",
        "stderr F out of memory",
        "stderr F last words",
    ];
    assert_eq!(test.log()?, expected);
    assert_eq!(status.exit_code, 7);
    let finished_at = chrono::DateTime::parse_from_rfc3339(&exited.finished_at.ok_or("no time")?)?;
    assert_eq!(Some(status.finished_at), finished_at.timestamp_nanos_opt());

    // Stopping it later does not change when it finished.
    let stop = StopContainerRequest {
        container_id: id.clone(),
        timeout: 0,
    };
    restarted.stop_container(tonic::Request::new(stop)).await?;
    assert_eq!(
        TestCri::status(&restarted, &id).await?.finished_at,
        status.finished_at
    );
    let reopen = tonic::Request::new(ReopenContainerLogRequest {
        container_id: id.clone(),
    });
    assert!(restarted.reopen_container_log(reopen).await.is_err());

    let remove = RemoveContainerRequest {
        container_id: id.clone(),
    };
    restarted
        .remove_container(tonic::Request::new(remove))
        .await?;
    assert_eq!(test.log()?, expected);
    Ok(())
}

#[tokio::test]
async fn cri_exec_sync_honours_the_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let id = test.container(&sandbox, None).await?;
    test.start_container(&id).await?;
    // The simulated runtime does not really sleep.
    let exec = |timeout: i64| {
        test.cri.exec_sync(tonic::Request::new(ExecSyncRequest {
            container_id: id.clone(),
            cmd: vec!["sleep".to_string(), "60".to_string()],
            timeout,
        }))
    };
    let err = exec(1).await.err().ok_or("did not time out")?;
    assert_eq!(err.code(), tonic::Code::DeadlineExceeded);
    exec(120).await?;
    exec(0).await?; // no limit
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn remove_image(cri: &KestrelCriService, image: &str) -> Result<(), tonic::Status> {
    let image = Some(ImageSpec {
        image: image.to_string(),
        ..ImageSpec::default()
    });
    cri.remove_image(tonic::Request::new(RemoveImageRequest { image }))
        .await?;
    Ok(())
}

async fn image_fs_bytes(cri: &KestrelCriService) -> Result<u64, Box<dyn std::error::Error>> {
    let info = cri
        .image_fs_info(tonic::Request::new(ImageFsInfoRequest {}))
        .await?
        .into_inner();
    let used = info.image_filesystems.first().and_then(|fs| fs.used_bytes);
    Ok(used.ok_or("no usage")?.value)
}

impl TestCri {
    /// How many blobs and extracted layers the image store holds.
    fn stored(&self) -> Result<(usize, usize), std::io::Error> {
        let count = |dir: &str| {
            Ok::<_, std::io::Error>(fs::read_dir(self.tmp.path().join("images").join(dir))?.count())
        };
        Ok((count("blobs/sha256")?, count("layers")?))
    }

    async fn image_id(&self) -> Result<String, Box<dyn std::error::Error>> {
        let request = tonic::Request::new(ListImagesRequest { filter: None });
        let images = ImageService::list_images(&self.cri, request)
            .await?
            .into_inner()
            .images;
        Ok(images.first().ok_or("no image")?.id.clone())
    }
}

#[tokio::test]
async fn cri_removing_an_image_frees_its_files() -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    assert_eq!(test.stored()?, (2, 1));
    assert!(image_fs_bytes(&test.cri).await? > 0);
    remove_image(&test.cri, &test.image).await?;
    assert_eq!(test.stored()?, (0, 0));
    assert_eq!(image_fs_bytes(&test.cri).await?, 0);
    Ok(())
}

#[tokio::test]
async fn cri_removing_an_image_twice_succeeds() -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let id = test.image_id().await?;
    remove_image(&test.cri, &test.image).await?;
    for gone in [test.image.as_str(), id.as_str(), "never/pulled:v1"] {
        remove_image(&test.cri, gone).await?;
    }

    // Other problems are still reported.
    let invalid = remove_image(&test.cri, "").await.err().ok_or("no error")?;
    assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
    let key: kestrel_oci::ImageRef = test.image.parse()?;
    let in_the_way = format!("images/refs/{}.json", key.sanitize_key());
    fs::create_dir(test.tmp.path().join(in_the_way))?;
    let failed = remove_image(&test.cri, &test.image)
        .await
        .err()
        .ok_or("no error")?;
    assert_eq!(failed.code(), tonic::Code::Internal);
    Ok(())
}

#[tokio::test]
async fn cri_removes_all_tags_of_an_image_id() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, reg_handle) = MockRegistry::start(false).await?;
    let test = TestCri::start().await?;
    let files = |text: &str| vec![vec![MockImageFile::text("app", text)]];
    for (tag, text) in [("a", "same"), ("b", "same"), ("c", "other")] {
        registry
            .publish_image("acme/tags", tag, OciContainerConfig::default(), files(text))
            .await?;
        let image = format!("{}/acme/tags:{tag}", registry.registry_host());
        let image = Some(ImageSpec {
            image,
            ..ImageSpec::default()
        });
        let request = PullImageRequest {
            image,
            ..PullImageRequest::default()
        };
        test.cri.pull_image(tonic::Request::new(request)).await?;
    }
    reg_handle.abort();
    let list = || async {
        let request = tonic::Request::new(ListImagesRequest { filter: None });
        let images = ImageService::list_images(&test.cri, request)
            .await?
            .into_inner()
            .images;
        Ok::<_, tonic::Status>(images)
    };
    let images = list().await?;
    assert_eq!(images.len(), 4);
    let tagged = |tag: &str| {
        images
            .iter()
            .find(|image| image.repo_tags[0].ends_with(tag))
    };
    let id = tagged("/tags:a").ok_or("no image")?.id.clone();
    assert_eq!(id, tagged("/tags:b").ok_or("no image")?.id);

    // Kubelet names the images it collects by their ID.
    remove_image(&test.cri, &id).await?;
    let left = list().await?;
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|image| image.id != id));
    assert_eq!(test.stored()?, (4, 2));
    Ok(())
}

#[tokio::test]
async fn cri_keeps_the_layers_of_containers() -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let id = test.container(&sandbox, None).await?;
    test.start_container(&id).await?;
    remove_image(&test.cri, &test.image).await?;
    assert_eq!(test.stored()?, (0, 1), "running");

    let stop = StopContainerRequest {
        container_id: id.clone(),
        timeout: 0,
    };
    test.cri.stop_container(tonic::Request::new(stop)).await?;
    // Nothing but the files is left of the first daemon.
    let rt = Arc::new(SimulatedContainerRuntime::open(
        test.tmp.path().join("runtime"),
    )?);
    let restarted = TestCri::open(test.tmp.path(), &rt)?;
    remove_image(&restarted, &test.image).await?;
    assert_eq!(test.stored()?, (0, 1), "stopped, after a restart");

    let remove = RemoveContainerRequest { container_id: id };
    restarted
        .remove_container(tonic::Request::new(remove))
        .await?;
    remove_image(&restarted, &test.image).await?;
    assert_eq!(test.stored()?, (0, 0), "removed");
    Ok(())
}

/// kubelet sends `false` both where a pod allows privilege escalation and where it says nothing.
#[tokio::test]
async fn new_privileges_need_the_daemons_consent() -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    for (allowed, no_new_privs, expected) in [
        (false, false, true),
        (false, true, true),
        (true, false, false),
        (true, true, true),
    ] {
        let cri = test.cri.clone().with_new_privileges(allowed);
        let sandbox = cri
            .run_pod_sandbox(tonic::Request::new(RunPodSandboxRequest {
                config: Some(PodSandboxConfig::default()),
                runtime_handler: String::new(),
            }))
            .await?
            .into_inner()
            .pod_sandbox_id;
        let created = cri
            .create_container(tonic::Request::new(CreateContainerRequest {
                pod_sandbox_id: sandbox,
                config: Some(ContainerConfig {
                    image: Some(ImageSpec {
                        image: test.image.clone(),
                        ..ImageSpec::default()
                    }),
                    linux: Some(LinuxContainerConfig {
                        resources: None,
                        security_context: Some(LinuxContainerSecurityContext {
                            no_new_privs,
                            ..LinuxContainerSecurityContext::default()
                        }),
                    }),
                    ..ContainerConfig::default()
                }),
                sandbox_config: None,
            }))
            .await?
            .into_inner()
            .container_id;
        let bundle = test.tmp.path().join("runtime/containers").join(created);
        let spec = kestrel_runtime::OciSpec::load_from_bundle(&bundle)?;
        assert_eq!(
            spec.process.no_new_privileges, expected,
            "{allowed} {no_new_privs}"
        );
    }
    Ok(())
}

fn seed_image_metadata(
    images_dir: &std::path::Path,
    reference: &str,
    digest: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let refs_dir = images_dir.join("refs");
    fs::create_dir_all(&refs_dir)?;
    let parsed: kestrel_oci::ImageRef = reference.parse()?;
    let meta = kestrel_oci::StoredImageMetadata {
        reference: reference.to_string(),
        manifest_digest: digest.to_string(),
        config_digest: digest.to_string(),
        layer_digests: Vec::new(),
        lower_dirs: Vec::new(),
        total_size_bytes: 4096,
        config: OciContainerConfig {
            entrypoint: Some(vec!["/bin/true".to_string()]),
            ..OciContainerConfig::default()
        },
        platform: kestrel_oci::Platform::default(),
        pulled_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let path = refs_dir.join(format!("{}.json", parsed.sanitize_key()));
    fs::write(path, serde_json::to_vec_pretty(&meta)?)?;
    Ok(())
}

#[tokio::test]
async fn cri_images_say_which_user_they_run_as() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let images_dir = tmp.path().join("images");
    let image_store = ImageStore::open(&images_dir)?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let cri = KestrelCriService::new(
        image_store.clone(),
        RuntimeBackend::Simulated(rt),
        tmp.path().join("cri"),
        true,
    );
    let name = "myreg.io/acme/app:latest";
    seed_image_metadata(&images_dir, name, &format!("sha256:{}", "1".repeat(64)))?;
    let image: kestrel_oci::ImageRef = name.parse()?;
    let mut meta = image_store.get_image(&image)?;
    for (user, uid, username) in [
        (None, None, ""),
        (Some(""), None, ""),
        (Some("1000"), Some(1000), ""),
        (Some("1000:1001"), Some(1000), ""),
        (Some("0"), Some(0), ""),
        (Some("nobody"), None, "nobody"),
        (Some("app:logs"), None, "app"),
    ] {
        meta.config.user = user.map(str::to_string);
        image_store.save_image_metadata(&image, &meta)?;
        let request = ListImagesRequest::default();
        let listed = ImageService::list_images(&cri, tonic::Request::new(request)).await?;
        let images = listed.into_inner().images;
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].uid.map(|uid| uid.value), uid, "{user:?}");
        assert_eq!(images[0].username, username, "{user:?}");
    }
    Ok(())
}

#[tokio::test]
async fn cri_find_image_matches_short_names_and_strips_tag_from_repo_digests(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let images_dir = tmp.path().join("images");
    let image_store = ImageStore::open(&images_dir)?;
    let digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let other_digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    seed_image_metadata(
        &images_dir,
        "registry-1.docker.io/library/nginx:latest",
        digest,
    )?;
    seed_image_metadata(&images_dir, "myreg.io/acme/app:latest", other_digest)?;

    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let cri = KestrelCriService::new(
        image_store,
        RuntimeBackend::Simulated(rt),
        tmp.path().join("cri"),
        true,
    );

    for alias in [
        "nginx",
        "nginx:latest",
        "docker.io/nginx",
        "docker.io/library/nginx:latest",
        "registry-1.docker.io/library/nginx:latest",
        digest,
    ] {
        let resp = ImageService::image_status(
            &cri,
            tonic::Request::new(ImageStatusRequest {
                image: Some(ImageSpec {
                    image: alias.to_string(),
                    ..ImageSpec::default()
                }),
                verbose: false,
            }),
        )
        .await?
        .into_inner();
        let img = resp
            .image
            .ok_or_else(|| format!("alias '{alias}' not found"))?;
        assert_eq!(img.id, digest);
        assert_eq!(
            img.repo_digests,
            vec![format!("docker.io/library/nginx@{digest}")]
        );

        let listed = ImageService::list_images(
            &cri,
            tonic::Request::new(ListImagesRequest {
                filter: Some(kestrel_daemon::proto::cri_v1::ImageFilter {
                    image: Some(ImageSpec {
                        image: alias.to_string(),
                        ..ImageSpec::default()
                    }),
                }),
            }),
        )
        .await?
        .into_inner();
        assert_eq!(
            listed.images.len(),
            1,
            "list_images filter failed for {alias}"
        );
    }

    let other = ImageService::image_status(
        &cri,
        tonic::Request::new(ImageStatusRequest {
            image: Some(ImageSpec {
                image: "myreg.io/acme/app".to_string(),
                ..ImageSpec::default()
            }),
            verbose: false,
        }),
    )
    .await?
    .into_inner()
    .image
    .ok_or("missing default :latest match for myreg.io/acme/app")?;
    assert_eq!(other.id, other_digest);
    assert_eq!(
        other.repo_digests,
        vec![format!("myreg.io/acme/app@{other_digest}")]
    );
    Ok(())
}

#[tokio::test]
async fn cri_swap_limits_cpuset_oom_and_clearing_resources(
) -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let mib = 1024 * 1024_i64;

    let ctr_id = RuntimeService::create_container(
        &test.cri,
        tonic::Request::new(CreateContainerRequest {
            pod_sandbox_id: sandbox,
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "resources".to_string(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: test.image.clone(),
                    ..ImageSpec::default()
                }),
                linux: Some(LinuxContainerConfig {
                    resources: Some(LinuxContainerResources {
                        cpu_quota: 50_000,
                        cpu_period: 100_000,
                        memory_limit_in_bytes: 256 * mib,
                        memory_swap_limit_in_bytes: 256 * mib,
                        cpuset_cpus: "0".to_string(),
                        cpuset_mems: "0".to_string(),
                        oom_score_adj: 500,
                        ..LinuxContainerResources::default()
                    }),
                    security_context: None,
                }),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        }),
    )
    .await?
    .into_inner()
    .container_id;

    let state = test.rt.inspect_container(&ctr_id)?;
    let cg = state.cgroup_path.ok_or("missing cgroup path")?;
    assert_eq!(fs::read_to_string(cg.join("memory.swap.max"))?.trim(), "0");
    assert_eq!(fs::read_to_string(cg.join("cpuset.cpus"))?.trim(), "0");
    assert_eq!(fs::read_to_string(cg.join("cpuset.mems"))?.trim(), "0");
    let spec = OciSpec::load_from_bundle(&state.bundle)?;
    assert_eq!(spec.process.oom_score_adj, Some(500));

    // Update: 512 MiB total with 256 MiB memory => 256 MiB swap only.
    RuntimeService::update_container_resources(
        &test.cri,
        tonic::Request::new(UpdateContainerResourcesRequest {
            container_id: ctr_id.clone(),
            linux: Some(LinuxContainerResources {
                memory_limit_in_bytes: 256 * mib,
                memory_swap_limit_in_bytes: 512 * mib,
                ..LinuxContainerResources::default()
            }),
            annotations: HashMap::new(),
        }),
    )
    .await?;
    assert_eq!(
        fs::read_to_string(cg.join("memory.swap.max"))?.trim(),
        (256 * mib).to_string()
    );

    // Clear limits with -1.
    RuntimeService::update_container_resources(
        &test.cri,
        tonic::Request::new(UpdateContainerResourcesRequest {
            container_id: ctr_id.clone(),
            linux: Some(LinuxContainerResources {
                cpu_quota: -1,
                cpu_period: 100_000,
                memory_limit_in_bytes: -1,
                memory_swap_limit_in_bytes: -1,
                ..LinuxContainerResources::default()
            }),
            annotations: HashMap::new(),
        }),
    )
    .await?;
    assert_eq!(fs::read_to_string(cg.join("memory.max"))?.trim(), "max");
    assert_eq!(
        fs::read_to_string(cg.join("memory.swap.max"))?.trim(),
        "max"
    );
    assert_eq!(fs::read_to_string(cg.join("cpu.max"))?.trim(), "max 100000");

    // Invalid swap (< memory) returns InvalidArgument.
    let bad_swap = RuntimeService::update_container_resources(
        &test.cri,
        tonic::Request::new(UpdateContainerResourcesRequest {
            container_id: ctr_id,
            linux: Some(LinuxContainerResources {
                memory_limit_in_bytes: 256 * mib,
                memory_swap_limit_in_bytes: 128 * mib,
                ..LinuxContainerResources::default()
            }),
            annotations: HashMap::new(),
        }),
    )
    .await
    .err()
    .ok_or("expected error for swap < memory")?;
    assert_eq!(bad_swap.code(), tonic::Code::InvalidArgument);

    // OciSpec::from_oci_json also computes swap - memory and handles -1.
    let raw = r#"{
        "ociVersion": "1.0.2",
        "process": { "args": ["/bin/sh"] },
        "root": { "path": "/tmp/rootfs" },
        "linux": { "resources": { "memory": { "limit": 1000, "swap": 1000 } } }
    }"#;
    let parsed = OciSpec::from_oci_json(raw)?;
    assert_eq!(parsed.linux.resources.memory_swap_max_bytes, Some(0));

    let raw_unlimited = r#"{
        "ociVersion": "1.0.2",
        "process": { "args": ["/bin/sh"] },
        "root": { "path": "/tmp/rootfs" },
        "linux": { "resources": { "memory": { "limit": 1000, "swap": -1 } } }
    }"#;
    let parsed_unlimited = OciSpec::from_oci_json(raw_unlimited)?;
    assert_eq!(
        parsed_unlimited.linux.resources.memory_swap_max_bytes,
        Some(u64::MAX)
    );
    Ok(())
}

#[tokio::test]
async fn cri_cgroup_parent_rbind_and_mount_propagation() -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let bad = RuntimeService::run_pod_sandbox(
        &test.cri,
        tonic::Request::new(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "bad-cg".to_string(),
                    uid: "bad-cg".to_string(),
                    namespace: "default".to_string(),
                    attempt: 0,
                }),
                linux: Some(LinuxPodSandboxConfig {
                    cgroup_parent: "../escape".to_string(),
                    ..LinuxPodSandboxConfig::default()
                }),
                ..PodSandboxConfig::default()
            }),
            runtime_handler: "kestrel".to_string(),
        }),
    )
    .await
    .err()
    .ok_or("expected invalid cgroup_parent error")?;
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);

    let sandbox = test
        .sandbox(LinuxPodSandboxConfig {
            cgroup_parent: "kubepods/pod-test".to_string(),
            ..LinuxPodSandboxConfig::default()
        })
        .await?;

    let host_a = test.tmp.path().join("host-a");
    let host_b = test.tmp.path().join("host-b");
    fs::create_dir_all(&host_a)?;
    fs::create_dir_all(&host_b)?;
    let ctr_id = RuntimeService::create_container(
        &test.cri,
        tonic::Request::new(CreateContainerRequest {
            pod_sandbox_id: sandbox,
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "app".to_string(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: test.image.clone(),
                    ..ImageSpec::default()
                }),
                mounts: vec![
                    kestrel_daemon::proto::cri_v1::Mount {
                        container_path: "/mnt/a".to_string(),
                        host_path: host_a.display().to_string(),
                        readonly: true,
                        selinux_relabel: false,
                        propagation: 1,
                        recursive_read_only: false,
                    },
                    kestrel_daemon::proto::cri_v1::Mount {
                        container_path: "/mnt/b".to_string(),
                        host_path: host_b.display().to_string(),
                        readonly: false,
                        selinux_relabel: false,
                        propagation: 2,
                        recursive_read_only: false,
                    },
                ],
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        }),
    )
    .await?
    .into_inner()
    .container_id;

    let state = test.rt.inspect_container(&ctr_id)?;
    let cg = state.cgroup_path.ok_or("missing cgroup path")?;
    assert!(
        cg.ends_with(
            std::path::Path::new("kubepods")
                .join("pod-test")
                .join(&ctr_id)
        ),
        "unexpected cgroup path: {}",
        cg.display()
    );
    let spec = OciSpec::load_from_bundle(&state.bundle)?;
    let mount_a = spec
        .mounts
        .iter()
        .find(|m| m.destination == "/mnt/a")
        .ok_or("missing mount /mnt/a")?;
    assert!(mount_a.options.contains(&"rbind".to_string()));
    assert!(!mount_a.options.contains(&"bind".to_string()));
    assert!(mount_a.options.contains(&"ro".to_string()));
    assert!(mount_a.options.contains(&"rslave".to_string()));

    let mount_b = spec
        .mounts
        .iter()
        .find(|m| m.destination == "/mnt/b")
        .ok_or("missing mount /mnt/b")?;
    assert!(mount_b.options.contains(&"rbind".to_string()));
    assert!(mount_b.options.contains(&"rshared".to_string()));

    let status = RuntimeService::container_status(
        &test.cri,
        tonic::Request::new(ContainerStatusRequest {
            container_id: ctr_id,
            verbose: false,
        }),
    )
    .await?
    .into_inner()
    .status
    .ok_or("missing container status")?;
    assert_eq!(status.mounts.len(), 2);
    assert_eq!(status.mounts[0].propagation, 1);
    assert_eq!(status.mounts[1].propagation, 2);
    Ok(())
}

#[tokio::test]
async fn cri_stats_exclude_inactive_file_and_report_writable_layer_and_cpu_rate(
) -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let ctr_id = test.container(&sandbox, None).await?;
    test.start_container(&ctr_id).await?;

    let state = test.rt.inspect_container(&ctr_id)?;
    let cg = state.cgroup_path.ok_or("missing cgroup path")?;
    fs::write(cg.join("memory.current"), "10000\n")?;
    fs::write(cg.join("memory.stat"), "inactive_file 4000\n")?;
    let upper = state.bundle.join("overlay").join("upper");
    fs::create_dir_all(&upper)?;
    fs::write(upper.join("data.bin"), vec![0u8; 123])?;

    let first = RuntimeService::container_stats(
        &test.cri,
        tonic::Request::new(ContainerStatsRequest {
            container_id: ctr_id.clone(),
        }),
    )
    .await?
    .into_inner()
    .stats
    .ok_or("missing stats")?;
    assert_eq!(
        first
            .memory
            .as_ref()
            .and_then(|m| m.usage_bytes.as_ref())
            .map(|v| v.value),
        Some(10_000)
    );
    assert_eq!(
        first
            .memory
            .as_ref()
            .and_then(|m| m.working_set_bytes.as_ref())
            .map(|v| v.value),
        Some(6_000)
    );
    assert_eq!(
        first
            .writable_layer
            .as_ref()
            .and_then(|w| w.used_bytes.as_ref())
            .map(|v| v.value),
        Some(123)
    );
    assert!(
        first
            .writable_layer
            .as_ref()
            .and_then(|w| w.inodes_used.as_ref())
            .map(|v| v.value)
            .unwrap_or(0)
            >= 1
    );

    tokio::time::sleep(Duration::from_millis(20)).await;
    fs::write(cg.join("cpu.stat"), "usage_usec 50000\n")?;
    let second = RuntimeService::container_stats(
        &test.cri,
        tonic::Request::new(ContainerStatsRequest {
            container_id: ctr_id,
        }),
    )
    .await?
    .into_inner()
    .stats
    .ok_or("missing second stats")?;
    let nano_cores = second
        .cpu
        .as_ref()
        .and_then(|c| c.usage_nano_cores.as_ref())
        .map(|v| v.value)
        .unwrap_or(0);
    assert!(
        nano_cores > 0,
        "expected positive usage_nano_cores, got {nano_cores}"
    );
    Ok(())
}

#[tokio::test]
async fn cri_stop_container_honors_stop_signal_and_skips_wait_when_created(
) -> Result<(), Box<dyn std::error::Error>> {
    let (registry, reg_handle) = MockRegistry::start(false).await?;
    registry
        .publish_image(
            "acme/sigquit",
            "v1",
            OciContainerConfig {
                entrypoint: Some(vec!["/bin/app".to_string()]),
                stop_signal: Some("SIGQUIT".to_string()),
                ..OciContainerConfig::default()
            },
            vec![vec![MockImageFile::text("app", "hi")]],
        )
        .await?;
    let tmp = TempDir::new()?;
    let image_store = ImageStore::open(tmp.path().join("images"))?;
    let rt = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let cri = KestrelCriService::new(
        image_store,
        RuntimeBackend::Simulated(rt.clone()),
        tmp.path().join("cri"),
        true,
    );
    let img = format!("{}/acme/sigquit:v1", registry.registry_host());
    ImageService::pull_image(
        &cri,
        tonic::Request::new(PullImageRequest {
            image: Some(ImageSpec {
                image: img.clone(),
                ..ImageSpec::default()
            }),
            ..PullImageRequest::default()
        }),
    )
    .await?;
    reg_handle.abort();

    let sb_id = RuntimeService::run_pod_sandbox(
        &cri,
        tonic::Request::new(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "sig-pod".to_string(),
                    uid: "sig-pod".to_string(),
                    namespace: "default".to_string(),
                    attempt: 0,
                }),
                ..PodSandboxConfig::default()
            }),
            runtime_handler: "kestrel".to_string(),
        }),
    )
    .await?
    .into_inner()
    .pod_sandbox_id;

    let make_ctr = |name: &str| {
        let sb_id = sb_id.clone();
        let img = img.clone();
        let cri = cri.clone();
        let name = name.to_string();
        async move {
            RuntimeService::create_container(
                &cri,
                tonic::Request::new(CreateContainerRequest {
                    pod_sandbox_id: sb_id,
                    config: Some(ContainerConfig {
                        metadata: Some(ContainerMetadata { name, attempt: 0 }),
                        image: Some(ImageSpec {
                            image: img,
                            ..ImageSpec::default()
                        }),
                        ..ContainerConfig::default()
                    }),
                    sandbox_config: None,
                }),
            )
            .await
            .map(|r| r.into_inner().container_id)
        }
    };

    // Custom STOPSIGNAL (SIGQUIT = 3 => exit code 131 in simulated runtime).
    let running_id = make_ctr("running").await?;
    RuntimeService::start_container(
        &cri,
        tonic::Request::new(StartContainerRequest {
            container_id: running_id.clone(),
        }),
    )
    .await?;
    RuntimeService::stop_container(
        &cri,
        tonic::Request::new(StopContainerRequest {
            container_id: running_id.clone(),
            timeout: 2,
        }),
    )
    .await?;
    let status = RuntimeService::container_status(
        &cri,
        tonic::Request::new(ContainerStatusRequest {
            container_id: running_id,
            verbose: false,
        }),
    )
    .await?
    .into_inner()
    .status
    .ok_or("missing status")?;
    assert_eq!(status.exit_code, 131);

    // Created-but-never-started container returns immediately even with long timeout.
    let created_id = make_ctr("never-started").await?;
    let started = std::time::Instant::now();
    RuntimeService::stop_container(
        &cri,
        tonic::Request::new(StopContainerRequest {
            container_id: created_id.clone(),
            timeout: 30,
        }),
    )
    .await?;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        rt.inspect_container(&created_id)?.status,
        kestrel_runtime::ContainerStatus::Stopped
    );
    Ok(())
}

#[tokio::test]
async fn cri_create_container_rolls_back_when_record_save_fails(
) -> Result<(), Box<dyn std::error::Error>> {
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;

    // Block saving to `cri-containers/` by replacing it with a regular file.
    let cri_dir = test.tmp.path().join("cri").join("cri-containers");
    if cri_dir.exists() {
        fs::remove_dir_all(&cri_dir)?;
    }
    fs::create_dir_all(test.tmp.path().join("cri"))?;
    fs::write(&cri_dir, b"not-a-directory")?;

    let err = RuntimeService::create_container(
        &test.cri,
        tonic::Request::new(CreateContainerRequest {
            pod_sandbox_id: sandbox,
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "rollback".to_string(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: test.image.clone(),
                    ..ImageSpec::default()
                }),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        }),
    )
    .await
    .err()
    .ok_or("expected record save failure")?;
    assert_eq!(err.code(), tonic::Code::Internal);
    assert!(
        test.rt.list_containers(true)?.is_empty(),
        "container should have been rolled back on save failure"
    );
    Ok(())
}

/// Kubelet writes the fields by number, so ours have to be those of the official CRI definition.
#[test]
fn cri_field_numbers_are_the_official_ones() -> Result<(), Box<dyn std::error::Error>> {
    use prost::Message;

    let mut resources = vec![0x42, 9, 0x0a, 3];
    resources.extend(b"2MB");
    resources.extend([0x10, 0x80, 0x80, 0x01]); // hugepage_limits = 8
    resources.extend([0x4a, 16, 0x0a, 11]);
    resources.extend(b"memory.high");
    resources.extend([0x12, 1, b'5']); // unified = 9
    resources.extend([0x50, 7]); // memory_swap_limit_in_bytes = 10
    let got = LinuxContainerResources::decode(resources.as_slice())?;
    assert_eq!(got.hugepage_limits.len(), 1);
    assert_eq!(got.hugepage_limits[0].page_size, "2MB");
    assert_eq!(got.hugepage_limits[0].limit, 16384);
    assert_eq!(
        got.unified.get("memory.high").map(String::as_str),
        Some("5")
    );
    assert_eq!(got.memory_swap_limit_in_bytes, 7);

    // runtime_handler = 19
    let image = ImageSpec::decode([0x9a, 0x01, 1, b'k'].as_slice())?;
    assert_eq!(image.runtime_handler, "k");
    // recursive_read_only = 8
    let mount = kestrel_daemon::proto::cri_v1::Mount::decode([0x40, 1].as_slice())?;
    assert!(mount.recursive_read_only);
    Ok(())
}

#[tokio::test]
async fn cri_hugepage_and_unified_limits_reach_the_cgroup() -> Result<(), Box<dyn std::error::Error>>
{
    let test = TestCri::start().await?;
    let sandbox = test.sandbox(LinuxPodSandboxConfig::default()).await?;
    let create = |name: &str| {
        let resources = LinuxContainerResources {
            hugepage_limits: vec![kestrel_daemon::proto::cri_v1::HugepageLimit {
                page_size: "2MB".to_string(),
                limit: 4_194_304,
            }],
            unified: HashMap::from([(name.to_string(), "1000000".to_string())]),
            ..LinuxContainerResources::default()
        };
        tonic::Request::new(CreateContainerRequest {
            pod_sandbox_id: sandbox.clone(),
            config: Some(ContainerConfig {
                image: Some(ImageSpec {
                    image: test.image.clone(),
                    ..ImageSpec::default()
                }),
                linux: Some(LinuxContainerConfig {
                    resources: Some(resources),
                    security_context: None,
                }),
                ..ContainerConfig::default()
            }),
            sandbox_config: None,
        })
    };
    let id = test
        .cri
        .create_container(create("memory.high"))
        .await?
        .into_inner()
        .container_id;
    let cgroup = test
        .rt
        .inspect_container(&id)?
        .cgroup_path
        .ok_or("no cgroup")?;
    assert_eq!(
        fs::read_to_string(cgroup.join("memory.high"))?.trim(),
        "1000000"
    );
    assert_eq!(
        fs::read_to_string(cgroup.join("hugetlb.2MB.max"))?.trim(),
        "4194304"
    );
    // A name that leads out of the container's cgroup.
    assert!(test
        .cri
        .create_container(create("../memory.high"))
        .await
        .is_err());
    Ok(())
}

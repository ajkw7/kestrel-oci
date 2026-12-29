use kestrel_cgroups::{CgroupError, ResourceLimits};
use kestrel_oci::{ImageRef, ImageStore, OciError, Platform, RegistryClient, StoredImageMetadata};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, ContainerStatus, ContainerStdio, MountSpec,
    NamespaceType, OciState, RuntimeError, SecurityConfig, SimulatedContainerRuntime,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tonic::{Request, Response, Status};

use crate::proto::v1::{
    self, runtime_service_server::RuntimeService, ContainerLogsRequest, ContainerLogsResponse,
    ContainerState, ContainerStatsRequest, ContainerStatsResponse, DeleteContainerRequest,
    DeleteContainerResponse, HealthRequest, HealthResponse, InspectContainerRequest,
    InspectContainerResponse, ListContainersRequest, ListContainersResponse, ListImagesRequest,
    ListImagesResponse, PullImageRequest, PullImageResponse, RemoveImageRequest,
    RemoveImageResponse, RunContainerRequest, RunContainerResponse, SimulateCrashRequest,
    SimulateCrashResponse, StopContainerRequest, StopContainerResponse, StoredImageInfo,
};

#[derive(Clone)]
pub enum RuntimeBackend {
    Simulated(Arc<SimulatedContainerRuntime>),
    #[cfg(target_os = "linux")]
    Linux(Arc<kestrel_runtime::LinuxContainerRuntime>),
}

impl RuntimeBackend {
    pub fn mode_name(&self) -> &'static str {
        match self {
            Self::Simulated(_) => "simulated",
            #[cfg(target_os = "linux")]
            Self::Linux(_) => "linux",
        }
    }

    /// The image layers that must not be deleted.
    pub(crate) fn lower_dirs_in_use(&self) -> Result<Vec<PathBuf>, RuntimeError> {
        match self {
            Self::Simulated(rt) => rt.state_store().lower_dirs_in_use(),
            #[cfg(target_os = "linux")]
            Self::Linux(rt) => rt.lower_dirs_in_use(),
        }
    }

    pub(crate) fn as_runtime(&self) -> &dyn ContainerRuntime {
        match self {
            Self::Simulated(rt) => rt.as_ref(),
            #[cfg(target_os = "linux")]
            Self::Linux(rt) => rt.as_ref(),
        }
    }
}

#[derive(Clone)]
pub struct KestrelRuntimeService {
    image_store: ImageStore,
    backend: RuntimeBackend,
}

impl KestrelRuntimeService {
    pub fn new(image_store: ImageStore, backend: RuntimeBackend) -> Self {
        Self {
            image_store,
            backend,
        }
    }
}

#[tonic::async_trait]
impl RuntimeService for KestrelRuntimeService {
    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            status: "SERVING".to_string(),
            runtime_mode: self.backend.mode_name().to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }))
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let req = request.into_inner();
        let img_ref = ImageRef::from_str(&req.image).map_err(oci_err_to_status)?;
        let platform = Platform {
            os: if req.os.is_empty() {
                "linux".to_string()
            } else {
                req.os
            },
            architecture: if req.architecture.is_empty() {
                Platform::default().architecture
            } else {
                req.architecture
            },
            variant: req.variant.filter(|v| !v.is_empty()),
        };

        let client = RegistryClient::new()
            .with_platform(platform)
            .with_insecure_http(req.insecure_http);
        let meta = client
            .pull_image(&img_ref, &self.image_store)
            .await
            .map_err(oci_err_to_status)?;

        Ok(Response::new(PullImageResponse {
            image: Some(image_meta_to_proto(&meta)),
        }))
    }

    async fn list_images(
        &self,
        _request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let store = self.image_store.clone();
        let images = tokio::task::spawn_blocking(move || store.list_images())
            .await
            .map_err(join_err_to_status)?
            .map_err(oci_err_to_status)?;

        Ok(Response::new(ListImagesResponse {
            images: images.iter().map(image_meta_to_proto).collect(),
        }))
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let req = request.into_inner();
        let img_ref = ImageRef::from_str(&req.image).map_err(oci_err_to_status)?;
        let store = self.image_store.clone();
        let backend = self.backend.clone();
        tokio::task::spawn_blocking(move || {
            store.remove_image(&img_ref, || backend.lower_dirs_in_use())
        })
        .await
        .map_err(join_err_to_status)?
        .map_err(oci_err_to_status)?;

        Ok(Response::new(RemoveImageResponse {}))
    }

    async fn run_container(
        &self,
        request: Request<RunContainerRequest>,
    ) -> Result<Response<RunContainerResponse>, Status> {
        let req = request.into_inner();
        let img_ref = ImageRef::from_str(&req.image).map_err(oci_err_to_status)?;

        // The image's files must stay until the container is recorded.
        let hold = self.image_store.hold().await.map_err(oci_err_to_status)?;
        let store_lookup = self.image_store.clone();
        let img_ref_lookup = img_ref.clone();
        let cached = tokio::task::spawn_blocking(move || {
            let meta = store_lookup.get_image(&img_ref_lookup)?;
            Ok::<_, OciError>(store_lookup.renew_layers(meta))
        })
        .await
        .map_err(join_err_to_status)?;

        let image_meta = match cached {
            Ok(meta) => meta,
            Err(_) => {
                let client = RegistryClient::new().with_insecure_http(req.insecure_http);
                client
                    .pull_image(&img_ref, &self.image_store)
                    .await
                    .map_err(oci_err_to_status)?
            }
        };

        let resources = match req.resources {
            Some(r) => {
                ResourceLimits::from_k8s_spec(r.cpu.as_deref(), r.memory.as_deref(), r.pids_max)
                    .map_err(cgroup_err_to_status)?
            }
            None => ResourceLimits::default(),
        };

        let (namespaces, rootless) = match req.namespaces {
            Some(ns) => (build_namespaces(&ns), ns.rootless),
            None => (ContainerCreateConfig::default_namespaces(), false),
        };

        let mounts = req
            .mounts
            .into_iter()
            .map(|m| MountSpec {
                source: m.source,
                destination: m.destination,
                fs_type: m.fs_type,
                options: m.options,
            })
            .collect();

        let annotations: BTreeMap<String, String> = req.annotations.into_iter().collect();

        let cfg = ContainerCreateConfig {
            id: req.id,
            image: image_meta,
            command: if req.has_command {
                Some(req.command)
            } else {
                None
            },
            args: if req.has_args { Some(req.args) } else { None },
            env: req.env,
            cwd: req.cwd.filter(|s| !s.is_empty()),
            hostname: req.hostname.filter(|s| !s.is_empty()),
            resources,
            device_rules: Vec::new(),
            namespaces,
            pid_namespace_of: None,
            network_namespace: None,
            ipc_namespace: None,
            mounts,
            readonly_rootfs: req.readonly_rootfs,
            rootless,
            annotations,
            security: SecurityConfig::default(),
            stdio: ContainerStdio::default(),
        };

        let backend = self.backend.clone();
        // This goes on if the client gives up, so it takes the hold along.
        let state = tokio::task::spawn_blocking(move || {
            let _hold = hold;
            backend.as_runtime().run_container(cfg)
        })
        .await
        .map_err(join_err_to_status)?
        .map_err(runtime_err_to_status)?;

        Ok(Response::new(RunContainerResponse {
            state: Some(oci_state_to_proto(&state)),
        }))
    }

    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        let state = tokio::task::spawn_blocking(move || {
            backend
                .as_runtime()
                .stop_container(&req.id, req.timeout_secs)
        })
        .await
        .map_err(join_err_to_status)?
        .map_err(runtime_err_to_status)?;

        Ok(Response::new(StopContainerResponse {
            state: Some(oci_state_to_proto(&state)),
        }))
    }

    async fn delete_container(
        &self,
        request: Request<DeleteContainerRequest>,
    ) -> Result<Response<DeleteContainerResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        tokio::task::spawn_blocking(move || {
            backend.as_runtime().delete_container(&req.id, req.force)
        })
        .await
        .map_err(join_err_to_status)?
        .map_err(runtime_err_to_status)?;

        Ok(Response::new(DeleteContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        let states = tokio::task::spawn_blocking(move || {
            backend.as_runtime().list_containers(req.include_stopped)
        })
        .await
        .map_err(join_err_to_status)?
        .map_err(runtime_err_to_status)?;

        Ok(Response::new(ListContainersResponse {
            containers: states.iter().map(oci_state_to_proto).collect(),
        }))
    }

    async fn inspect_container(
        &self,
        request: Request<InspectContainerRequest>,
    ) -> Result<Response<InspectContainerResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        let state =
            tokio::task::spawn_blocking(move || backend.as_runtime().inspect_container(&req.id))
                .await
                .map_err(join_err_to_status)?
                .map_err(runtime_err_to_status)?;

        Ok(Response::new(InspectContainerResponse {
            state: Some(oci_state_to_proto(&state)),
        }))
    }

    async fn container_logs(
        &self,
        request: Request<ContainerLogsRequest>,
    ) -> Result<Response<ContainerLogsResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        let logs =
            tokio::task::spawn_blocking(move || backend.as_runtime().container_logs(&req.id))
                .await
                .map_err(join_err_to_status)?
                .map_err(runtime_err_to_status)?;

        Ok(Response::new(ContainerLogsResponse { logs }))
    }

    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        let stats =
            tokio::task::spawn_blocking(move || backend.as_runtime().container_stats(&req.id))
                .await
                .map_err(join_err_to_status)?
                .map_err(runtime_err_to_status)?;

        Ok(Response::new(ContainerStatsResponse {
            cpu_usage_usec: stats.cpu_usage_usec,
            cpu_user_usec: stats.cpu_user_usec,
            cpu_system_usec: stats.cpu_system_usec,
            nr_periods: stats.nr_periods,
            nr_throttled: stats.nr_throttled,
            throttled_usec: stats.throttled_usec,
            memory_current_bytes: stats.memory_current_bytes,
            oom_events: stats.oom_events,
            oom_kill_events: stats.oom_kill_events,
            pids_current: stats.pids_current,
        }))
    }

    async fn simulate_crash(
        &self,
        request: Request<SimulateCrashRequest>,
    ) -> Result<Response<SimulateCrashResponse>, Status> {
        let req = request.into_inner();
        match &self.backend {
            RuntimeBackend::Simulated(rt) => {
                let rt = Arc::clone(rt);
                let state =
                    tokio::task::spawn_blocking(move || rt.simulate_crash(&req.id, req.exit_code))
                        .await
                        .map_err(join_err_to_status)?
                        .map_err(runtime_err_to_status)?;
                Ok(Response::new(SimulateCrashResponse {
                    state: Some(oci_state_to_proto(&state)),
                }))
            }
            #[cfg(target_os = "linux")]
            RuntimeBackend::Linux(_) => Err(Status::failed_precondition(
                "simulate_crash is only supported in --simulate mode",
            )),
        }
    }
}

fn build_namespaces(policy: &v1::NamespacePolicy) -> Vec<NamespaceType> {
    let mut ns = Vec::new();
    if policy.pid {
        ns.push(NamespaceType::Pid);
    }
    if policy.mount {
        ns.push(NamespaceType::Mount);
    }
    if policy.ipc {
        ns.push(NamespaceType::Ipc);
    }
    if policy.uts {
        ns.push(NamespaceType::Uts);
    }
    if policy.network {
        ns.push(NamespaceType::Network);
    }
    if policy.rootless {
        ns.push(NamespaceType::User);
    }
    ns
}

fn status_to_string(status: ContainerStatus) -> String {
    match status {
        ContainerStatus::Creating => "creating".to_string(),
        ContainerStatus::Created => "created".to_string(),
        ContainerStatus::Running => "running".to_string(),
        ContainerStatus::Stopped => "stopped".to_string(),
    }
}

fn image_meta_to_proto(meta: &StoredImageMetadata) -> StoredImageInfo {
    StoredImageInfo {
        reference: meta.reference.clone(),
        manifest_digest: meta.manifest_digest.clone(),
        config_digest: meta.config_digest.clone(),
        layer_digests: meta.layer_digests.clone(),
        lower_dirs: meta
            .lower_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        total_size_bytes: meta.total_size_bytes,
        platform: Some(v1::Platform {
            os: meta.platform.os.clone(),
            architecture: meta.platform.architecture.clone(),
            variant: meta.platform.variant.clone(),
        }),
        pulled_at: meta.pulled_at.clone(),
    }
}

fn oci_state_to_proto(state: &OciState) -> ContainerState {
    ContainerState {
        oci_version: state.oci_version.clone(),
        id: state.id.clone(),
        status: status_to_string(state.status),
        pid: state.pid,
        bundle: state.bundle.display().to_string(),
        annotations: state
            .annotations
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        image: state.image.clone(),
        image_digest: state.image_digest.clone(),
        created_at: state.created_at.clone(),
        exit_code: state.exit_code,
        cgroup_path: state.cgroup_path.as_ref().map(|p| p.display().to_string()),
        overlay_merged: state
            .overlay_merged
            .as_ref()
            .map(|p| p.display().to_string()),
    }
}

fn oci_err_to_status(err: OciError) -> Status {
    match err {
        OciError::ImageNotFound(_) => Status::not_found(err.to_string()),
        OciError::InvalidImageRef(_, _)
        | OciError::InvalidDigest(_)
        | OciError::UnsafeTarEntry(_) => Status::invalid_argument(err.to_string()),
        _ => Status::internal(err.to_string()),
    }
}

fn runtime_err_to_status(err: RuntimeError) -> Status {
    match err {
        RuntimeError::NotFound(_) => Status::not_found(err.to_string()),
        RuntimeError::AlreadyExists(_) => Status::already_exists(err.to_string()),
        RuntimeError::InvalidContainerId(_)
        | RuntimeError::EmptyCommand
        | RuntimeError::InvalidConfig(_)
        | RuntimeError::InvalidCString(_) => Status::invalid_argument(err.to_string()),
        _ => Status::internal(err.to_string()),
    }
}

fn cgroup_err_to_status(err: CgroupError) -> Status {
    match err {
        CgroupError::InvalidContainerId(_)
        | CgroupError::InvalidCpuQuantity(_, _)
        | CgroupError::InvalidMemoryQuantity(_, _)
        | CgroupError::InvalidCpuWeight(_)
        | CgroupError::InvalidCpuPeriod(_)
        | CgroupError::Overflow(_) => Status::invalid_argument(err.to_string()),
        _ => Status::internal(err.to_string()),
    }
}

fn join_err_to_status(err: tokio::task::JoinError) -> Status {
    Status::internal(format!("blocking runtime task failed: {err}"))
}

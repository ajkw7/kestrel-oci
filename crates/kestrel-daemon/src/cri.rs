use chrono::Utc;
use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ImageRef, ImageStore, Platform, RegistryClient, StoredImageMetadata};
use kestrel_runtime::{
    oci_cpu_shares_to_weight, ContainerCreateConfig, ContainerStatus, ExecSpec, MountSpec,
    NamespaceType,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::proto::cri_v1::{
    self, image_service_server::ImageService, runtime_service_server::RuntimeService,
    AttachRequest, AttachResponse, Container, ContainerAttributes, ContainerState,
    ContainerStats, ContainerStatsRequest, ContainerStatsResponse, ContainerStatusRequest,
    ContainerStatusResponse, CpuUsage, CreateContainerRequest, CreateContainerResponse,
    ExecRequest, ExecResponse, ExecSyncRequest, ExecSyncResponse, FilesystemIdentifier,
    FilesystemUsage, Image, ImageFsInfoRequest, ImageFsInfoResponse, ImageSpec,
    ImageStatusRequest, ImageStatusResponse, LinuxContainerResources, LinuxPodSandboxStats,
    LinuxRuntimeConfiguration, ListContainerStatsRequest, ListContainerStatsResponse,
    ListContainersRequest, ListContainersResponse, ListImagesRequest, ListImagesResponse,
    ListPodSandboxRequest, ListPodSandboxResponse, ListPodSandboxStatsRequest,
    ListPodSandboxStatsResponse, MemoryUsage, PodSandbox, PodSandboxAttributes,
    PodSandboxNetworkStatus, PodSandboxState, PodSandboxStats, PodSandboxStatsRequest,
    PodSandboxStatsResponse, PodSandboxStatus, PodSandboxStatusRequest, PodSandboxStatusResponse,
    PortForwardRequest, PortForwardResponse, PullImageRequest, PullImageResponse,
    RemoveContainerRequest, RemoveContainerResponse, RemoveImageRequest, RemoveImageResponse,
    RemovePodSandboxRequest, RemovePodSandboxResponse, ReopenContainerLogRequest,
    ReopenContainerLogResponse, RunPodSandboxRequest, RunPodSandboxResponse, RuntimeCondition,
    RuntimeConfigRequest, RuntimeConfigResponse, RuntimeHandler, RuntimeHandlerFeatures,
    RuntimeStatus, StartContainerRequest, StartContainerResponse, StatusRequest, StatusResponse,
    StopContainerRequest, StopContainerResponse, StopPodSandboxRequest, StopPodSandboxResponse,
    UInt64Value, UpdateContainerResourcesRequest, UpdateContainerResourcesResponse,
    UpdateRuntimeConfigRequest, UpdateRuntimeConfigResponse, VersionRequest, VersionResponse,
};
use crate::service::RuntimeBackend;

static NEXT_SANDBOX_IP: AtomicU32 = AtomicU32::new(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SandboxRecord {
    id: String,
    name: String,
    uid: String,
    namespace: String,
    attempt: u32,
    hostname: String,
    log_directory: String,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    runtime_handler: String,
    ready: bool,
    created_at_ns: i64,
    ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CriContainerRecord {
    id: String,
    pod_sandbox_id: String,
    name: String,
    attempt: u32,
    image: String,
    image_ref: String,
    log_path: String,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    created_at_ns: i64,
    started_at_ns: i64,
    finished_at_ns: i64,
    exit_code: i32,
    mounts: Vec<CriMountRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CriMountRecord {
    container_path: String,
    host_path: String,
    readonly: bool,
}

/// Kubernetes CRI `runtime.v1` adapter backed by Kestrel's `ImageStore` and `RuntimeBackend`.
#[derive(Clone)]
pub struct KestrelCriService {
    image_store: ImageStore,
    backend: RuntimeBackend,
    state_dir: PathBuf,
    insecure_http: bool,
}

#[allow(clippy::result_large_err)]
impl KestrelCriService {
    pub fn new(
        image_store: ImageStore,
        backend: RuntimeBackend,
        state_dir: impl Into<PathBuf>,
        insecure_http: bool,
    ) -> Self {
        Self {
            image_store,
            backend,
            state_dir: state_dir.into(),
            insecure_http,
        }
    }

    fn sandboxes_dir(&self) -> PathBuf {
        self.state_dir.join("sandboxes")
    }

    fn cri_containers_dir(&self) -> PathBuf {
        self.state_dir.join("cri-containers")
    }

    fn save_json_atomic<T: Serialize>(dir: &Path, id: &str, value: &T) -> Result<(), Status> {
        fs::create_dir_all(dir)
            .map_err(|e| Status::internal(format!("create dir {}: {e}", dir.display())))?;
        let final_path = dir.join(format!("{id}.json"));
        let tmp_path = dir.join(format!(".{id}-{}.tmp", Uuid::new_v4().simple()));
        let bytes = serde_json::to_vec_pretty(value)
            .map_err(|e| Status::internal(format!("serialize {id}: {e}")))?;
        fs::write(&tmp_path, bytes)
            .map_err(|e| Status::internal(format!("write {}: {e}", tmp_path.display())))?;
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| Status::internal(format!("rename {}: {e}", final_path.display())))?;
        Ok(())
    }

    fn load_json<T: for<'de> Deserialize<'de>>(dir: &Path, id: &str) -> Result<T, Status> {
        let path = dir.join(format!("{id}.json"));
        if !path.exists() {
            return Err(Status::not_found(format!("record '{id}' not found")));
        }
        let raw = fs::read(&path)
            .map_err(|e| Status::internal(format!("read {}: {e}", path.display())))?;
        serde_json::from_slice(&raw)
            .map_err(|e| Status::internal(format!("parse {}: {e}", path.display())))
    }

    fn list_json<T: for<'de> Deserialize<'de>>(dir: &Path) -> Result<Vec<T>, Status> {
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let entries = fs::read_dir(dir)
            .map_err(|e| Status::internal(format!("read_dir {}: {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| Status::internal(format!("dir entry: {e}")))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path)
                .map_err(|e| Status::internal(format!("read {}: {e}", path.display())))?;
            let rec: T = serde_json::from_slice(&raw)
                .map_err(|e| Status::internal(format!("parse {}: {e}", path.display())))?;
            out.push(rec);
        }
        Ok(out)
    }

    fn remove_json(dir: &Path, id: &str) -> Result<(), Status> {
        let path = dir.join(format!("{id}.json"));
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| Status::internal(format!("remove {}: {e}", path.display())))?;
        }
        Ok(())
    }

    fn now_nanos() -> i64 {
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    }

    fn labels_match(labels: &BTreeMap<String, String>, selector: &HashMap<String, String>) -> bool {
        selector
            .iter()
            .all(|(k, v)| labels.get(k).map(String::as_str) == Some(v.as_str()))
    }

    fn translate_resources(res: Option<&LinuxContainerResources>) -> ResourceLimits {
        let mut limits = ResourceLimits::default();
        let Some(r) = res else {
            return limits;
        };
        if r.cpu_quota > 0 {
            limits.cpu_quota_us = Some(r.cpu_quota as u64);
        }
        if r.cpu_period > 0 {
            limits.cpu_period_us = r.cpu_period as u64;
        }
        if r.cpu_shares > 0 {
            limits.cpu_weight = Some(oci_cpu_shares_to_weight(r.cpu_shares as u64));
        }
        if r.memory_limit_in_bytes > 0 {
            limits.memory_max_bytes = Some(r.memory_limit_in_bytes as u64);
        }
        if r.memory_swap_limit_in_bytes > 0 {
            limits.memory_swap_max_bytes = Some(r.memory_swap_limit_in_bytes as u64);
        }
        limits
    }

    fn write_cri_log_line(log_dir: &str, log_path: &str, line: &str) {
        if log_dir.is_empty() || log_path.is_empty() {
            return;
        }
        let full = Path::new(log_dir).join(log_path);
        if let Some(parent) = full.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let ts = Utc::now().to_rfc3339();
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&full) {
            let _ = writeln!(f, "{ts} stdout F {line}");
        }
    }

    fn stored_image_to_cri(meta: &StoredImageMetadata) -> Image {
        Image {
            id: meta.manifest_digest.clone(),
            repo_tags: vec![meta.reference.clone()],
            repo_digests: vec![format!("{}@{}", meta.reference, meta.manifest_digest)],
            size: meta.total_size_bytes,
            username: String::new(),
            spec: Some(ImageSpec {
                image: meta.reference.clone(),
                annotations: HashMap::new(),
                runtime_handler: String::new(),
            }),
            pinned: false,
        }
    }

    fn runtime_state_to_cri(status: ContainerStatus) -> ContainerState {
        match status {
            ContainerStatus::Creating | ContainerStatus::Created => ContainerState::ContainerCreated,
            ContainerStatus::Running => ContainerState::ContainerRunning,
            ContainerStatus::Stopped => ContainerState::ContainerExited,
        }
    }

    fn compute_container_stats(
        &self,
        rec: &CriContainerRecord,
    ) -> Result<ContainerStats, Status> {
        let now = Self::now_nanos();
        let cg = self
            .backend
            .as_runtime()
            .container_stats(&rec.id)
            .unwrap_or_default();
        Ok(ContainerStats {
            attributes: Some(ContainerAttributes {
                id: rec.id.clone(),
                metadata: Some(cri_v1::ContainerMetadata {
                    name: rec.name.clone(),
                    attempt: rec.attempt,
                }),
                labels: rec.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                annotations: rec
                    .annotations
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            }),
            cpu: Some(CpuUsage {
                timestamp: now,
                usage_core_nano_seconds: Some(UInt64Value {
                    value: cg.cpu_usage_usec.saturating_mul(1_000),
                }),
                usage_nano_cores: Some(UInt64Value { value: 0 }),
            }),
            memory: Some(MemoryUsage {
                timestamp: now,
                working_set_bytes: Some(UInt64Value {
                    value: cg.memory_current_bytes,
                }),
                available_bytes: None,
                usage_bytes: Some(UInt64Value {
                    value: cg.memory_current_bytes,
                }),
            }),
            writable_layer: Some(FilesystemUsage {
                timestamp: now,
                fs_id: Some(FilesystemIdentifier {
                    mountpoint: self.state_dir.display().to_string(),
                }),
                used_bytes: Some(UInt64Value { value: 0 }),
                inodes_used: Some(UInt64Value { value: 0 }),
            }),
        })
    }

    fn find_image(&self, spec_str: &str) -> Result<Option<StoredImageMetadata>, Status> {
        let store = self.image_store.clone();
        let images = store
            .list_images()
            .map_err(|e| Status::internal(format!("list images: {e}")))?;
        Ok(images
            .into_iter()
            .find(|m| m.reference == spec_str || m.manifest_digest == spec_str))
    }

    fn dir_size_bytes(path: &Path) -> u64 {
        let Ok(entries) = fs::read_dir(path) else {
            return 0;
        };
        let mut total = 0u64;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total = total.saturating_add(Self::dir_size_bytes(&p));
            } else if let Ok(meta) = p.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
        total
    }
}

#[tonic::async_trait]
impl RuntimeService for KestrelCriService {
    async fn version(
        &self,
        _request: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: "0.1.0".to_string(),
            runtime_name: "kestrel".to_string(),
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
            runtime_api_version: "v1".to_string(),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        let req = request.into_inner();
        let handler = req.runtime_handler;
        if !handler.is_empty() && handler != "kestrel" {
            return Err(Status::invalid_argument(format!(
                "unsupported runtime_handler '{handler}'; supported: '', 'kestrel'"
            )));
        }
        let cfg = req
            .config
            .ok_or_else(|| Status::invalid_argument("missing PodSandboxConfig"))?;
        let meta = cfg.metadata.unwrap_or_default();
        let short = &Uuid::new_v4().simple().to_string()[..12];
        let id = format!("kestrel-sb-{short}");
        let octet = NEXT_SANDBOX_IP.fetch_add(1, Ordering::Relaxed) % 250 + 2;
        let ip = format!("10.88.0.{octet}");

        let rec = SandboxRecord {
            id: id.clone(),
            name: meta.name,
            uid: meta.uid,
            namespace: meta.namespace,
            attempt: meta.attempt,
            hostname: cfg.hostname,
            log_directory: cfg.log_directory,
            labels: cfg.labels.into_iter().collect(),
            annotations: cfg.annotations.into_iter().collect(),
            runtime_handler: handler,
            ready: true,
            created_at_ns: Self::now_nanos(),
            ip,
        };
        Self::save_json_atomic(&self.sandboxes_dir(), &id, &rec)?;
        Ok(Response::new(RunPodSandboxResponse {
            pod_sandbox_id: id,
        }))
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let mut rec: SandboxRecord = Self::load_json(&self.sandboxes_dir(), &id)?;
        let containers: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        for c in containers.into_iter().filter(|c| c.pod_sandbox_id == id) {
            let backend = self.backend.clone();
            let cid = c.id.clone();
            let _ = tokio::task::spawn_blocking(move || backend.as_runtime().stop_container(&cid, 5))
                .await;
        }
        rec.ready = false;
        Self::save_json_atomic(&self.sandboxes_dir(), &id, &rec)?;
        Ok(Response::new(StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let containers: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        for c in containers.into_iter().filter(|c| c.pod_sandbox_id == id) {
            let backend = self.backend.clone();
            let cid = c.id.clone();
            let _ =
                tokio::task::spawn_blocking(move || backend.as_runtime().delete_container(&cid, true))
                    .await;
            let _ = Self::remove_json(&self.cri_containers_dir(), &c.id);
        }
        Self::remove_json(&self.sandboxes_dir(), &id)?;
        Ok(Response::new(RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let rec: SandboxRecord = Self::load_json(&self.sandboxes_dir(), &id)?;
        let state = if rec.ready {
            PodSandboxState::SandboxReady as i32
        } else {
            PodSandboxState::SandboxNotready as i32
        };
        Ok(Response::new(PodSandboxStatusResponse {
            status: Some(PodSandboxStatus {
                id: rec.id,
                metadata: Some(cri_v1::PodSandboxMetadata {
                    name: rec.name,
                    uid: rec.uid,
                    namespace: rec.namespace,
                    attempt: rec.attempt,
                }),
                state,
                created_at: rec.created_at_ns,
                network: Some(PodSandboxNetworkStatus {
                    ip: rec.ip,
                    additional_ips: Vec::new(),
                }),
                linux: None,
                labels: rec.labels.into_iter().collect(),
                annotations: rec.annotations.into_iter().collect(),
                runtime_handler: rec.runtime_handler,
            }),
            info: HashMap::new(),
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        let filter = request.into_inner().filter;
        let records: Vec<SandboxRecord> = Self::list_json(&self.sandboxes_dir())?;
        let mut items = Vec::new();
        for rec in records {
            let state = if rec.ready {
                PodSandboxState::SandboxReady as i32
            } else {
                PodSandboxState::SandboxNotready as i32
            };
            if let Some(ref f) = filter {
                if !f.id.is_empty() && rec.id != f.id {
                    continue;
                }
                if let Some(ref sv) = f.state {
                    if sv.state != state {
                        continue;
                    }
                }
                if !Self::labels_match(&rec.labels, &f.label_selector) {
                    continue;
                }
            }
            items.push(PodSandbox {
                id: rec.id,
                metadata: Some(cri_v1::PodSandboxMetadata {
                    name: rec.name,
                    uid: rec.uid,
                    namespace: rec.namespace,
                    attempt: rec.attempt,
                }),
                state,
                created_at: rec.created_at_ns,
                labels: rec.labels.into_iter().collect(),
                annotations: rec.annotations.into_iter().collect(),
                runtime_handler: rec.runtime_handler,
            });
        }
        Ok(Response::new(ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let req = request.into_inner();
        let sb: SandboxRecord = Self::load_json(&self.sandboxes_dir(), &req.pod_sandbox_id)?;
        if !sb.ready {
            return Err(Status::failed_precondition(format!(
                "sandbox '{}' is not ready",
                sb.id
            )));
        }

        let cfg = req
            .config
            .ok_or_else(|| Status::invalid_argument("missing ContainerConfig"))?;
        let meta = cfg.metadata.unwrap_or_default();
        let image_ref_str = cfg
            .image
            .as_ref()
            .map(|i| i.image.clone())
            .unwrap_or_default();
        if image_ref_str.is_empty() {
            return Err(Status::invalid_argument("missing image reference"));
        }

        let img_meta = match self.find_image(&image_ref_str)? {
            Some(m) => m,
            None => {
                let parsed = ImageRef::from_str(&image_ref_str)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let client = RegistryClient::new().with_insecure_http(self.insecure_http);
                client
                    .pull_image(&parsed, &self.image_store)
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?
            }
        };

        let short = &Uuid::new_v4().simple().to_string()[..12];
        let id = format!("kestrel-ctr-{short}");
        let mut annotations: BTreeMap<String, String> = cfg.annotations.into_iter().collect();
        annotations.insert("io.kubernetes.cri.sandbox-id".to_string(), sb.id.clone());
        annotations.insert(
            "io.kubernetes.cri.image-name".to_string(),
            image_ref_str.clone(),
        );
        let labels: BTreeMap<String, String> = cfg.labels.into_iter().collect();

        let resources = Self::translate_resources(cfg.linux.as_ref().and_then(|l| l.resources.as_ref()));
        let readonly_rootfs = cfg
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .is_some_and(|sc| sc.readonly_rootfs);

        let mount_records: Vec<CriMountRecord> = cfg
            .mounts
            .iter()
            .map(|m| CriMountRecord {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
            })
            .collect();
        let mounts: Vec<MountSpec> = cfg
            .mounts
            .into_iter()
            .map(|m| {
                let mut options = vec!["bind".to_string()];
                if m.readonly {
                    options.push("ro".to_string());
                }
                MountSpec {
                    destination: m.container_path,
                    fs_type: "none".to_string(),
                    source: m.host_path,
                    options,
                }
            })
            .collect();

        let env: Vec<String> = cfg
            .envs
            .into_iter()
            .map(|kv| format!("{}={}", kv.key, kv.value))
            .collect();

        let create_cfg = ContainerCreateConfig {
            id: id.clone(),
            image: img_meta.clone(),
            command: if cfg.command.is_empty() {
                None
            } else {
                Some(cfg.command)
            },
            args: if cfg.args.is_empty() {
                None
            } else {
                Some(cfg.args)
            },
            env,
            cwd: if cfg.working_dir.is_empty() {
                None
            } else {
                Some(cfg.working_dir)
            },
            hostname: if sb.hostname.is_empty() {
                None
            } else {
                Some(sb.hostname.clone())
            },
            resources,
            namespaces: vec![
                NamespaceType::Pid,
                NamespaceType::Mount,
                NamespaceType::Ipc,
                NamespaceType::Uts,
                NamespaceType::Network,
            ],
            mounts,
            readonly_rootfs,
            rootless: false,
            annotations: annotations.clone(),
        };

        let backend = self.backend.clone();
        tokio::task::spawn_blocking(move || backend.as_runtime().create_container(create_cfg))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;

        let rec = CriContainerRecord {
            id: id.clone(),
            pod_sandbox_id: sb.id,
            name: meta.name,
            attempt: meta.attempt,
            image: image_ref_str,
            image_ref: img_meta.manifest_digest,
            log_path: cfg.log_path,
            labels,
            annotations,
            created_at_ns: Self::now_nanos(),
            started_at_ns: 0,
            finished_at_ns: 0,
            exit_code: 0,
            mounts: mount_records,
        };
        Self::save_json_atomic(&self.cri_containers_dir(), &id, &rec)?;
        Ok(Response::new(CreateContainerResponse { container_id: id }))
    }

    async fn start_container(
        &self,
        request: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let mut rec: CriContainerRecord = Self::load_json(&self.cri_containers_dir(), &id)?;
        let backend = self.backend.clone();
        let cid = id.clone();
        tokio::task::spawn_blocking(move || backend.as_runtime().start_container(&cid))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;

        rec.started_at_ns = Self::now_nanos();
        Self::save_json_atomic(&self.cri_containers_dir(), &id, &rec)?;

        if let Ok(sb) = Self::load_json::<SandboxRecord>(&self.sandboxes_dir(), &rec.pod_sandbox_id) {
            Self::write_cri_log_line(
                &sb.log_directory,
                &rec.log_path,
                &format!("started container={id} image={}", rec.image),
            );
        }

        Ok(Response::new(StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let req = request.into_inner();
        let id = req.container_id;
        let mut rec: CriContainerRecord = Self::load_json(&self.cri_containers_dir(), &id)?;
        let timeout = req.timeout.max(0) as u64;
        let backend = self.backend.clone();
        let cid = id.clone();
        let state =
            tokio::task::spawn_blocking(move || backend.as_runtime().stop_container(&cid, timeout))
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .map_err(|e| Status::internal(e.to_string()))?;

        rec.finished_at_ns = Self::now_nanos();
        rec.exit_code = state.exit_code.unwrap_or(0);
        Self::save_json_atomic(&self.cri_containers_dir(), &id, &rec)?;
        Ok(Response::new(StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let backend = self.backend.clone();
        let cid = id.clone();
        tokio::task::spawn_blocking(move || backend.as_runtime().delete_container(&cid, true))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;
        Self::remove_json(&self.cri_containers_dir(), &id)?;
        Ok(Response::new(RemoveContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let filter = request.into_inner().filter;
        let records: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        let mut containers = Vec::new();
        for rec in records {
            let rt_state = self
                .backend
                .as_runtime()
                .inspect_container(&rec.id)
                .map(|s| Self::runtime_state_to_cri(s.status))
                .unwrap_or(ContainerState::ContainerUnknown) as i32;
            if let Some(ref f) = filter {
                if !f.id.is_empty() && rec.id != f.id {
                    continue;
                }
                if !f.pod_sandbox_id.is_empty() && rec.pod_sandbox_id != f.pod_sandbox_id {
                    continue;
                }
                if let Some(ref sv) = f.state {
                    if sv.state != rt_state {
                        continue;
                    }
                }
                if !Self::labels_match(&rec.labels, &f.label_selector) {
                    continue;
                }
            }
            containers.push(Container {
                id: rec.id,
                pod_sandbox_id: rec.pod_sandbox_id,
                metadata: Some(cri_v1::ContainerMetadata {
                    name: rec.name,
                    attempt: rec.attempt,
                }),
                image: Some(ImageSpec {
                    image: rec.image,
                    annotations: HashMap::new(),
                    runtime_handler: String::new(),
                }),
                image_ref: rec.image_ref,
                state: rt_state,
                created_at: rec.created_at_ns,
                labels: rec.labels.into_iter().collect(),
                annotations: rec.annotations.into_iter().collect(),
            });
        }
        Ok(Response::new(ListContainersResponse { containers }))
    }

    async fn container_status(
        &self,
        request: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        let id = request.into_inner().container_id;
        let rec: CriContainerRecord = Self::load_json(&self.cri_containers_dir(), &id)?;
        let oci_state = self
            .backend
            .as_runtime()
            .inspect_container(&id)
            .map_err(|e| Status::not_found(e.to_string()))?;
        let state = Self::runtime_state_to_cri(oci_state.status) as i32;
        let log_path = Self::load_json::<SandboxRecord>(&self.sandboxes_dir(), &rec.pod_sandbox_id)
            .ok()
            .filter(|sb| !sb.log_directory.is_empty() && !rec.log_path.is_empty())
            .map(|sb| {
                Path::new(&sb.log_directory)
                    .join(&rec.log_path)
                    .display()
                    .to_string()
            })
            .unwrap_or_default();

        Ok(Response::new(ContainerStatusResponse {
            status: Some(cri_v1::ContainerStatus {
                id: rec.id,
                metadata: Some(cri_v1::ContainerMetadata {
                    name: rec.name,
                    attempt: rec.attempt,
                }),
                state,
                created_at: rec.created_at_ns,
                started_at: rec.started_at_ns,
                finished_at: rec.finished_at_ns,
                exit_code: oci_state.exit_code.unwrap_or(rec.exit_code),
                image: Some(ImageSpec {
                    image: rec.image,
                    annotations: HashMap::new(),
                    runtime_handler: String::new(),
                }),
                image_ref: rec.image_ref,
                reason: String::new(),
                message: String::new(),
                labels: rec.labels.into_iter().collect(),
                annotations: rec.annotations.into_iter().collect(),
                mounts: rec
                    .mounts
                    .into_iter()
                    .map(|m| cri_v1::Mount {
                        container_path: m.container_path,
                        host_path: m.host_path,
                        readonly: m.readonly,
                        selinux_relabel: false,
                        propagation: 0,
                    })
                    .collect(),
                log_path,
            }),
            info: HashMap::new(),
        }))
    }

    async fn update_container_resources(
        &self,
        request: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        let req = request.into_inner();
        let limits = Self::translate_resources(req.linux.as_ref());
        let backend = self.backend.clone();
        let id = req.container_id;
        tokio::task::spawn_blocking(move || backend.as_runtime().update_resources(&id, &limits))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(UpdateContainerResourcesResponse {}))
    }

    async fn reopen_container_log(
        &self,
        _request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        Ok(Response::new(ReopenContainerLogResponse {}))
    }

    async fn exec_sync(
        &self,
        request: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        let req = request.into_inner();
        let backend = self.backend.clone();
        let id = req.container_id;
        let spec = ExecSpec {
            args: req.cmd,
            ..ExecSpec::default()
        };
        let out =
            tokio::task::spawn_blocking(move || backend.as_runtime().exec_in_container(&id, spec))
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(ExecSyncResponse {
            stdout: out.stdout,
            stderr: out.stderr,
            exit_code: out.exit_code,
        }))
    }

    async fn exec(
        &self,
        _request: Request<ExecRequest>,
    ) -> Result<Response<ExecResponse>, Status> {
        Err(Status::unimplemented("CRI streaming Exec is not implemented"))
    }

    async fn attach(
        &self,
        _request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        Err(Status::unimplemented(
            "CRI streaming Attach is not implemented",
        ))
    }

    async fn port_forward(
        &self,
        _request: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        Err(Status::unimplemented(
            "CRI streaming PortForward is not implemented",
        ))
    }

    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let id = request.into_inner().container_id;
        let rec: CriContainerRecord = Self::load_json(&self.cri_containers_dir(), &id)?;
        let stats = self.compute_container_stats(&rec)?;
        Ok(Response::new(ContainerStatsResponse { stats: Some(stats) }))
    }

    async fn list_container_stats(
        &self,
        request: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        let filter = request.into_inner().filter;
        let records: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        let mut stats = Vec::new();
        for rec in records {
            if let Some(ref f) = filter {
                if !f.id.is_empty() && rec.id != f.id {
                    continue;
                }
                if !f.pod_sandbox_id.is_empty() && rec.pod_sandbox_id != f.pod_sandbox_id {
                    continue;
                }
                if !Self::labels_match(&rec.labels, &f.label_selector) {
                    continue;
                }
            }
            stats.push(self.compute_container_stats(&rec)?);
        }
        Ok(Response::new(ListContainerStatsResponse { stats }))
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let sb: SandboxRecord = Self::load_json(&self.sandboxes_dir(), &id)?;
        let records: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        let mut ctr_stats = Vec::new();
        let mut total_cpu = 0u64;
        let mut total_mem = 0u64;
        for rec in records.into_iter().filter(|c| c.pod_sandbox_id == id) {
            let cs = self.compute_container_stats(&rec)?;
            if let Some(ref c) = cs.cpu {
                if let Some(ref v) = c.usage_core_nano_seconds {
                    total_cpu = total_cpu.saturating_add(v.value);
                }
            }
            if let Some(ref m) = cs.memory {
                if let Some(ref v) = m.working_set_bytes {
                    total_mem = total_mem.saturating_add(v.value);
                }
            }
            ctr_stats.push(cs);
        }
        let now = Self::now_nanos();
        Ok(Response::new(PodSandboxStatsResponse {
            stats: Some(PodSandboxStats {
                attributes: Some(PodSandboxAttributes {
                    id: sb.id,
                    metadata: Some(cri_v1::PodSandboxMetadata {
                        name: sb.name,
                        uid: sb.uid,
                        namespace: sb.namespace,
                        attempt: sb.attempt,
                    }),
                    labels: sb.labels.into_iter().collect(),
                    annotations: sb.annotations.into_iter().collect(),
                }),
                linux: Some(LinuxPodSandboxStats {
                    cpu: Some(CpuUsage {
                        timestamp: now,
                        usage_core_nano_seconds: Some(UInt64Value { value: total_cpu }),
                        usage_nano_cores: Some(UInt64Value { value: 0 }),
                    }),
                    memory: Some(MemoryUsage {
                        timestamp: now,
                        working_set_bytes: Some(UInt64Value { value: total_mem }),
                        available_bytes: None,
                        usage_bytes: Some(UInt64Value { value: total_mem }),
                    }),
                    containers: ctr_stats,
                }),
            }),
        }))
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        let filter = request.into_inner().filter;
        let sandboxes: Vec<SandboxRecord> = Self::list_json(&self.sandboxes_dir())?;
        let mut stats = Vec::new();
        for sb in sandboxes {
            if let Some(ref f) = filter {
                if !f.id.is_empty() && sb.id != f.id {
                    continue;
                }
                if !Self::labels_match(&sb.labels, &f.label_selector) {
                    continue;
                }
            }
            let resp = self
                .pod_sandbox_stats(Request::new(PodSandboxStatsRequest {
                    pod_sandbox_id: sb.id,
                }))
                .await?
                .into_inner();
            if let Some(s) = resp.stats {
                stats.push(s);
            }
        }
        Ok(Response::new(ListPodSandboxStatsResponse { stats }))
    }

    async fn update_runtime_config(
        &self,
        _request: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        Ok(Response::new(UpdateRuntimeConfigResponse {}))
    }

    async fn status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let mut info = HashMap::new();
        info.insert(
            "runtimeMode".to_string(),
            self.backend.mode_name().to_string(),
        );
        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![
                    RuntimeCondition {
                        r#type: "RuntimeReady".to_string(),
                        status: true,
                        reason: String::new(),
                        message: String::new(),
                    },
                    RuntimeCondition {
                        r#type: "NetworkReady".to_string(),
                        status: true,
                        reason: String::new(),
                        message: String::new(),
                    },
                ],
            }),
            info,
            runtime_handlers: vec![
                RuntimeHandler {
                    name: String::new(),
                    features: Some(RuntimeHandlerFeatures {
                        recursive_read_only_mounts: false,
                        user_namespaces: true,
                    }),
                },
                RuntimeHandler {
                    name: "kestrel".to_string(),
                    features: Some(RuntimeHandlerFeatures {
                        recursive_read_only_mounts: false,
                        user_namespaces: true,
                    }),
                },
            ],
        }))
    }

    async fn runtime_config(
        &self,
        _request: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        Ok(Response::new(RuntimeConfigResponse {
            linux: Some(LinuxRuntimeConfiguration { cgroup_driver: 0 }),
        }))
    }
}

#[tonic::async_trait]
impl ImageService for KestrelCriService {
    async fn list_images(
        &self,
        request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let filter_ref = request
            .into_inner()
            .filter
            .and_then(|f| f.image)
            .map(|i| i.image)
            .filter(|s| !s.is_empty());
        let store = self.image_store.clone();
        let images = tokio::task::spawn_blocking(move || store.list_images())
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;

        let items = images
            .iter()
            .filter(|m| match filter_ref.as_deref() {
                Some(target) => m.reference == target || m.manifest_digest == target,
                None => true,
            })
            .map(Self::stored_image_to_cri)
            .collect();
        Ok(Response::new(ListImagesResponse { images: items }))
    }

    async fn image_status(
        &self,
        request: Request<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status> {
        let spec_str = request
            .into_inner()
            .image
            .map(|i| i.image)
            .unwrap_or_default();
        let image = self.find_image(&spec_str)?.map(|m| Self::stored_image_to_cri(&m));
        Ok(Response::new(ImageStatusResponse {
            image,
            info: HashMap::new(),
        }))
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let req = request.into_inner();
        let spec_str = req
            .image
            .map(|i| i.image)
            .ok_or_else(|| Status::invalid_argument("missing ImageSpec"))?;
        let img_ref =
            ImageRef::from_str(&spec_str).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let client = RegistryClient::new()
            .with_platform(Platform::default())
            .with_insecure_http(self.insecure_http);
        let meta = client
            .pull_image(&img_ref, &self.image_store)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(PullImageResponse {
            image_ref: meta.manifest_digest,
        }))
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let spec_str = request
            .into_inner()
            .image
            .map(|i| i.image)
            .unwrap_or_default();
        let img_ref =
            ImageRef::from_str(&spec_str).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let store = self.image_store.clone();
        tokio::task::spawn_blocking(move || store.remove_image(&img_ref))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(RemoveImageResponse {}))
    }

    async fn image_fs_info(
        &self,
        _request: Request<ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status> {
        let root = self.image_store.root().to_path_buf();
        let used = tokio::task::spawn_blocking(move || Self::dir_size_bytes(&root))
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(ImageFsInfoResponse {
            image_filesystems: vec![FilesystemUsage {
                timestamp: Self::now_nanos(),
                fs_id: Some(FilesystemIdentifier {
                    mountpoint: self.image_store.root().display().to_string(),
                }),
                used_bytes: Some(UInt64Value { value: used }),
                inodes_used: Some(UInt64Value { value: 0 }),
            }],
        }))
    }
}

use chrono::{DateTime, Utc};
use kestrel_cgroups::{
    rules_for_host_device, swap_max_from_total, CgroupManager, DeviceAccess, ResourceLimits,
};
use kestrel_oci::{
    ImageName, ImageRef, ImageStore, OciError, RegistryClient, RegistryCredentials,
    StoredImageMetadata,
};
use kestrel_runtime::{
    check_sysctls, oci_cpu_shares_to_weight, parse_signal, AppArmorConfig, ContainerCreateConfig,
    ContainerStatus, ContainerStdio, ExecSpec, MountSpec, NamespaceType, OciState, Rlimit,
    RuntimeError, SeccompConfig, SecurityConfig, StateStore,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::cni::{Attachment, Cni, CniConfig, CniError, PodIdentity};
use crate::container_log::LogCopier;
use crate::proto::cri_v1::{
    self, image_service_server::ImageService, runtime_service_server::RuntimeService,
    AttachRequest, AttachResponse, AuthConfig, Container, ContainerAttributes, ContainerState,
    ContainerStats, ContainerStatsRequest, ContainerStatsResponse, ContainerStatusRequest,
    ContainerStatusResponse, CpuUsage, CreateContainerRequest, CreateContainerResponse, DnsConfig,
    ExecRequest, ExecResponse, ExecSyncRequest, ExecSyncResponse, FilesystemIdentifier,
    FilesystemUsage, Image, ImageFsInfoRequest, ImageFsInfoResponse, ImageSpec, ImageStatusRequest,
    ImageStatusResponse, LinuxContainerResources, LinuxContainerSecurityContext,
    LinuxPodSandboxStats, LinuxPodSandboxStatus, LinuxRuntimeConfiguration,
    ListContainerStatsRequest, ListContainerStatsResponse, ListContainersRequest,
    ListContainersResponse, ListImagesRequest, ListImagesResponse, ListPodSandboxRequest,
    ListPodSandboxResponse, ListPodSandboxStatsRequest, ListPodSandboxStatsResponse, MemoryUsage,
    Namespace, NamespaceMode, NamespaceOption, PodIp, PodSandbox, PodSandboxAttributes,
    PodSandboxNetworkStatus, PodSandboxState, PodSandboxStats, PodSandboxStatsRequest,
    PodSandboxStatsResponse, PodSandboxStatus, PodSandboxStatusRequest, PodSandboxStatusResponse,
    PortForwardRequest, PortForwardResponse, PortMapping, PullImageRequest, PullImageResponse,
    RemoveContainerRequest, RemoveContainerResponse, RemoveImageRequest, RemoveImageResponse,
    RemovePodSandboxRequest, RemovePodSandboxResponse, ReopenContainerLogRequest,
    ReopenContainerLogResponse, RunPodSandboxRequest, RunPodSandboxResponse, RuntimeCondition,
    RuntimeConfigRequest, RuntimeConfigResponse, RuntimeHandler, RuntimeHandlerFeatures,
    RuntimeStatus, StartContainerRequest, StartContainerResponse, StatusRequest, StatusResponse,
    StopContainerRequest, StopContainerResponse, StopPodSandboxRequest, StopPodSandboxResponse,
    UInt64Value, UpdateContainerResourcesRequest, UpdateContainerResourcesResponse,
    UpdateRuntimeConfigRequest, UpdateRuntimeConfigResponse, VersionRequest, VersionResponse,
};
use crate::sandbox_files::{self, SandboxFiles, Shm};
use crate::service::RuntimeBackend;
use crate::streaming::StreamingServer;

/// How often the output of running containers is copied to their log files.
const LOG_INTERVAL: Duration = Duration::from_millis(250);

/// For simulated pods, which nothing can reach. See `KestrelCriService::simulated_ip`.
static NEXT_SIMULATED_IP: AtomicU32 = AtomicU32::new(1);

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
    /// The pod's own address. Before pods were connected through CNI this was made up, and `network`
    /// is missing.
    ip: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_ips: Vec<String>,
    /// What to undo when the pod stops. Recorded before anything is done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network: Option<Attachment>,
    /// `None` if the pod left them open, and for pods from before they were recorded.
    #[serde(default)]
    namespaces: Option<NamespaceModes>,
    /// Set in each container. For the namespaces they share, that is the same every time.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    sysctls: BTreeMap<String, String>,
    /// Whether there are `SandboxFiles`, and an IPC namespace unless the pod uses the node's. Not so
    /// for pods from before there were any.
    #[serde(default)]
    has_files: bool,
    /// Pod-level cgroup parent supplied by kubelet.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cgroup_parent: String,
}

/// What the IDs of containers created through the CRI start with.
const CONTAINER_ID_PREFIX: &str = "kestrel-ctr-";

impl SandboxRecord {
    /// Whether the pod has a PID namespace of its own, held by a container with the sandbox's ID.
    fn shares_pid_namespace(&self) -> bool {
        self.namespaces
            .is_some_and(|ns| ns.pid == NamespaceMode::Pod as i32)
    }

    fn is_on_node_network(&self) -> bool {
        self.namespaces
            .is_some_and(|ns| ns.network == NamespaceMode::Node as i32)
    }

    fn is_in_node_ipc(&self) -> bool {
        self.namespaces
            .is_some_and(|ns| ns.ipc == NamespaceMode::Node as i32)
    }

    fn has_ipc_namespace(&self) -> bool {
        self.has_files && !self.is_in_node_ipc()
    }
}

/// The `NamespaceMode` of each kind of namespace.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct NamespaceModes {
    network: i32,
    pid: i32,
    ipc: i32,
}

impl From<&NamespaceOption> for NamespaceModes {
    fn from(options: &NamespaceOption) -> Self {
        Self {
            network: options.network,
            pid: options.pid,
            ipc: options.ipc,
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stop_signal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CriMountRecord {
    container_path: String,
    host_path: String,
    readonly: bool,
    #[serde(default)]
    propagation: i32,
    #[serde(default)]
    recursive_read_only: bool,
}

/// Refuse namespace options that Kestrel cannot provide.
#[allow(clippy::result_large_err)]
fn check_namespaces(options: &NamespaceOption) -> Result<(), Status> {
    for (name, mode) in [("network", options.network()), ("IPC", options.ipc())] {
        if mode == NamespaceMode::Target {
            return Err(Status::invalid_argument(format!(
                "invalid {name} namespace mode TARGET"
            )));
        }
    }
    if options.network() == NamespaceMode::Container {
        return Err(Status::invalid_argument(
            "network namespace mode CONTAINER is not supported: the containers of a pod share one",
        ));
    }
    if options
        .userns_options
        .as_ref()
        .is_some_and(|u| u.mode() != NamespaceMode::Node)
    {
        return Err(Status::unimplemented(
            "user namespaces (hostUsers: false) are not supported",
        ));
    }
    Ok(())
}

/// The namespaces to create for a container. It stays in the node's for the others.
///
/// The network namespace is the pod's, which `ContainerCreateConfig::network_namespace` leads to, and
/// with POD so is the IPC namespace.
fn container_namespaces(modes: Option<NamespaceModes>) -> Vec<NamespaceType> {
    let on_node = |mode: fn(&NamespaceModes) -> i32| {
        modes
            .as_ref()
            .is_some_and(|m| mode(m) == NamespaceMode::Node as i32)
    };
    let mut namespaces = ContainerCreateConfig::default_namespaces();
    namespaces.retain(|ns| match ns {
        // A pod on the node's network also goes by the node's name.
        NamespaceType::Network | NamespaceType::Uts => !on_node(|m| m.network),
        NamespaceType::Pid => !on_node(|m| m.pid),
        NamespaceType::Ipc => !on_node(|m| m.ipc),
        _ => true,
    });
    namespaces
}

/// Read the bandwidth that a pod's annotations ask for, in bits per second.
#[allow(clippy::result_large_err)]
fn bandwidth_limit(
    annotations: &BTreeMap<String, String>,
    name: &str,
) -> Result<Option<u64>, Status> {
    let Some(raw) = annotations.get(name) else {
        return Ok(None);
    };
    let number_end = raw
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(raw.len());
    let (number, unit) = raw.split_at(number_end);
    let factor: Option<f64> = match unit {
        "" => Some(1.0),
        "k" => Some(1e3),
        "M" => Some(1e6),
        "G" => Some(1e9),
        "T" => Some(1e12),
        "P" => Some(1e15),
        "Ki" => Some(1024.0),
        "Mi" => Some(1024f64.powi(2)),
        "Gi" => Some(1024f64.powi(3)),
        "Ti" => Some(1024f64.powi(4)),
        _ => None,
    };
    let bits = number
        .parse::<f64>()
        .ok()
        .zip(factor)
        .map(|(number, factor)| (number * factor).ceil())
        // The limits of Kubernetes.
        .filter(|bits| (1e3..=1e15).contains(bits));
    match bits {
        Some(bits) => Ok(Some(bits as u64)),
        None => Err(Status::invalid_argument(format!(
            "invalid bandwidth {raw:?} in annotation {name}: not a quantity from 1k to 1P"
        ))),
    }
}

/// What CNI plugins with the capabilities `portMappings`, `dns` and `bandwidth` need to know.
#[allow(clippy::result_large_err)]
fn cni_capability_args(
    port_mappings: Vec<PortMapping>,
    dns: Option<DnsConfig>,
    annotations: &BTreeMap<String, String>,
) -> Result<serde_json::Map<String, serde_json::Value>, Status> {
    let mut ports = Vec::new();
    for mapping in port_mappings {
        let invalid =
            |what: &str| Status::invalid_argument(format!("invalid {what} in {mapping:?}"));
        let protocol = match mapping.protocol {
            0 => "tcp",
            1 => "udp",
            2 => "sctp",
            _ => return Err(invalid("protocol")),
        };
        let container_port = u16::try_from(mapping.container_port)
            .ok()
            .filter(|port| *port != 0);
        let container_port = container_port.ok_or_else(|| invalid("container port"))?;
        let host_port = u16::try_from(mapping.host_port).map_err(|_| invalid("host port"))?;
        if !mapping.host_ip.is_empty() && mapping.host_ip.parse::<IpAddr>().is_err() {
            return Err(invalid("host IP"));
        }
        // Most ports are only declared, for others to read.
        if host_port != 0 {
            ports.push(serde_json::json!({
                "hostPort": host_port,
                "containerPort": container_port,
                "protocol": protocol,
                "hostIP": mapping.host_ip,
            }));
        }
    }
    let mut args = serde_json::Map::new();
    if !ports.is_empty() {
        args.insert("portMappings".to_string(), ports.into());
    }
    if let Some(dns) = dns.filter(|dns| *dns != DnsConfig::default()) {
        let dns = serde_json::json!({
            "servers": dns.servers,
            "searches": dns.searches,
            "options": dns.options,
        });
        args.insert("dns".to_string(), dns);
    }
    let mut bandwidth = serde_json::Map::new();
    for direction in ["ingress", "egress"] {
        let annotation = format!("kubernetes.io/{direction}-bandwidth");
        if let Some(rate) = bandwidth_limit(annotations, &annotation)? {
            bandwidth.insert(format!("{direction}Rate"), rate.into());
            // The plugin needs one. This is the largest, which containerd uses too.
            bandwidth.insert(format!("{direction}Burst"), u32::MAX.into());
        }
    }
    if !bandwidth.is_empty() {
        args.insert("bandwidth".to_string(), bandwidth.into());
    }
    Ok(args)
}

fn cni_status(err: CniError) -> Status {
    match err {
        CniError::InvalidRequest(_) => Status::invalid_argument(err.to_string()),
        CniError::NoNetwork(_) => Status::failed_precondition(err.to_string()),
        CniError::Plugin { .. } => Status::internal(err.to_string()),
    }
}

fn runtime_status(err: RuntimeError) -> Status {
    Status::internal(err.to_string())
}

/// Read the seccomp profile that kubelet installed at `path`.
#[allow(clippy::result_large_err)]
fn load_seccomp_profile(path: &str) -> Result<SeccompConfig, Status> {
    let failed =
        |problem: String| Status::invalid_argument(format!("seccomp profile '{path}': {problem}"));
    if !Path::new(path).is_absolute() {
        return Err(failed("not an absolute path".to_string()));
    }
    let json = fs::read(path).map_err(|e| failed(e.to_string()))?;
    let profile = serde_json::from_slice(&json).map_err(|e| failed(e.to_string()))?;
    Ok(SeccompConfig::Profile(profile))
}

/// Translate a container's security context. What Kestrel cannot enforce is refused.
#[allow(clippy::result_large_err)]
fn translate_security(sc: LinuxContainerSecurityContext) -> Result<SecurityConfig, Status> {
    use cri_v1::security_profile::ProfileType;

    if sc.privileged {
        return Err(Status::unimplemented(
            "privileged containers are not supported",
        ));
    }
    let capabilities = sc.capabilities.unwrap_or_default();
    if !capabilities.add_ambient_capabilities.is_empty() {
        return Err(Status::unimplemented(
            "ambient capabilities are not supported",
        ));
    }

    // Older kubelets only fill in the string.
    let profile_type = |profile: &Option<cri_v1::SecurityProfile>, legacy: &str| match profile {
        Some(p) => (p.profile_type(), p.localhost_ref.clone()),
        None if legacy.is_empty() || legacy == "unconfined" => {
            (ProfileType::Unconfined, String::new())
        }
        None if legacy.ends_with("/default") => (ProfileType::RuntimeDefault, String::new()),
        None => {
            let name = legacy.strip_prefix("localhost/").unwrap_or(legacy);
            (ProfileType::Localhost, name.to_string())
        }
    };
    let seccomp = match profile_type(&sc.seccomp, &sc.seccomp_profile_path) {
        (ProfileType::Unconfined, _) => SeccompConfig::Unconfined,
        (ProfileType::RuntimeDefault, _) => SeccompConfig::RuntimeDefault,
        (ProfileType::Localhost, path) => load_seccomp_profile(&path)?,
        (ProfileType::Oci, _) => {
            return Err(Status::invalid_argument("invalid seccomp profile type"));
        }
    };
    let apparmor = match profile_type(&sc.apparmor, &sc.apparmor_profile) {
        (ProfileType::Unconfined, _) => AppArmorConfig::Unconfined,
        (ProfileType::RuntimeDefault, _) => AppArmorConfig::RuntimeDefault,
        (ProfileType::Localhost, name) if !name.is_empty() => AppArmorConfig::Profile(name),
        (ProfileType::Localhost | ProfileType::Oci, _) => {
            return Err(Status::invalid_argument("invalid AppArmor profile"));
        }
    };
    if sc
        .selinux_options
        .is_some_and(|o| o != cri_v1::SeLinuxOption::default())
    {
        return Err(Status::unimplemented("SELinux labels are not supported"));
    }

    let to_id = |value: i64| {
        u32::try_from(value)
            .map_err(|_| Status::invalid_argument(format!("invalid user or group ID {value}")))
    };
    let mut user = match sc.run_as_user {
        Some(uid) => Some(to_id(uid.value)?.to_string()),
        None => Some(sc.run_as_username).filter(|name| !name.is_empty()),
    };
    if let Some(gid) = sc.run_as_group {
        let gid = to_id(gid.value)?;
        let Some(ref mut user) = user else {
            return Err(Status::invalid_argument("run_as_group needs a run_as_user"));
        };
        user.push_str(&format!(":{gid}"));
    }

    let rlimits = sc
        .ulimits
        .into_iter()
        .map(|limit| {
            let to_limit = |value: Option<cri_v1::Int64Value>| match value.map(|v| v.value) {
                Some(-1) => Ok(u64::MAX),
                Some(v) if v >= 0 => Ok(v as u64),
                _ => Err(Status::invalid_argument(format!(
                    "invalid ulimit {}",
                    limit.name
                ))),
            };
            let name = limit.name.to_ascii_uppercase();
            Ok(Rlimit {
                kind: if name.starts_with("RLIMIT_") {
                    name
                } else {
                    format!("RLIMIT_{name}")
                },
                soft: to_limit(limit.soft)?,
                hard: to_limit(limit.hard)?,
            })
        })
        .collect::<Result<_, Status>>()?;

    Ok(SecurityConfig {
        user,
        supplemental_groups: sc
            .supplemental_groups
            .into_iter()
            .map(to_id)
            .collect::<Result<_, _>>()?,
        ignore_image_groups: sc.supplemental_groups_policy
            == cri_v1::SupplementalGroupsPolicy::Strict as i32,
        cap_add: capabilities.add_capabilities,
        cap_drop: capabilities.drop_capabilities,
        masked_paths: sc.masked_paths,
        readonly_paths: sc.readonly_paths,
        rlimits,
        seccomp,
        apparmor,
        sysctls: BTreeMap::new(),
        oom_score_adj: None,
        allow_new_privileges: false,
    })
}

/// Translate the credentials kubelet supplies for a pull from `registry`.
#[allow(clippy::result_large_err)]
fn registry_credentials(auth: AuthConfig, registry: &str) -> Result<RegistryCredentials, Status> {
    let host = auth
        .server_address
        .split_once("://")
        .map_or(auth.server_address.as_str(), |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default();
    // Docker Hub goes by several names, such as index.docker.io.
    let is_docker_hub = |name: &str| name == "docker.io" || name.ends_with(".docker.io");
    let same_registry = host == registry || (is_docker_hub(host) && is_docker_hub(registry));
    if !host.is_empty() && !same_registry {
        return Err(Status::invalid_argument(format!(
            "credentials are for '{host}', but the image is in '{registry}'"
        )));
    }
    if !auth.username.is_empty() {
        Ok(RegistryCredentials::Basic {
            username: auth.username,
            password: auth.password,
        })
    } else if !auth.auth.is_empty() {
        RegistryCredentials::from_docker_auth(&auth.auth).ok_or_else(|| {
            Status::invalid_argument("AuthConfig.auth is not base64 of user:password")
        })
    } else if !auth.registry_token.is_empty() {
        Ok(RegistryCredentials::BearerToken(auth.registry_token))
    } else if !auth.identity_token.is_empty() {
        Err(Status::unimplemented(
            "AuthConfig.identity_token is not supported; use a username and password",
        ))
    } else {
        Ok(RegistryCredentials::Anonymous)
    }
}

/// Kubernetes CRI `runtime.v1` adapter backed by Kestrel's `ImageStore` and `RuntimeBackend`.
#[derive(Clone)]
pub struct KestrelCriService {
    image_store: ImageStore,
    backend: RuntimeBackend,
    state_dir: PathBuf,
    insecure_http: bool,
    /// Whether containers may gain privileges if kubelet does not forbid it.
    allow_new_privileges: bool,
    streaming: Arc<OnceCell<StreamingServer>>,
    /// One lock per container whose log is being copied.
    log_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// Connects pods to the network. `None` with the simulated runtime.
    cni: Option<Arc<Cni>>,
    /// One lock per sandbox that is being started, stopped or removed.
    sandbox_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// Sandboxes that nobody has been told about yet.
    starting: Arc<Mutex<HashSet<String>>>,
    /// Previous `(timestamp_ns, cpu_usage_ns)` sample per container for `usage_nano_cores`.
    cpu_samples: Arc<Mutex<HashMap<String, (i64, u64)>>>,
}

#[allow(clippy::result_large_err)]
impl KestrelCriService {
    pub fn new(
        image_store: ImageStore,
        backend: RuntimeBackend,
        state_dir: impl Into<PathBuf>,
        insecure_http: bool,
    ) -> Self {
        let service = Self {
            image_store,
            backend,
            state_dir: state_dir.into(),
            insecure_http,
            allow_new_privileges: false,
            streaming: Arc::new(OnceCell::new()),
            log_locks: Arc::default(),
            cni: None,
            sandbox_locks: Arc::default(),
            starting: Arc::default(),
            cpu_samples: Arc::default(),
        };
        let service = match service.backend {
            RuntimeBackend::Simulated(_) => service,
            #[cfg(target_os = "linux")]
            RuntimeBackend::Linux(_) => service.with_cni(CniConfig::default()),
        };
        // Containers keep running, and writing, while the daemon does not.
        match Self::list_json::<CriContainerRecord>(&service.cri_containers_dir()) {
            Ok(records) => {
                for rec in records.into_iter().filter(|rec| rec.started_at_ns != 0) {
                    service.follow_log(rec.id);
                }
            }
            Err(err) => tracing::warn!("cannot resume copying container logs: {}", err.message()),
        }
        service
    }

    /// Connect pods as `config` says. Without this, the Linux runtime uses `CniConfig::default()`, and
    /// the simulated one gives pods addresses that lead nowhere.
    pub fn with_cni(self, config: CniConfig) -> Self {
        let cni = Cni::new(config, self.state_dir.join("cni"));
        Self {
            cni: Some(Arc::new(cni)),
            ..self
        }
    }

    /// Run containers without `no_new_privs`, as other runtimes do, unless kubelet asks for it because of
    /// `allowPrivilegeEscalation: false`. It does not say whether a pod wants `true` or nothing.
    pub fn with_new_privileges(self, allowed: bool) -> Self {
        Self {
            allow_new_privileges: allowed,
            ..self
        }
    }

    /// Check in the background whether the pods from before the daemon started are still connected,
    /// and warn about those that are not.
    pub fn check_pod_networks(&self) {
        let service = self.clone();
        std::thread::spawn(move || {
            let records =
                Self::list_json::<SandboxRecord>(&service.sandboxes_dir()).unwrap_or_default();
            for id in records.into_iter().map(|rec| rec.id) {
                let lock = service.sandbox_lock(&id);
                let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                // It may have been stopped meanwhile.
                let Ok(rec) = Self::load_json::<SandboxRecord>(&service.sandboxes_dir(), &id)
                else {
                    continue;
                };
                if let (Some(cni), Some(network), true) =
                    (&service.cni, &rec.network, service.is_ready(&rec))
                {
                    if let Err(err) = cni.check(network) {
                        tracing::warn!(sandbox = %id, "the pod may have lost its network: {err}");
                    }
                }
            }
        });
    }

    /// Delete containers that kubelet never heard of, because the daemon ended while creating them.
    /// They were not started. Must not run once requests are served.
    pub fn clean_up_unfinished(&self) {
        let runtime = self.backend.as_runtime();
        if let Err(err) = runtime.clean_up_unfinished() {
            tracing::warn!("cannot clean up after interrupted creations: {err}");
        }
        for state in runtime.list_containers(true).unwrap_or_default() {
            let is_ours = state.id.starts_with(CONTAINER_ID_PREFIX) && state.sandbox_id.is_some();
            let was_started = state.started_at.is_some();
            let is_recorded = Self::record_path(&self.cri_containers_dir(), &state.id)
                .is_ok_and(|path| path.exists());
            if is_ours && !was_started && !is_recorded {
                tracing::info!(container = %state.id, "removing a container whose creation was interrupted");
                if let Err(err) = runtime.delete_container(&state.id, true) {
                    tracing::warn!(container = %state.id, "cannot remove it: {err}");
                }
            }
        }
    }

    fn sandbox_lock(&self, id: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .sandbox_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Those that nobody holds or waits for.
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        locks.entry(id.to_string()).or_default().clone()
    }

    /// From a block set aside for documentation (RFC 5737), so that it is nobody's.
    fn simulated_ip() -> String {
        let octet = NEXT_SIMULATED_IP.fetch_add(1, Ordering::Relaxed) % 254 + 1;
        format!("192.0.2.{octet}")
    }

    /// Start a sandbox and record it. After a failure nothing is left of it, or else a record that is
    /// not ready, for kubelet to remove. Blocks.
    fn start_sandbox(
        &self,
        mut rec: SandboxRecord,
        port_mappings: Vec<PortMapping>,
        dns: Option<DnsConfig>,
    ) -> Result<(), Status> {
        let resolv_conf =
            sandbox_files::resolv_conf(dns.as_ref()).map_err(Status::invalid_argument)?;
        if !rec.hostname.is_empty() && !sandbox_files::is_hostname(&rec.hostname) {
            return Err(Status::invalid_argument(format!(
                "invalid hostname {:?}",
                rec.hostname
            )));
        }
        if rec.hostname.is_empty() || rec.is_on_node_network() {
            rec.hostname = sandbox_files::node_hostname();
        }
        if !rec.is_on_node_network() {
            let capability_args = cni_capability_args(port_mappings, dns, &rec.annotations)?;
            match self.cni {
                Some(ref cni) => {
                    let pod = PodIdentity {
                        sandbox_id: &rec.id,
                        name: &rec.name,
                        namespace: &rec.namespace,
                        uid: &rec.uid,
                    };
                    let network = cni.attachment(&pod, capability_args).map_err(cni_status)?;
                    rec.network = Some(network);
                }
                None => rec.ip = Self::simulated_ip(),
            }
        }

        let id = rec.id.clone();
        let lock = self.sandbox_lock(&id);
        let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let starting = || self.starting.lock().unwrap_or_else(PoisonError::into_inner);
        starting().insert(id.clone());
        let started = self.start_sandbox_parts(&mut rec, resolv_conf);
        if started.is_err() {
            rec.ready = false;
            let removed = self
                .remove_pause(&rec)
                .and_then(|()| self.disconnect(&mut rec))
                .and_then(|()| self.remove_files(&id))
                .and_then(|()| Self::remove_json(&self.sandboxes_dir(), &id));
            if let Err(cleanup) = removed {
                tracing::warn!(sandbox = %id, "cannot clean up after a failed start: {}", cleanup.message());
                let _ = Self::save_json_atomic(&self.sandboxes_dir(), &id, &rec);
            }
        }
        starting().remove(&id);
        started
    }

    fn start_sandbox_parts(
        &self,
        rec: &mut SandboxRecord,
        resolv_conf: Option<String>,
    ) -> Result<(), Status> {
        let runtime = self.backend.as_runtime();
        rec.has_files = true;
        // If the daemon dies on the way, this says what there may be to clean up.
        Self::save_json_atomic(&self.sandboxes_dir(), &rec.id, rec)?;
        let files = self.sandbox_files(&rec.id)?;
        files
            .create(&rec.hostname, resolv_conf)
            .map_err(|e| Status::internal(format!("create the pod's files in /etc: {e}")))?;
        if rec.has_ipc_namespace() {
            runtime
                .create_ipc_namespace(&files.ipc(), &files.shm())
                .map_err(|e| Status::internal(format!("create the pod's IPC namespace: {e}")))?;
        }
        if let (Some(cni), true) = (&self.cni, rec.network.is_some()) {
            if let Some(ref mut network) = rec.network {
                runtime
                    .create_network_namespace(&network.netns)
                    .map_err(|e| {
                        Status::internal(format!("create the pod's network namespace: {e}"))
                    })?;
                let mut ips = cni.add(network).map_err(cni_status)?.into_iter();
                rec.ip = ips.next().map(|ip| ip.to_string()).unwrap_or_default();
                rec.additional_ips = ips.map(|ip| ip.to_string()).collect();
            }
        }
        if rec.shares_pid_namespace() {
            runtime
                .run_pause_container(&rec.id)
                .map_err(|e| Status::internal(format!("start the pod's pause process: {e}")))?;
        }
        rec.ready = true;
        Self::save_json_atomic(&self.sandboxes_dir(), &rec.id, rec)
    }

    /// Disconnect a sandbox from its network and delete its network namespace. Nothing is forgotten
    /// before it is done, so this can be repeated after a failure. Blocks.
    fn disconnect(&self, rec: &mut SandboxRecord) -> Result<(), Status> {
        let Some(ref network) = rec.network else {
            return Ok(());
        };
        let Some(ref cni) = self.cni else {
            return Err(Status::failed_precondition(
                "the sandbox has a real network, which a simulated runtime cannot take down",
            ));
        };
        let runtime = self.backend.as_runtime();
        cni.del(network, runtime.has_network_namespace(&network.netns))
            .map_err(cni_status)?;
        runtime
            .delete_network_namespace(&network.netns)
            .map_err(runtime_status)?;
        rec.network = None;
        rec.ip.clear();
        rec.additional_ips.clear();
        Ok(())
    }

    /// The ID must not lead elsewhere, see `record_path`.
    fn sandbox_files(&self, id: &str) -> Result<SandboxFiles, Status> {
        Self::record_path(&self.sandboxes_dir(), id)?;
        Ok(SandboxFiles::new(
            self.state_dir.join("sandbox-files").join(id),
        ))
    }

    /// Release a sandbox's IPC namespace and shared memory, if there are any. Blocks.
    fn release_ipc(&self, id: &str) -> Result<(), Status> {
        let files = self.sandbox_files(id)?;
        self.backend
            .as_runtime()
            .delete_ipc_namespace(&files.ipc(), &files.shm())
            .map_err(runtime_status)
    }

    /// Remove a sandbox's IPC namespace and files, if there are any. Blocks.
    fn remove_files(&self, id: &str) -> Result<(), Status> {
        self.release_ipc(id)?;
        self.sandbox_files(id)?
            .remove()
            .map_err(|e| Status::internal(format!("remove the files of sandbox '{id}': {e}")))
    }

    /// Stop a sandbox and its containers. Blocks.
    fn stop_sandbox(&self, id: &str) -> Result<(), Status> {
        let lock = self.sandbox_lock(id);
        let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut rec: SandboxRecord = Self::load_json(&self.sandboxes_dir(), id)?;
        let runtime = self.backend.as_runtime();
        let containers: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        for c in containers.into_iter().filter(|c| c.pod_sandbox_id == id) {
            let _ = runtime.stop_container(&c.id, 5);
        }
        if rec.shares_pid_namespace() {
            // It ignores every signal but SIGKILL.
            let _ = runtime.stop_container(id, 0);
        }
        rec.ready = false;
        Self::save_json_atomic(&self.sandboxes_dir(), id, &rec)?;
        self.release_ipc(id)?;
        self.disconnect(&mut rec)?;
        Self::save_json_atomic(&self.sandboxes_dir(), id, &rec)
    }

    /// Remove a sandbox and its containers. Blocks.
    fn remove_sandbox(&self, id: &str) -> Result<(), Status> {
        let lock = self.sandbox_lock(id);
        let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let containers: Vec<CriContainerRecord> = Self::list_json(&self.cri_containers_dir())?;
        for c in containers.into_iter().filter(|c| c.pod_sandbox_id == id) {
            let _ = self.delete_with_records(&c.id);
            let _ = Self::remove_json(&self.cri_containers_dir(), &c.id);
        }
        match Self::load_json::<SandboxRecord>(&self.sandboxes_dir(), id) {
            Ok(mut rec) => {
                if rec.ready {
                    rec.ready = false;
                    Self::save_json_atomic(&self.sandboxes_dir(), id, &rec)?;
                }
                self.remove_pause(&rec)?;
                self.disconnect(&mut rec)?;
            }
            Err(err) if err.code() == tonic::Code::NotFound => {}
            Err(err) => return Err(err),
        }
        self.remove_files(id)?;
        Self::remove_json(&self.sandboxes_dir(), id)
    }

    /// Run something that blocks. It goes on to its end if the client stops waiting, which kubelet
    /// does after a few minutes: a sandbox must not be left half started or half removed.
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let service = self.clone();
        tokio::task::spawn_blocking(move || work(&service))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
    }

    /// The copier for a container's log, or `None` if kubelet wants no log or it is gone.
    fn log_copier(&self, id: &str) -> Result<Option<LogCopier>, Status> {
        let found = |err: Status| match err.code() {
            tonic::Code::NotFound => Ok(None),
            _ => Err(err),
        };
        let rec = match Self::load_json::<CriContainerRecord>(&self.cri_containers_dir(), id) {
            Ok(rec) => rec,
            Err(err) => return found(err),
        };
        let sb = match Self::load_json::<SandboxRecord>(&self.sandboxes_dir(), &rec.pod_sandbox_id)
        {
            Ok(sb) => sb,
            Err(err) => return found(err),
        };
        if sb.log_directory.is_empty() || rec.log_path.is_empty() {
            return Ok(None);
        }
        let (stdout, stderr) = self
            .backend
            .as_runtime()
            .container_log_paths(id)
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Some(LogCopier {
            stdout,
            stderr,
            target: Path::new(&sb.log_directory).join(&rec.log_path),
            position: self.log_position_path(id),
        }))
    }

    fn log_position_path(&self, id: &str) -> PathBuf {
        self.state_dir.join("cri-logs").join(format!("{id}.json"))
    }

    fn log_lock(&self, id: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .log_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        locks.entry(id.to_string()).or_default().clone()
    }

    /// Copy new output of a container to its log. Returns whether that was the last of it. Blocks.
    fn copy_log(&self, id: &str) -> Result<bool, Status> {
        let lock = self.log_lock(id);
        let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(copier) = self.log_copier(id)? else {
            self.log_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
            return Ok(true);
        };
        // Asked before reading: a stopped container writes nothing more.
        let finished = match self.backend.as_runtime().inspect_container(id) {
            Ok(state) => state.status == ContainerStatus::Stopped,
            Err(RuntimeError::NotFound(_)) => return Ok(true),
            Err(err) => return Err(Status::internal(err.to_string())),
        };
        let copy = || {
            copier.copy(finished).map_err(|e| {
                Status::internal(format!("copy log to {}: {e}", copier.target.display()))
            })
        };
        // The rest of a running container's output can wait for the next time.
        while copy()? && finished {}
        Ok(finished)
    }

    /// As `copy_log`, but off the async threads, and only warning about failures.
    async fn try_copy_log(&self, id: &str) {
        let service = self.clone();
        let cid = id.to_string();
        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || service.copy_log(&cid)).await {
            tracing::warn!(container = id, "{}", err.message());
        }
    }

    /// Keep copying a container's output to its log until it has stopped.
    fn follow_log(&self, id: String) {
        let Ok(tokio) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let service = self.clone();
        tokio.spawn(async move {
            let mut failing = false;
            loop {
                let copier = service.clone();
                let cid = id.clone();
                match tokio::task::spawn_blocking(move || copier.copy_log(&cid)).await {
                    Ok(Ok(true)) | Err(_) => return,
                    Ok(Ok(false)) => failing = false,
                    Ok(Err(err)) => {
                        if !failing {
                            tracing::warn!(container = %id, "{}; retrying", err.message());
                        }
                        failing = true;
                    }
                }
                tokio::time::sleep(LOG_INTERVAL).await;
            }
        });
    }

    /// Delete a container and what is recorded about it, except for its log. Blocks.
    fn delete_with_records(&self, id: &str) -> Result<(), Status> {
        // Stops it first, so that its last output reaches the log. Deleting reports any problem.
        let _ = self.backend.as_runtime().stop_container(id, 5);
        if let Err(err) = self.copy_log(id) {
            tracing::warn!(container = id, "{}", err.message());
        }
        let lock = self.log_lock(id);
        {
            let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            self.backend
                .as_runtime()
                .delete_container(id, true)
                .map_err(|e| Status::internal(e.to_string()))?;
            Self::remove_json(&self.cri_containers_dir(), id)?;
            let _ = fs::remove_file(self.log_position_path(id));
        }
        self.log_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.cpu_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        Ok(())
    }

    /// Whether containers can be created in the sandbox. Its namespaces and its pause process, if it
    /// has them, are lost when the node restarts, and with them all its containers. Kubelet
    /// then starts another. The same goes for sandboxes from before pods were connected through CNI.
    fn is_ready(&self, rec: &SandboxRecord) -> bool {
        let has_network = self.cni.is_none()
            || rec.is_on_node_network()
            || rec.network.as_ref().is_some_and(|network| {
                self.backend
                    .as_runtime()
                    .has_network_namespace(&network.netns)
            });
        let has_ipc = !rec.has_ipc_namespace()
            || self
                .sandbox_files(&rec.id)
                .is_ok_and(|files| self.backend.as_runtime().has_ipc_namespace(&files.ipc()));
        rec.ready
            && has_network
            && has_ipc
            && (!rec.shares_pid_namespace()
                || self
                    .backend
                    .as_runtime()
                    .inspect_container(&rec.id)
                    .is_ok_and(|state| state.status == ContainerStatus::Running))
    }

    /// Blocks.
    fn remove_pause(&self, rec: &SandboxRecord) -> Result<(), Status> {
        if !rec.shares_pid_namespace() {
            return Ok(());
        }
        let runtime = self.backend.as_runtime();
        let _ = runtime.stop_container(&rec.id, 0);
        match runtime.delete_container(&rec.id, true) {
            Ok(()) | Err(RuntimeError::NotFound(_)) => Ok(()),
            Err(err) => Err(runtime_status(err)),
        }
    }

    /// Only containers of the same pod may be looked into.
    fn check_target(&self, target: &str, sandbox_id: &str) -> Result<(), Status> {
        let same_pod = !target.is_empty()
            && match Self::load_json::<CriContainerRecord>(&self.cri_containers_dir(), target) {
                Ok(rec) => rec.pod_sandbox_id == sandbox_id,
                Err(err) if err.code() == tonic::Code::NotFound => false,
                Err(err) => return Err(err),
            };
        if !same_pod {
            return Err(Status::invalid_argument(format!(
                "target container '{target}' is not in sandbox '{sandbox_id}'"
            )));
        }
        match self.backend.as_runtime().inspect_container(target) {
            Ok(state) if state.status == ContainerStatus::Running => Ok(()),
            _ => Err(Status::failed_precondition(format!(
                "target container '{target}' is not running"
            ))),
        }
    }

    /// When a container finished, in nanoseconds, or 0 if it has not.
    fn finished_at_ns(state: &OciState) -> i64 {
        state
            .finished_at
            .as_deref()
            .filter(|_| state.status == ContainerStatus::Stopped)
            .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
            .and_then(|time| time.timestamp_nanos_opt())
            .unwrap_or(0)
    }

    pub fn with_streaming_server(self, server: StreamingServer) -> Self {
        let cell = OnceCell::new();
        let _ = cell.set(server);
        Self {
            streaming: Arc::new(cell),
            ..self
        }
    }

    async fn streaming_server(&self) -> Result<&StreamingServer, Status> {
        self.streaming
            .get_or_try_init(|| async {
                StreamingServer::start_loopback(self.backend.clone())
                    .await
                    .map_err(|e| Status::internal(format!("start streaming server: {e}")))
            })
            .await
    }

    fn sandboxes_dir(&self) -> PathBuf {
        self.state_dir.join("sandboxes")
    }

    fn cri_containers_dir(&self) -> PathBuf {
        self.state_dir.join("cri-containers")
    }

    /// The file of a record. IDs come from requests and must not lead elsewhere.
    fn record_path(dir: &Path, id: &str) -> Result<PathBuf, Status> {
        StateStore::validate_id(id)
            .map_err(|_| Status::invalid_argument(format!("invalid ID '{id}'")))?;
        Ok(dir.join(format!("{id}.json")))
    }

    fn save_json_atomic<T: Serialize>(dir: &Path, id: &str, value: &T) -> Result<(), Status> {
        fs::create_dir_all(dir)
            .map_err(|e| Status::internal(format!("create dir {}: {e}", dir.display())))?;
        let final_path = Self::record_path(dir, id)?;
        let tmp_path = dir.join(format!(".{id}-{}.tmp", Uuid::new_v4().simple()));
        let bytes = serde_json::to_vec_pretty(value)
            .map_err(|e| Status::internal(format!("serialize {id}: {e}")))?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        // A sandbox's record holds its CNI configuration, which may contain secrets.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(&tmp_path)
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(|e| Status::internal(format!("write {}: {e}", tmp_path.display())))?;
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| Status::internal(format!("rename {}: {e}", final_path.display())))?;
        Ok(())
    }

    fn load_json<T: for<'de> Deserialize<'de>>(dir: &Path, id: &str) -> Result<T, Status> {
        let path = Self::record_path(dir, id)?;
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
        let path = Self::record_path(dir, id)?;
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

    fn translate_resources(
        res: Option<&LinuxContainerResources>,
    ) -> Result<ResourceLimits, Status> {
        let mut limits = ResourceLimits::default();
        let Some(r) = res else {
            return Ok(limits);
        };
        if r.cpu_quota == -1 {
            limits.cpu_quota_us = Some(u64::MAX);
        } else if r.cpu_quota > 0 {
            limits.cpu_quota_us = Some(r.cpu_quota as u64);
        }
        if r.cpu_period > 0 {
            limits.cpu_period_us = r.cpu_period as u64;
        }
        if r.cpu_shares > 0 {
            limits.cpu_weight = Some(oci_cpu_shares_to_weight(r.cpu_shares as u64));
        }
        if r.memory_limit_in_bytes == -1 {
            limits.memory_max_bytes = Some(u64::MAX);
        } else if r.memory_limit_in_bytes > 0 {
            limits.memory_max_bytes = Some(r.memory_limit_in_bytes as u64);
        }
        limits.memory_swap_max_bytes =
            swap_max_from_total(r.memory_swap_limit_in_bytes, r.memory_limit_in_bytes)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if !r.cpuset_cpus.trim().is_empty() {
            limits.cpuset_cpus = Some(r.cpuset_cpus.trim().to_string());
        }
        if !r.cpuset_mems.trim().is_empty() {
            limits.cpuset_mems = Some(r.cpuset_mems.trim().to_string());
        }
        for page in &r.hugepage_limits {
            limits
                .hugepage_limits
                .insert(page.page_size.clone(), page.limit);
        }
        limits.unified = r.unified.clone().into_iter().collect();
        limits
            .validate()
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(limits)
    }

    fn translate_oom_score_adj(
        res: Option<&LinuxContainerResources>,
    ) -> Result<Option<i32>, Status> {
        // Without it, containers would inherit what protects the daemon.
        let Some(oom) = res.map(|r| r.oom_score_adj) else {
            return Ok(None);
        };
        if !(-1000..=1000).contains(&oom) {
            return Err(Status::invalid_argument(format!(
                "oom_score_adj {oom} is out of range -1000..=1000"
            )));
        }
        Ok(Some(oom as i32))
    }

    fn stored_image_to_cri(meta: &StoredImageMetadata) -> Image {
        let repo_name = ImageRef::from_str(&meta.reference)
            .map(|r| r.name())
            .unwrap_or_else(|_| {
                let last_slash = meta.reference.rfind('/');
                let last_colon = meta.reference.rfind(':');
                match (last_colon, last_slash) {
                    (Some(c), Some(s)) if c > s => meta.reference[..c].to_string(),
                    (Some(c), None) => meta.reference[..c].to_string(),
                    _ => meta.reference.clone(),
                }
            });
        let repo_digests = if meta.manifest_digest.is_empty() {
            Vec::new()
        } else {
            vec![format!("{repo_name}@{}", meta.manifest_digest)]
        };
        // Kubelet checks `runAsNonRoot` with these, and takes an image without either for root's.
        let user = meta.config.user.as_deref().unwrap_or_default();
        let user = user.split(':').next().unwrap_or_default();
        let uid = user.parse::<u32>().ok();
        Image {
            id: meta.manifest_digest.clone(),
            repo_tags: vec![meta.reference.clone()],
            repo_digests,
            size: meta.total_size_bytes,
            uid: uid.map(|uid| cri_v1::Int64Value {
                value: i64::from(uid),
            }),
            username: match uid {
                Some(_) => String::new(),
                None => user.to_string(),
            },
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
            ContainerStatus::Creating | ContainerStatus::Created => {
                ContainerState::ContainerCreated
            }
            ContainerStatus::Running => ContainerState::ContainerRunning,
            ContainerStatus::Stopped => ContainerState::ContainerExited,
        }
    }

    fn compute_cpu_nano_cores(&self, id: &str, now_ns: i64, cpu_usage_ns: u64) -> u64 {
        let mut samples = self
            .cpu_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev = samples.insert(id.to_string(), (now_ns, cpu_usage_ns));
        let Some((prev_ts, prev_cpu)) = prev else {
            return 0;
        };
        if now_ns <= prev_ts || cpu_usage_ns < prev_cpu {
            return 0;
        }
        let dt_ns = (now_ns - prev_ts) as u128;
        let dcpu_ns = (cpu_usage_ns - prev_cpu) as u128;
        let rate = dcpu_ns.saturating_mul(1_000_000_000) / dt_ns;
        u64::try_from(rate).unwrap_or(u64::MAX)
    }

    fn compute_container_stats(&self, rec: &CriContainerRecord) -> Result<ContainerStats, Status> {
        let now = Self::now_nanos();
        let cg = self
            .backend
            .as_runtime()
            .container_stats(&rec.id)
            .unwrap_or_default();
        let cpu_usage_ns = cg.cpu_usage_usec.saturating_mul(1_000);
        let usage_nano_cores = self.compute_cpu_nano_cores(&rec.id, now, cpu_usage_ns);
        let working_set_bytes = cg.memory_working_set_bytes();
        let (writable_bytes, writable_inodes) = self
            .backend
            .as_runtime()
            .inspect_container(&rec.id)
            .ok()
            .filter(|s| !s.external_rootfs)
            .map(|s| s.bundle.join("overlay").join("upper"))
            .filter(|p| p.is_dir())
            .map(|p| Self::dir_size_and_inodes(&p))
            .unwrap_or((0, 0));
        Ok(ContainerStats {
            attributes: Some(ContainerAttributes {
                id: rec.id.clone(),
                metadata: Some(cri_v1::ContainerMetadata {
                    name: rec.name.clone(),
                    attempt: rec.attempt,
                }),
                labels: rec
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                annotations: rec
                    .annotations
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            }),
            cpu: Some(CpuUsage {
                timestamp: now,
                usage_core_nano_seconds: Some(UInt64Value {
                    value: cpu_usage_ns,
                }),
                usage_nano_cores: Some(UInt64Value {
                    value: usage_nano_cores,
                }),
            }),
            memory: Some(MemoryUsage {
                timestamp: now,
                working_set_bytes: Some(UInt64Value {
                    value: working_set_bytes,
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
                used_bytes: Some(UInt64Value {
                    value: writable_bytes,
                }),
                inodes_used: Some(UInt64Value {
                    value: writable_inodes,
                }),
            }),
        })
    }

    fn image_matches(meta: &StoredImageMetadata, spec_str: &str) -> bool {
        if spec_str.trim().is_empty() {
            return false;
        }
        if meta.reference == spec_str || meta.manifest_digest == spec_str {
            return true;
        }
        ImageName::from_str(spec_str)
            .map(|name| name.matches(meta))
            .unwrap_or(false)
    }

    fn find_image(&self, spec_str: &str) -> Result<Option<StoredImageMetadata>, Status> {
        if spec_str.trim().is_empty() {
            return Ok(None);
        }
        let store = self.image_store.clone();
        let images = store
            .list_images()
            .map_err(|e| Status::internal(format!("list images: {e}")))?;
        Ok(images
            .into_iter()
            .find(|m| Self::image_matches(m, spec_str)))
    }

    fn dir_size_bytes(path: &Path) -> u64 {
        Self::dir_size_and_inodes(path).0
    }

    fn dir_size_and_inodes(path: &Path) -> (u64, u64) {
        let Ok(entries) = fs::read_dir(path) else {
            return (0, 0);
        };
        let mut total_bytes = 0u64;
        let mut total_inodes = 0u64;
        for entry in entries.flatten() {
            // `DirEntry::metadata` does not follow links; image symlinks can point anywhere.
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            total_inodes = total_inodes.saturating_add(1);
            if meta.is_dir() {
                let (b, i) = Self::dir_size_and_inodes(&entry.path());
                total_bytes = total_bytes.saturating_add(b);
                total_inodes = total_inodes.saturating_add(i);
            } else {
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
        (total_bytes, total_inodes)
    }

    /// Stop a container, honoring `stop_signal` if set and returning immediately when never started.
    fn stop_container_inner(
        &self,
        id: &str,
        stop_signal: Option<&str>,
        timeout: u64,
    ) -> Result<OciState, Status> {
        let runtime = self.backend.as_runtime();
        let state = runtime
            .inspect_container(id)
            .map_err(|e| Status::internal(e.to_string()))?;
        if state.status == ContainerStatus::Stopped {
            return Ok(state);
        }
        if matches!(
            state.status,
            ContainerStatus::Creating | ContainerStatus::Created
        ) {
            return runtime
                .stop_container(id, 0)
                .map_err(|e| Status::internal(e.to_string()));
        }
        let sig = stop_signal.map_or(15, |signal| {
            parse_signal(signal).unwrap_or_else(|err| {
                tracing::warn!(container = id, "stopping with SIGTERM instead: {err}");
                15
            })
        });
        if sig == 15 {
            return runtime
                .stop_container(id, timeout)
                .map_err(|e| Status::internal(e.to_string()));
        }
        if let Err(err) = runtime.kill_container(id, sig, false) {
            tracing::warn!(
                container = id,
                signal = sig,
                "failed to send stop signal: {err}"
            );
        }
        const POLL_INTERVAL: Duration = Duration::from_millis(50);
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let max_polls = (timeout.saturating_mul(20))
            .saturating_add(1)
            .min(u64::from(u32::MAX));
        for _ in 0..max_polls {
            let current = runtime
                .inspect_container(id)
                .map_err(|e| Status::internal(e.to_string()))?;
            if current.status == ContainerStatus::Stopped {
                return Ok(current);
            }
            if Instant::now() >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(POLL_INTERVAL));
        }
        runtime
            .stop_container(id, 0)
            .map_err(|e| Status::internal(e.to_string()))
    }
}

#[allow(clippy::result_large_err)]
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
        let linux = cfg.linux.unwrap_or_default();
        // The security profiles here are for the pod's pause process. Kestrel only has one if the
        // containers share a PID namespace, and it is always as confined as possible.
        let ns_options = linux.security_context.and_then(|sc| sc.namespace_options);
        if let Some(ref options) = ns_options {
            check_namespaces(options)?;
            if options.pid() == NamespaceMode::Target {
                return Err(Status::invalid_argument(
                    "a pod cannot have PID namespace mode TARGET",
                ));
            }
        }
        let namespaces = ns_options.as_ref().map(NamespaceModes::from);
        let sysctls: BTreeMap<String, String> = linux.sysctls.into_iter().collect();
        check_sysctls(&sysctls, &container_namespaces(namespaces))
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let cgroup_parent = linux.cgroup_parent.trim().to_string();
        if !cgroup_parent.is_empty() {
            CgroupManager::default()
                .container_path_in(&cgroup_parent, "check")
                .map_err(|e| Status::invalid_argument(format!("invalid cgroup_parent: {e}")))?;
        }

        let short = &Uuid::new_v4().simple().to_string()[..12];
        let id = format!("kestrel-sb-{short}");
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
            ready: false,
            created_at_ns: Self::now_nanos(),
            // For a pod on the node's network, kubelet fills in the node's own address.
            ip: String::new(),
            additional_ips: Vec::new(),
            network: None,
            namespaces,
            sysctls,
            has_files: false,
            cgroup_parent,
        };
        let (port_mappings, dns) = (cfg.port_mappings, cfg.dns_config);
        self.blocking(move |service| service.start_sandbox(rec, port_mappings, dns))
            .await?;
        Ok(Response::new(RunPodSandboxResponse { pod_sandbox_id: id }))
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        self.blocking(move |service| service.stop_sandbox(&id))
            .await?;
        Ok(Response::new(StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        self.blocking(move |service| service.remove_sandbox(&id))
            .await?;
        Ok(Response::new(RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let rec: SandboxRecord = Self::load_json(&self.sandboxes_dir(), &id)?;
        let state = if self.is_ready(&rec) {
            PodSandboxState::SandboxReady as i32
        } else {
            PodSandboxState::SandboxNotready as i32
        };
        // Sandboxes from before pods were connected through CNI have an address that is made up.
        let network = if self.cni.is_some() && rec.network.is_none() {
            PodSandboxNetworkStatus::default()
        } else {
            PodSandboxNetworkStatus {
                ip: rec.ip,
                additional_ips: rec
                    .additional_ips
                    .into_iter()
                    .map(|ip| PodIp { ip })
                    .collect(),
            }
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
                network: Some(network),
                // Kubelet replaces a pod whose network mode is not the one it wants.
                linux: rec.namespaces.map(|ns| LinuxPodSandboxStatus {
                    namespaces: Some(Namespace {
                        options: Some(NamespaceOption {
                            network: ns.network,
                            pid: ns.pid,
                            ipc: ns.ipc,
                            ..NamespaceOption::default()
                        }),
                    }),
                }),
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
        let mut records: Vec<SandboxRecord> = Self::list_json(&self.sandboxes_dir())?;
        {
            let starting = self.starting.lock().unwrap_or_else(PoisonError::into_inner);
            records.retain(|rec| !starting.contains(&rec.id));
        }
        let mut items = Vec::new();
        for rec in records {
            let state = if self.is_ready(&rec) {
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
        if !self.is_ready(&sb) {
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

        // The image's files must stay until the container is recorded.
        let hold = self
            .image_store
            .hold()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let img_meta = match self.find_image(&image_ref_str)? {
            Some(m) => {
                let store = self.image_store.clone();
                tokio::task::spawn_blocking(move || store.renew_layers(m))
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?
            }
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
        let id = format!("{CONTAINER_ID_PREFIX}{short}");
        let mut annotations: BTreeMap<String, String> = cfg.annotations.into_iter().collect();
        annotations.insert("io.kubernetes.cri.sandbox-id".to_string(), sb.id.clone());
        annotations.insert(
            "io.kubernetes.cri.image-name".to_string(),
            image_ref_str.clone(),
        );
        if !sb.cgroup_parent.is_empty() {
            annotations.insert(
                "io.kubernetes.cri.cgroup-parent".to_string(),
                sb.cgroup_parent.clone(),
            );
        }
        let labels: BTreeMap<String, String> = cfg.labels.into_iter().collect();

        let linux_resources = cfg.linux.as_ref().and_then(|l| l.resources.as_ref());
        let resources = Self::translate_resources(linux_resources)?;
        let oom_score_adj = Self::translate_oom_score_adj(linux_resources)?;
        let readonly_rootfs = cfg
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .is_some_and(|sc| sc.readonly_rootfs);
        let ns_options = cfg
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .and_then(|sc| sc.namespace_options.as_ref());
        if let Some(options) = ns_options {
            check_namespaces(options)?;
        }
        let mut modes = ns_options.map(NamespaceModes::from).or(sb.namespaces);
        if let Some(ref mut modes) = modes {
            if modes.network == NamespaceMode::Node as i32 && !sb.is_on_node_network() {
                return Err(Status::invalid_argument(
                    "network namespace mode NODE needs a sandbox created with the same mode",
                ));
            }
            // POD means what the pod has, which may be the node's network.
            modes.network = sb
                .namespaces
                .map_or(NamespaceMode::Pod as i32, |pod| pod.network);
            if modes.ipc == NamespaceMode::Node as i32 && !sb.is_in_node_ipc() {
                return Err(Status::invalid_argument(
                    "IPC namespace mode NODE needs a sandbox created with the same mode",
                ));
            }
            if modes.ipc == NamespaceMode::Pod as i32 && sb.is_in_node_ipc() {
                modes.ipc = NamespaceMode::Node as i32;
            }
        }
        let files = self.sandbox_files(&sb.id)?;
        let shm = match modes.map_or(NamespaceMode::Pod as i32, |m| m.ipc) {
            mode if mode == NamespaceMode::Node as i32 => Shm::Node,
            mode if mode == NamespaceMode::Pod as i32 && sb.has_ipc_namespace() => Shm::Pod,
            _ => Shm::Own,
        };
        let pid_namespace_of = match modes.map(|m| NamespaceMode::try_from(m.pid)) {
            Some(Ok(NamespaceMode::Pod)) if sb.shares_pid_namespace() => Some(sb.id.clone()),
            Some(Ok(NamespaceMode::Pod)) => {
                return Err(Status::invalid_argument(
                    "PID namespace mode POD needs a sandbox created with the same mode",
                ));
            }
            Some(Ok(NamespaceMode::Target)) => {
                let target = ns_options.map(|o| o.target_id.clone()).unwrap_or_default();
                self.check_target(&target, &sb.id)?;
                Some(target)
            }
            _ => None,
        };
        let namespaces = container_namespaces(modes);
        let security = match cfg.linux.and_then(|l| l.security_context) {
            Some(sc) => {
                let allow_new_privileges = self.allow_new_privileges && !sc.no_new_privs;
                SecurityConfig {
                    allow_new_privileges,
                    ..translate_security(sc)?
                }
            }
            None => SecurityConfig::default(),
        };
        let security = SecurityConfig {
            sysctls: sb.sysctls,
            oom_score_adj,
            ..security
        };

        let mount_records: Vec<CriMountRecord> = cfg
            .mounts
            .iter()
            .map(|m| CriMountRecord {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
                propagation: m.propagation,
                recursive_read_only: m.recursive_read_only,
            })
            .collect();
        let mut mounts: Vec<MountSpec> = Vec::with_capacity(cfg.mounts.len());
        for m in cfg.mounts {
            let mut options = vec!["rbind".to_string()];
            if m.readonly {
                options.push("ro".to_string());
            }
            let propagation = match m.propagation {
                0 => "rprivate",
                1 => "rslave",
                2 => "rshared",
                other => {
                    return Err(Status::invalid_argument(format!(
                        "unsupported mount propagation {other}"
                    )));
                }
            };
            if m.propagation != 0 {
                self.backend
                    .as_runtime()
                    .check_mount_propagation(Path::new(&m.host_path), m.propagation == 2)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
            }
            options.push(propagation.to_string());
            mounts.push(MountSpec {
                destination: m.container_path,
                fs_type: "none".to_string(),
                source: m.host_path,
                options,
            });
        }

        let mut device_rules = Vec::new();
        for device in cfg.devices {
            let invalid = |what: &dyn std::fmt::Display| {
                Status::invalid_argument(format!("device {:?}: {what}", device.host_path))
            };
            let access = DeviceAccess::parse(&device.permissions)
                .ok_or_else(|| invalid(&"invalid permissions"))?;
            if !device.container_path.starts_with('/') {
                return Err(invalid(&"the path in the container is not absolute"));
            }
            let rules = rules_for_host_device(Path::new(&device.host_path), access);
            device_rules.extend(rules.map_err(|err| invalid(&err))?);
            mounts.push(MountSpec {
                destination: device.container_path,
                fs_type: "none".to_string(),
                source: device.host_path,
                options: vec!["bind".to_string()],
            });
        }

        if sb.has_files {
            files.add_etc(&mut mounts, readonly_rootfs);
        }
        files.add_shm(&mut mounts, shm);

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
            device_rules,
            namespaces,
            pid_namespace_of,
            network_namespace: sb.network.map(|network| network.netns),
            ipc_namespace: (shm == Shm::Pod).then(|| files.ipc()),
            mounts,
            readonly_rootfs,
            rootless: false,
            annotations: annotations.clone(),
            security,
            stdio: ContainerStdio {
                terminal: cfg.tty,
                stdin: cfg.stdin,
                stdin_once: cfg.stdin_once,
            },
        };

        let rec = CriContainerRecord {
            id: id.clone(),
            pod_sandbox_id: sb.id.clone(),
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
            stop_signal: img_meta.config.stop_signal.clone(),
        };
        let service = self.clone();
        let sb_id = sb.id;
        let ctr_id = id.clone();
        // Serialize against concurrent stop_sandbox / remove_sandbox and roll back if saving fails.
        tokio::task::spawn_blocking(move || {
            let _hold = hold;
            let lock = service.sandbox_lock(&sb_id);
            let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let current_sb: SandboxRecord = Self::load_json(&service.sandboxes_dir(), &sb_id)?;
            if !service.is_ready(&current_sb) {
                return Err(Status::failed_precondition(format!(
                    "sandbox '{sb_id}' is not ready"
                )));
            }
            service
                .backend
                .as_runtime()
                .create_container(create_cfg)
                .map_err(|e| match e {
                    RuntimeError::InvalidConfig(_) => Status::invalid_argument(e.to_string()),
                    _ => Status::internal(e.to_string()),
                })?;
            if let Err(err) = Self::save_json_atomic(&service.cri_containers_dir(), &ctr_id, &rec) {
                if let Err(cleanup_err) =
                    service.backend.as_runtime().delete_container(&ctr_id, true)
                {
                    tracing::warn!(
                        container = %ctr_id,
                        "failed to roll back container after record save failure: {cleanup_err}"
                    );
                }
                return Err(err);
            }
            Ok(())
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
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

        self.try_copy_log(&id).await;
        self.follow_log(id);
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
        let service = self.clone();
        let cid = id.clone();
        let stop_signal = rec.stop_signal.clone();
        let state = tokio::task::spawn_blocking(move || {
            service.stop_container_inner(&cid, stop_signal.as_deref(), timeout)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;

        self.try_copy_log(&id).await;
        rec.finished_at_ns = Self::finished_at_ns(&state);
        rec.exit_code = state.exit_code.unwrap_or(0);
        Self::save_json_atomic(&self.cri_containers_dir(), &id, &rec)?;
        Ok(Response::new(StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let service = self.clone();
        tokio::task::spawn_blocking(move || service.delete_with_records(&id))
            .await
            .map_err(|e| Status::internal(e.to_string()))??;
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
        if oci_state.status == ContainerStatus::Stopped {
            // Whoever sees the exit may read the log next.
            self.try_copy_log(&id).await;
        }
        let state = Self::runtime_state_to_cri(oci_state.status) as i32;
        let finished_at = match Self::finished_at_ns(&oci_state) {
            0 => rec.finished_at_ns,
            time => time,
        };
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
                finished_at,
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
                        propagation: m.propagation,
                        recursive_read_only: m.recursive_read_only,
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
        let limits = Self::translate_resources(req.linux.as_ref())?;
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
        request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        let id = request.into_inner().container_id;
        let _rec: CriContainerRecord = Self::load_json(&self.cri_containers_dir(), &id)?;
        let state = self
            .backend
            .as_runtime()
            .inspect_container(&id)
            .map_err(|e| Status::not_found(e.to_string()))?;
        if state.status != ContainerStatus::Running {
            return Err(Status::failed_precondition(format!(
                "container '{id}' is not running"
            )));
        }
        // The log is opened anew for every copy, so all that is left is to create it.
        if let Some(copier) = self.log_copier(&id)? {
            copier
                .open_target()
                .map_err(|e| Status::internal(format!("open {}: {e}", copier.target.display())))?;
        }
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
            timeout: u64::try_from(req.timeout)
                .ok()
                .filter(|t| *t > 0)
                .map(Duration::from_secs),
            ..ExecSpec::default()
        };
        let out =
            tokio::task::spawn_blocking(move || backend.as_runtime().exec_in_container(&id, spec))
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .map_err(|e| match e {
                    // Kubelet recognises a timed out probe by this code.
                    RuntimeError::ExecTimeout(_) => Status::deadline_exceeded(e.to_string()),
                    _ => Status::internal(e.to_string()),
                })?;
        Ok(Response::new(ExecSyncResponse {
            stdout: out.stdout,
            stderr: out.stderr,
            exit_code: out.exit_code,
        }))
    }

    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        let req = request.into_inner();
        let _rec: CriContainerRecord =
            Self::load_json(&self.cri_containers_dir(), &req.container_id)?;
        let oci_state = self
            .backend
            .as_runtime()
            .inspect_container(&req.container_id)
            .map_err(|e| Status::not_found(e.to_string()))?;
        if oci_state.status != ContainerStatus::Running {
            return Err(Status::failed_precondition(format!(
                "container '{}' is not running",
                req.container_id
            )));
        }
        if req.cmd.is_empty() {
            return Err(Status::invalid_argument("exec command must not be empty"));
        }
        if !req.stdin && !req.stdout && !req.stderr {
            return Err(Status::invalid_argument(
                "at least one of stdin, stdout, or stderr must be true",
            ));
        }
        if req.tty && req.stderr {
            return Err(Status::invalid_argument(
                "tty and stderr cannot both be true",
            ));
        }
        let server = self.streaming_server().await?;
        let url = server
            .register_exec(
                req.container_id,
                req.cmd,
                req.tty,
                req.stdin,
                req.stdout,
                req.stderr,
            )
            .await;
        Ok(Response::new(ExecResponse { url }))
    }

    async fn attach(
        &self,
        request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        let req = request.into_inner();
        let _rec: CriContainerRecord =
            Self::load_json(&self.cri_containers_dir(), &req.container_id)?;
        let oci_state = self
            .backend
            .as_runtime()
            .inspect_container(&req.container_id)
            .map_err(|e| Status::not_found(e.to_string()))?;
        if oci_state.status != ContainerStatus::Running {
            return Err(Status::failed_precondition(format!(
                "container '{}' is not running",
                req.container_id
            )));
        }
        if !req.stdin && !req.stdout && !req.stderr {
            return Err(Status::invalid_argument(
                "at least one of stdin, stdout, or stderr must be true",
            ));
        }
        if req.tty && req.stderr {
            return Err(Status::invalid_argument(
                "tty and stderr cannot both be true",
            ));
        }
        let server = self.streaming_server().await?;
        let url = server
            .register_attach(req.container_id, req.tty, req.stdin, req.stdout, req.stderr)
            .await;
        Ok(Response::new(AttachResponse { url }))
    }

    async fn port_forward(
        &self,
        request: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        let req = request.into_inner();
        if matches!(self.backend, RuntimeBackend::Simulated(_)) {
            return Err(Status::unimplemented(
                "port forwarding is not available in simulated mode: its pods have no network of their own",
            ));
        }
        let sb: SandboxRecord = Self::load_json(&self.sandboxes_dir(), &req.pod_sandbox_id)?;
        if !sb.ready {
            return Err(Status::failed_precondition(format!(
                "sandbox '{}' is not ready",
                sb.id
            )));
        }
        if req.port.is_empty() {
            return Err(Status::invalid_argument(
                "port_forward requires at least one port",
            ));
        }
        let mut ports = Vec::with_capacity(req.port.len());
        for p in req.port {
            let port = u16::try_from(p)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| Status::invalid_argument(format!("invalid port: {p}")))?;
            ports.push(port);
        }
        let server = self.streaming_server().await?;
        let url = server
            .register_port_forward(req.pod_sandbox_id, ports)
            .await;
        Ok(Response::new(PortForwardResponse { url }))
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
        let mut total_cpu_nano_cores = 0u64;
        let mut total_working_set = 0u64;
        let mut total_usage = 0u64;
        for rec in records.into_iter().filter(|c| c.pod_sandbox_id == id) {
            let cs = self.compute_container_stats(&rec)?;
            if let Some(ref c) = cs.cpu {
                if let Some(ref v) = c.usage_core_nano_seconds {
                    total_cpu = total_cpu.saturating_add(v.value);
                }
                if let Some(ref v) = c.usage_nano_cores {
                    total_cpu_nano_cores = total_cpu_nano_cores.saturating_add(v.value);
                }
            }
            if let Some(ref m) = cs.memory {
                if let Some(ref v) = m.working_set_bytes {
                    total_working_set = total_working_set.saturating_add(v.value);
                }
                if let Some(ref v) = m.usage_bytes {
                    total_usage = total_usage.saturating_add(v.value);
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
                        usage_nano_cores: Some(UInt64Value {
                            value: total_cpu_nano_cores,
                        }),
                    }),
                    memory: Some(MemoryUsage {
                        timestamp: now,
                        working_set_bytes: Some(UInt64Value {
                            value: total_working_set,
                        }),
                        available_bytes: None,
                        usage_bytes: Some(UInt64Value { value: total_usage }),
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
        // Not an error, so that kubelet reports the reason. Pods on the node's network can still run.
        let problem = self
            .blocking(|service| Ok(service.cni.as_ref().and_then(|cni| cni.check_ready().err())))
            .await?;
        let network = RuntimeCondition {
            r#type: "NetworkReady".to_string(),
            status: problem.is_none(),
            reason: problem
                .as_ref()
                .map(|_| "NetworkPluginNotReady".to_string())
                .unwrap_or_default(),
            message: problem
                .map(|problem| problem.to_string())
                .unwrap_or_default(),
        };
        let runtime = RuntimeCondition {
            r#type: "RuntimeReady".to_string(),
            status: true,
            reason: String::new(),
            message: String::new(),
        };
        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![runtime, network],
            }),
            info,
            runtime_handlers: vec![
                RuntimeHandler {
                    name: String::new(),
                    features: Some(RuntimeHandlerFeatures {
                        recursive_read_only_mounts: false,
                        user_namespaces: false,
                    }),
                },
                RuntimeHandler {
                    name: "kestrel".to_string(),
                    features: Some(RuntimeHandlerFeatures {
                        recursive_read_only_mounts: false,
                        user_namespaces: false,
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
                Some(target) => Self::image_matches(m, target),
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
        let image = self
            .find_image(&spec_str)?
            .map(|m| Self::stored_image_to_cri(&m));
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
        let credentials = match req.auth {
            Some(auth) => registry_credentials(auth, &img_ref.registry)?,
            None => RegistryCredentials::Anonymous,
        };
        let client = RegistryClient::new()
            .with_credentials(credentials)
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
        // Kubelet names images by their ID, which all tags of an image share.
        let img_ref = match ImageStore::parse_sha256_hex(&spec_str) {
            Ok(_) => None,
            Err(_) => Some(
                ImageRef::from_str(&spec_str)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?,
            ),
        };
        let (store, backend) = (self.image_store.clone(), self.backend.clone());
        let removed = tokio::task::spawn_blocking(move || match img_ref {
            Some(img_ref) => store.remove_image(&img_ref, || backend.lower_dirs_in_use()),
            None => store.remove_image_by_digest(&spec_str, || backend.lower_dirs_in_use()),
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        match removed {
            // The CRI wants this to be idempotent.
            Ok(()) | Err(OciError::ImageNotFound(_)) => {}
            Err(e) => return Err(Status::internal(e.to_string())),
        }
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

#[cfg(test)]
mod tests {
    use super::{bandwidth_limit, registry_credentials, AuthConfig};
    use std::collections::BTreeMap;

    #[test]
    fn bandwidths_are_quantities_within_the_limits_of_kubernetes() {
        let read = |value: &str| {
            let annotations = BTreeMap::from([("a".to_string(), value.to_string())]);
            bandwidth_limit(&annotations, "a").ok().flatten()
        };
        let valid = [
            ("1000", 1000),
            ("10M", 10_000_000),
            ("1.5k", 1500),
            ("1Mi", 1_048_576),
            ("1P", 1_000_000_000_000_000),
        ];
        for (value, bits) in valid {
            assert_eq!(read(value), Some(bits), "{value}");
        }
        for value in [
            "", "M", "999", "2P", "-1M", "10Mbit", "1.2.3M", "10 M", "inf",
        ] {
            assert_eq!(read(value), None, "{value}");
        }
        assert!(matches!(bandwidth_limit(&BTreeMap::new(), "a"), Ok(None)));
    }

    #[test]
    fn docker_hub_credentials_stay_with_docker_hub() {
        let auth = || AuthConfig {
            username: "u".to_string(),
            password: "p".to_string(),
            server_address: "https://index.docker.io/v1/".to_string(),
            ..AuthConfig::default()
        };
        assert!(registry_credentials(auth(), "registry-1.docker.io").is_ok());
        assert!(registry_credentials(auth(), "evildocker.io").is_err());
    }
}

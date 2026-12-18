use kestrel_cgroups::{CgroupError, CgroupStats, ResourceLimits};
use kestrel_overlayfs::OverlayError;
use std::path::PathBuf;
use thiserror::Error;

pub mod simulated;
pub mod spec;
pub mod state;

#[cfg(target_os = "linux")]
pub mod linux;

pub use simulated::SimulatedContainerRuntime;
pub use spec::{
    load_process_json, oci_cpu_shares_to_weight, CapabilitiesSpec, ContainerCreateConfig,
    IdMapping, LinuxNamespace, LinuxSpec, MountSpec, NamespaceType, OciSpec, ProcessSpec, RootSpec,
    OCI_RUNTIME_VERSION,
};
pub use state::{ContainerStatus, OciState, StateStore};

#[cfg(target_os = "linux")]
pub use linux::LinuxContainerRuntime;

/// Options for creating a container directly from an OCI bundle directory (`config.json` + pre-mounted rootfs).
#[derive(Debug, Clone)]
pub struct CreateFromBundleOpts {
    pub id: String,
    pub bundle: PathBuf,
    pub pid_file: Option<PathBuf>,
    pub console_socket: Option<PathBuf>,
    pub systemd_cgroup: bool,
    pub inherit_stdio: bool,
    pub no_pivot: bool,
}

/// Process specification for executing a command inside a running container.
#[derive(Debug, Clone, Default)]
pub struct ExecSpec {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub terminal: bool,
}

/// Captured output and exit status from `exec_in_container`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Parse a POSIX signal name (e.g. `SIGTERM`, `KILL`, `USR1`) or numeric value into a signal number.
pub fn parse_signal(raw: &str) -> Result<i32, RuntimeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidSignal(raw.to_string()));
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        if (0..=64).contains(&num) {
            return Ok(num);
        }
        return Err(RuntimeError::InvalidSignal(raw.to_string()));
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    let sig = match name {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" | "IOT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "CHLD" | "CLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        _ => return Err(RuntimeError::InvalidSignal(raw.to_string())),
    };
    Ok(sig)
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("container '{0}' not found")]
    NotFound(String),

    #[error("container '{0}' already exists")]
    AlreadyExists(String),

    #[error("invalid container id '{0}': must be non-empty and contain only [a-zA-Z0-9._-]")]
    InvalidContainerId(String),

    #[error("invalid container state: {0}")]
    InvalidState(String),

    #[error("invalid signal '{0}'")]
    InvalidSignal(String),

    #[error("container command is empty")]
    EmptyCommand,

    #[error("overlayfs error: {0}")]
    Overlay(#[from] OverlayError),

    #[error("cgroup error: {0}")]
    Cgroup(#[from] CgroupError),

    #[error("syscall failed during '{op}': {source}")]
    Syscall {
        op: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid NUL byte in argument '{0}'")]
    InvalidCString(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Core container lifecycle interface shared by Linux and simulated runtimes.
pub trait ContainerRuntime: Send + Sync {
    fn create_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError>;
    fn create_from_bundle(&self, opts: CreateFromBundleOpts) -> Result<OciState, RuntimeError>;
    fn start_container(&self, id: &str) -> Result<OciState, RuntimeError>;
    fn run_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError>;
    fn stop_container(&self, id: &str, timeout_secs: u64) -> Result<OciState, RuntimeError>;
    fn kill_container(&self, id: &str, signal: i32, all: bool) -> Result<(), RuntimeError>;
    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError>;
    fn list_containers(&self, include_stopped: bool) -> Result<Vec<OciState>, RuntimeError>;
    fn inspect_container(&self, id: &str) -> Result<OciState, RuntimeError>;
    fn container_logs(&self, id: &str) -> Result<String, RuntimeError>;
    fn container_stats(&self, id: &str) -> Result<CgroupStats, RuntimeError>;
    fn update_resources(&self, id: &str, limits: &ResourceLimits) -> Result<(), RuntimeError>;
    fn exec_in_container(&self, id: &str, spec: ExecSpec) -> Result<ExecOutput, RuntimeError>;
}

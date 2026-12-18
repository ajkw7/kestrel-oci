use kestrel_cgroups::{CgroupError, CgroupStats};
use kestrel_overlayfs::OverlayError;
use thiserror::Error;

pub mod simulated;
pub mod spec;
pub mod state;

#[cfg(target_os = "linux")]
pub mod linux;

pub use simulated::SimulatedContainerRuntime;
pub use spec::{
    CapabilitiesSpec, ContainerCreateConfig, IdMapping, LinuxNamespace, LinuxSpec, MountSpec,
    NamespaceType, OciSpec, ProcessSpec, RootSpec,
};
pub use state::{ContainerStatus, OciState, StateStore};

#[cfg(target_os = "linux")]
pub use linux::LinuxContainerRuntime;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("container '{0}' not found")]
    NotFound(String),

    #[error("container '{0}' already exists")]
    AlreadyExists(String),

    #[error("invalid container id '{0}': must be non-empty and contain only [a-zA-Z0-9._-]")]
    InvalidContainerId(String),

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
    fn run_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError>;
    fn stop_container(&self, id: &str, timeout_secs: u64) -> Result<OciState, RuntimeError>;
    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError>;
    fn list_containers(&self, include_stopped: bool) -> Result<Vec<OciState>, RuntimeError>;
    fn inspect_container(&self, id: &str) -> Result<OciState, RuntimeError>;
    fn container_logs(&self, id: &str) -> Result<String, RuntimeError>;
    fn container_stats(&self, id: &str) -> Result<CgroupStats, RuntimeError>;
}

use thiserror::Error;

pub mod cri;
pub mod proto;
pub mod server;
pub mod service;

pub use cri::KestrelCriService;
pub use server::{start_server, start_server_with_cri, BoundEndpoint, ListenEndpoint};
pub use service::{KestrelRuntimeService, RuntimeBackend};

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("invalid listen endpoint '{0}': {1}")]
    InvalidListenEndpoint(String, String),

    #[error("unsupported transport on this platform: {0}")]
    UnsupportedTransport(String),

    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("OCI error: {0}")]
    Oci(#[from] kestrel_oci::OciError),

    #[error("runtime error: {0}")]
    Runtime(#[from] kestrel_runtime::RuntimeError),

    #[error("cgroup error: {0}")]
    Cgroup(#[from] kestrel_cgroups::CgroupError),
}

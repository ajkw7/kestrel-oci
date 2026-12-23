use thiserror::Error;

pub mod auth;
mod layer_fs;
mod layer_pax;
pub mod mock_registry;
pub mod reference;
pub mod registry;
mod removal;
pub mod spec;
pub mod store;

pub use auth::{BearerChallenge, RegistryCredentials};
pub use mock_registry::{MockImageFile, MockRegistry};
pub use reference::{ImageName, ImageRef, Reference};
pub use registry::RegistryClient;
pub use removal::StoreHold;
pub use spec::{
    resolve_command, ContainerConfig, Descriptor, ImageConfigFile, ImageIndex, ImageManifest,
    Platform, RootFs, StoredImageMetadata,
};
pub use store::{ImageStore, SkippedItem, SkippedKind};

#[derive(Debug, Error)]
pub enum OciError {
    #[error("invalid image reference '{0}': {1}")]
    InvalidImageRef(String, String),

    #[error("invalid digest '{0}': expected format 'sha256:<64 hex chars>'")]
    InvalidDigest(String),

    #[error("digest mismatch for blob: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },

    #[error("HTTP request failed for '{url}': {source}")]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("registry returned unexpected status {status} for '{url}': {body}")]
    RegistryStatus {
        url: String,
        status: u16,
        body: String,
    },

    #[error("authentication failed for '{url}': {reason}")]
    Auth { url: String, reason: String },

    #[error("no matching manifest found for platform {os}/{arch}")]
    PlatformNotFound { os: String, arch: String },

    #[error("image '{0}' not found in local store")]
    ImageNotFound(String),

    #[error("tar extraction security error: {0}")]
    UnsafeTarEntry(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

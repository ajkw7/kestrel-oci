#![recursion_limit = "256"]

use kestrel_cgroups::CgroupError;
use kestrel_oci::OciError;
use kestrel_runtime::RuntimeError;
use thiserror::Error;

pub mod controller;
pub mod crd;
pub mod kube_client;
pub mod mock_kube;
pub mod reconciler;

pub use controller::Controller;
pub use crd::{
    crd_manifest_json, Condition, ContainerInstanceStatus, EnvVar, KubeEvent, MicroWorkload,
    MicroWorkloadList, MicroWorkloadSpec, MicroWorkloadStatus, NamespacePolicy, ObjectMeta,
    ResourceRequirements, RestartPolicy, VolumeMountSpec, WatchEvent, WorkloadPhase,
    API_VERSION, CRD_GROUP, CRD_KIND, CRD_PLURAL, CRD_VERSION, FINALIZER_CLEANUP,
};
pub use kube_client::{KubeClient, KubeConfig};
pub use mock_kube::MockKubeServer;
pub use reconciler::{ReconcileAction, ReconcileConfig, Reconciler};

#[derive(Debug, Error)]
pub enum OperatorError {
    #[error("kubernetes HTTP error for '{url}': {source}")]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("kubernetes API returned status {status} for '{url}': {body}")]
    KubeStatus {
        url: String,
        status: u16,
        body: String,
    },

    #[error("invalid kubeconfig: {0}")]
    KubeConfig(String),

    #[error("OCI error: {0}")]
    Oci(#[from] OciError),

    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),

    #[error("cgroup error: {0}")]
    Cgroup(#[from] CgroupError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const CRD_GROUP: &str = "kestrel.io";
pub const CRD_VERSION: &str = "v1alpha1";
pub const CRD_KIND: &str = "MicroWorkload";
pub const CRD_PLURAL: &str = "microworkloads";
pub const API_VERSION: &str = "kestrel.io/v1alpha1";
pub const FINALIZER_CLEANUP: &str = "kestrel.io/container-cleanup";

pub const ANNOTATION_WORKLOAD: &str = "kestrel.io/workload";
pub const ANNOTATION_SPEC_HASH: &str = "kestrel.io/spec-hash";
pub const ANNOTATION_REPLICA_INDEX: &str = "kestrel.io/replica-index";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectMeta {
    pub name: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
    #[serde(default = "default_generation")]
    pub generation: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub finalizers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_timestamp: Option<String>,
}

fn default_namespace() -> String {
    "default".to_string()
}

fn default_generation() -> u64 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRequirements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamespacePolicy {
    #[serde(default = "default_true")]
    pub pid: bool,
    #[serde(default = "default_true")]
    pub mount: bool,
    #[serde(default = "default_true")]
    pub ipc: bool,
    #[serde(default = "default_true")]
    pub uts: bool,
    #[serde(default = "default_true")]
    pub network: bool,
    #[serde(default)]
    pub rootless: bool,
}

fn default_true() -> bool {
    true
}

impl Default for NamespacePolicy {
    fn default() -> Self {
        Self {
            pid: true,
            mount: true,
            ipc: true,
            uts: true,
            network: true,
            rootless: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeMountSpec {
    pub host_path: String,
    pub container_path: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MicroWorkloadSpec {
    pub image: String,
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: Vec<EnvVar>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_prefix: Option<String>,
    #[serde(default)]
    pub resources: ResourceRequirements,
    #[serde(default)]
    pub namespaces: NamespacePolicy,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    #[serde(default)]
    pub volumes: Vec<VolumeMountSpec>,
}

fn default_replicas() -> u32 {
    1
}

impl MicroWorkloadSpec {
    /// Deterministic SHA-256 hash of runtime-relevant spec fields (excluding `replicas`).
    /// When this hash changes, the reconciler triggers a rolling replacement of owned containers.
    pub fn spec_hash(&self) -> String {
        #[derive(Serialize)]
        struct HashInput<'a> {
            image: &'a str,
            command: &'a Option<Vec<String>>,
            args: &'a Option<Vec<String>>,
            env: &'a [EnvVar],
            hostname_prefix: &'a Option<String>,
            resources: &'a ResourceRequirements,
            namespaces: &'a NamespacePolicy,
            volumes: &'a [VolumeMountSpec],
        }
        let input = HashInput {
            image: &self.image,
            command: &self.command,
            args: &self.args,
            env: &self.env,
            hostname_prefix: &self.hostname_prefix,
            resources: &self.resources,
            namespaces: &self.namespaces,
            volumes: &self.volumes,
        };
        let bytes = serde_json::to_vec(&input).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        hex::encode(hasher.finalize())[..12].to_string()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkloadPhase {
    #[default]
    Pending,
    Running,
    Degraded,
    Failed,
    Terminating,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerInstanceStatus {
    pub container_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub image_digest: String,
    pub spec_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "type")]
    pub condition_type: String,
    pub status: String,
    pub reason: String,
    pub message: String,
    pub last_transition_time: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MicroWorkloadStatus {
    pub phase: WorkloadPhase,
    pub observed_generation: u64,
    pub ready_replicas: u32,
    pub desired_replicas: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    #[serde(default)]
    pub containers: Vec<ContainerInstanceStatus>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reconcile_time: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MicroWorkload {
    #[serde(default = "default_api_version")]
    pub api_version: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: MicroWorkloadSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<MicroWorkloadStatus>,
}

fn default_api_version() -> String {
    API_VERSION.to_string()
}

fn default_kind() -> String {
    CRD_KIND.to_string()
}

impl MicroWorkload {
    pub fn new(namespace: impl Into<String>, name: impl Into<String>, spec: MicroWorkloadSpec) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            kind: CRD_KIND.to_string(),
            metadata: ObjectMeta {
                name: name.into(),
                namespace: namespace.into(),
                ..ObjectMeta::default()
            },
            spec,
            status: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MicroWorkloadList {
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub resource_version: String,
    pub items: Vec<MicroWorkload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent<T> {
    #[serde(rename = "type")]
    pub event_type: String,
    pub object: T,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub reason: String,
    pub message: String,
    pub involved_object_name: String,
    pub involved_object_namespace: String,
    pub timestamp: String,
}

/// Complete Kubernetes `apiextensions.k8s.io/v1` `CustomResourceDefinition` JSON manifest.
pub fn crd_manifest_json() -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": format!("{CRD_PLURAL}.{CRD_GROUP}")
        },
        "spec": {
            "group": CRD_GROUP,
            "scope": "Namespaced",
            "names": {
                "plural": CRD_PLURAL,
                "singular": "microworkload",
                "kind": CRD_KIND,
                "shortNames": ["mw"]
            },
            "versions": [
                {
                    "name": CRD_VERSION,
                    "served": true,
                    "storage": true,
                    "subresources": {
                        "status": {}
                    },
                    "additionalPrinterColumns": [
                        { "name": "Image", "type": "string", "jsonPath": ".spec.image" },
                        { "name": "Desired", "type": "integer", "jsonPath": ".spec.replicas" },
                        { "name": "Ready", "type": "integer", "jsonPath": ".status.readyReplicas" },
                        { "name": "Phase", "type": "string", "jsonPath": ".status.phase" }
                    ],
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "type": "object",
                                    "required": ["image"],
                                    "properties": {
                                        "image": { "type": "string" },
                                        "replicas": { "type": "integer", "minimum": 0, "default": 1 },
                                        "command": { "type": "array", "items": { "type": "string" } },
                                        "args": { "type": "array", "items": { "type": "string" } },
                                        "hostnamePrefix": { "type": "string" },
                                        "restartPolicy": { "type": "string", "enum": ["Always", "OnFailure", "Never"] },
                                        "resources": {
                                            "type": "object",
                                            "properties": {
                                                "cpu": { "type": "string" },
                                                "memory": { "type": "string" },
                                                "pidsMax": { "type": "integer", "minimum": 1 }
                                            }
                                        },
                                        "namespaces": {
                                            "type": "object",
                                            "properties": {
                                                "pid": { "type": "boolean" },
                                                "mount": { "type": "boolean" },
                                                "ipc": { "type": "boolean" },
                                                "uts": { "type": "boolean" },
                                                "network": { "type": "boolean" },
                                                "rootless": { "type": "boolean" }
                                            }
                                        }
                                    }
                                },
                                "status": {
                                    "type": "object",
                                    "properties": {
                                        "phase": { "type": "string" },
                                        "observedGeneration": { "type": "integer" },
                                        "readyReplicas": { "type": "integer" },
                                        "desiredReplicas": { "type": "integer" },
                                        "imageDigest": { "type": "string" }
                                    }
                                }
                            }
                        }
                    }
                }
            ]
        }
    })
}

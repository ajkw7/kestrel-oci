use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{resolve_command, StoredImageMetadata};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const OCI_RUNTIME_VERSION: &str = "1.0.2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NamespaceType {
    Pid,
    Network,
    Mount,
    Ipc,
    Uts,
    User,
    Cgroup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxNamespace {
    #[serde(rename = "type")]
    pub ns_type: NamespaceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl LinuxNamespace {
    pub fn new(ns_type: NamespaceType) -> Self {
        Self {
            ns_type,
            path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdMapping {
    pub container_id: u32,
    pub host_id: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesSpec {
    #[serde(default)]
    pub bounding: Vec<String>,
    #[serde(default)]
    pub effective: Vec<String>,
    #[serde(default)]
    pub inheritable: Vec<String>,
    #[serde(default)]
    pub permitted: Vec<String>,
}

impl CapabilitiesSpec {
    pub fn default_minimal() -> Self {
        let caps = vec![
            "CAP_CHOWN".to_string(),
            "CAP_DAC_OVERRIDE".to_string(),
            "CAP_FOWNER".to_string(),
            "CAP_KILL".to_string(),
            "CAP_SETGID".to_string(),
            "CAP_SETUID".to_string(),
            "CAP_NET_BIND_SERVICE".to_string(),
        ];
        Self {
            bounding: caps.clone(),
            effective: caps.clone(),
            inheritable: Vec::new(),
            permitted: caps,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSpec {
    pub terminal: bool,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    pub cwd: String,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default)]
    pub no_new_privileges: bool,
    #[serde(default)]
    pub capabilities: CapabilitiesSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootSpec {
    pub path: PathBuf,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub destination: String,
    #[serde(rename = "type")]
    pub fs_type: String,
    pub source: String,
    #[serde(default)]
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSpec {
    #[serde(default)]
    pub namespaces: Vec<LinuxNamespace>,
    #[serde(default)]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub gid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub resources: ResourceLimits,
    #[serde(default)]
    pub cgroups_path: Option<String>,
}

/// Subset of the OCI Runtime Specification (`config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSpec {
    pub oci_version: String,
    pub hostname: String,
    pub process: ProcessSpec,
    pub root: RootSpec,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    pub linux: LinuxSpec,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// High-level request to create & run a container from a pulled OCI image.
#[derive(Debug, Clone)]
pub struct ContainerCreateConfig {
    pub id: String,
    pub image: StoredImageMetadata,
    pub command: Option<Vec<String>>,
    pub args: Option<Vec<String>>,
    pub env: Vec<String>,
    pub cwd: Option<String>,
    pub hostname: Option<String>,
    pub resources: ResourceLimits,
    pub namespaces: Vec<NamespaceType>,
    pub mounts: Vec<MountSpec>,
    pub readonly_rootfs: bool,
    pub rootless: bool,
    pub annotations: BTreeMap<String, String>,
}

impl ContainerCreateConfig {
    pub fn default_namespaces() -> Vec<NamespaceType> {
        vec![
            NamespaceType::Pid,
            NamespaceType::Mount,
            NamespaceType::Ipc,
            NamespaceType::Uts,
            NamespaceType::Network,
        ]
    }
}

impl OciSpec {
    pub fn from_image_and_config(
        cfg: &ContainerCreateConfig,
        merged_rootfs: PathBuf,
    ) -> Self {
        let mut env = cfg.image.config.env.clone().unwrap_or_default();
        for item in &cfg.env {
            if let Some((k, _)) = item.split_once('=') {
                env.retain(|existing| existing.split_once('=').map(|(ek, _)| ek) != Some(k));
            }
            env.push(item.clone());
        }
        if !env.iter().any(|e| e.starts_with("PATH=")) {
            env.push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
        }

        let args = resolve_command(
            &cfg.image.config,
            cfg.command.as_deref(),
            cfg.args.as_deref(),
        );

        let cwd = cfg
            .cwd
            .clone()
            .or_else(|| cfg.image.config.working_dir.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".to_string());

        let mut ns_list: Vec<LinuxNamespace> = cfg
            .namespaces
            .iter()
            .copied()
            .map(LinuxNamespace::new)
            .collect();

        let (uid_mappings, gid_mappings) = if cfg.rootless {
            if !ns_list.iter().any(|n| n.ns_type == NamespaceType::User) {
                ns_list.push(LinuxNamespace::new(NamespaceType::User));
            }
            (
                vec![IdMapping {
                    container_id: 0,
                    host_id: 1000,
                    size: 1,
                }],
                vec![IdMapping {
                    container_id: 0,
                    host_id: 1000,
                    size: 1,
                }],
            )
        } else {
            (Vec::new(), Vec::new())
        };

        let hostname = cfg
            .hostname
            .clone()
            .unwrap_or_else(|| cfg.id.chars().take(12).collect());

        Self {
            oci_version: OCI_RUNTIME_VERSION.to_string(),
            hostname,
            process: ProcessSpec {
                terminal: false,
                args,
                env,
                cwd,
                uid: 0,
                gid: 0,
                no_new_privileges: true,
                capabilities: CapabilitiesSpec::default_minimal(),
            },
            root: RootSpec {
                path: merged_rootfs,
                readonly: cfg.readonly_rootfs,
            },
            mounts: cfg.mounts.clone(),
            linux: LinuxSpec {
                namespaces: ns_list,
                uid_mappings,
                gid_mappings,
                resources: cfg.resources.clone(),
                cgroups_path: Some(format!("kestrel.slice/{}", cfg.id)),
            },
            annotations: cfg.annotations.clone(),
        }
    }
}

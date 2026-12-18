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
    #[serde(default)]
    pub terminal: bool,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default = "default_cwd")]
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

fn default_cwd() -> String {
    "/".to_string()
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
    #[serde(default, rename = "type")]
    pub fs_type: String,
    #[serde(default)]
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
    #[serde(default)]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub readonly_paths: Vec<String>,
}

/// Subset of the OCI Runtime Specification (`config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSpec {
    #[serde(default = "default_oci_version")]
    pub oci_version: String,
    #[serde(default)]
    pub hostname: String,
    pub process: ProcessSpec,
    pub root: RootSpec,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub linux: LinuxSpec,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

fn default_oci_version() -> String {
    OCI_RUNTIME_VERSION.to_string()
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
                masked_paths: Vec::new(),
                readonly_paths: Vec::new(),
            },
            annotations: cfg.annotations.clone(),
        }
    }

    /// Parse a standard OCI Runtime Spec (`config.json`) produced by `containerd`, `CRI-O`,
    /// `runc`, or Kestrel itself.
    pub fn from_oci_json(raw: &str) -> Result<Self, crate::RuntimeError> {
        let parsed: RawOciConfig = serde_json::from_str(raw)?;
        let process = convert_raw_process(parsed.process);
        let resources = convert_raw_resources(parsed.linux.resources);
        Ok(Self {
            oci_version: parsed.oci_version,
            hostname: parsed.hostname,
            process,
            root: parsed.root,
            mounts: parsed.mounts,
            linux: LinuxSpec {
                namespaces: parsed.linux.namespaces,
                uid_mappings: parsed.linux.uid_mappings,
                gid_mappings: parsed.linux.gid_mappings,
                resources,
                cgroups_path: parsed.linux.cgroups_path,
                masked_paths: parsed.linux.masked_paths,
                readonly_paths: parsed.linux.readonly_paths,
            },
            annotations: parsed.annotations,
        })
    }

    /// Load `<bundle>/config.json` and resolve relative `root.path` against `bundle`.
    pub fn load_from_bundle(bundle: &std::path::Path) -> Result<Self, crate::RuntimeError> {
        let config_path = bundle.join("config.json");
        let raw = std::fs::read_to_string(&config_path).map_err(|source| crate::RuntimeError::Io {
            path: config_path.display().to_string(),
            source,
        })?;
        let mut spec = Self::from_oci_json(&raw)?;
        if spec.root.path.is_relative() {
            spec.root.path = bundle.join(&spec.root.path);
        }
        Ok(spec)
    }
}

/// Convert OCI `cpu.shares` (2..=262144) to cgroup v2 `cpu.weight` (1..=10000).
pub fn oci_cpu_shares_to_weight(shares: u64) -> u16 {
    if shares <= 2 {
        return 1;
    }
    let clamped = shares.min(262_144);
    let weight = 1 + ((clamped - 2) * 9_999) / 262_142;
    weight.clamp(1, 10_000) as u16
}

/// Load an OCI `process.json` file (used by `runc exec --process <file>`).
pub fn load_process_json(path: &std::path::Path) -> Result<crate::ExecSpec, crate::RuntimeError> {
    let raw = std::fs::read_to_string(path).map_err(|source| crate::RuntimeError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let proc_cfg: RawProcessSpec = serde_json::from_str(&raw)?;
    let (uid, gid) = extract_uid_gid(&proc_cfg);
    Ok(crate::ExecSpec {
        args: proc_cfg.args,
        env: proc_cfg.env,
        cwd: if proc_cfg.cwd.is_empty() {
            None
        } else {
            Some(proc_cfg.cwd)
        },
        uid: Some(uid),
        gid: Some(gid),
        terminal: proc_cfg.terminal,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciConfig {
    #[serde(default = "default_oci_version")]
    oci_version: String,
    #[serde(default)]
    hostname: String,
    process: RawProcessSpec,
    root: RootSpec,
    #[serde(default)]
    mounts: Vec<MountSpec>,
    #[serde(default)]
    linux: RawLinuxSpec,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProcessUser {
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProcessSpec {
    #[serde(default)]
    terminal: bool,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default = "default_cwd")]
    cwd: String,
    #[serde(default)]
    user: Option<RawProcessUser>,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    #[serde(default)]
    no_new_privileges: bool,
    #[serde(default)]
    capabilities: CapabilitiesSpec,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLinuxSpec {
    #[serde(default)]
    namespaces: Vec<LinuxNamespace>,
    #[serde(default)]
    uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    gid_mappings: Vec<IdMapping>,
    #[serde(default)]
    resources: Option<serde_json::Value>,
    #[serde(default)]
    cgroups_path: Option<String>,
    #[serde(default)]
    masked_paths: Vec<String>,
    #[serde(default)]
    readonly_paths: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciResources {
    #[serde(default)]
    cpu: Option<RawOciCpu>,
    #[serde(default)]
    memory: Option<RawOciMemory>,
    #[serde(default)]
    pids: Option<RawOciPids>,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciCpu {
    #[serde(default)]
    shares: Option<u64>,
    #[serde(default)]
    quota: Option<i64>,
    #[serde(default)]
    period: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciMemory {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    swap: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciPids {
    #[serde(default)]
    limit: Option<i64>,
}

fn extract_uid_gid(p: &RawProcessSpec) -> (u32, u32) {
    if let Some(ref u) = p.user {
        (u.uid, u.gid)
    } else {
        (p.uid, p.gid)
    }
}

fn convert_raw_process(raw: RawProcessSpec) -> ProcessSpec {
    let (uid, gid) = extract_uid_gid(&raw);
    ProcessSpec {
        terminal: raw.terminal,
        args: raw.args,
        env: raw.env,
        cwd: if raw.cwd.is_empty() {
            default_cwd()
        } else {
            raw.cwd
        },
        uid,
        gid,
        no_new_privileges: raw.no_new_privileges,
        capabilities: raw.capabilities,
    }
}

fn convert_raw_resources(val: Option<serde_json::Value>) -> ResourceLimits {
    let Some(val) = val else {
        return ResourceLimits::default();
    };

    // Detect Kestrel's snake_case ResourceLimits format vs standard OCI format.
    if let Some(obj) = val.as_object() {
        if obj.contains_key("cpu_quota_us")
            || obj.contains_key("cpu_period_us")
            || obj.contains_key("memory_max_bytes")
            || obj.contains_key("pids_max")
        {
            if let Ok(limits) = serde_json::from_value::<ResourceLimits>(val) {
                return limits;
            }
            return ResourceLimits::default();
        }
    }

    let Ok(oci) = serde_json::from_value::<RawOciResources>(val) else {
        return ResourceLimits::default();
    };

    let mut limits = ResourceLimits::default();
    if let Some(cpu) = oci.cpu {
        if let Some(shares) = cpu.shares {
            if shares > 0 {
                limits.cpu_weight = Some(oci_cpu_shares_to_weight(shares));
            }
        }
        if let Some(quota) = cpu.quota {
            if quota > 0 {
                limits.cpu_quota_us = Some(quota as u64);
            }
        }
        if let Some(period) = cpu.period {
            if period > 0 {
                limits.cpu_period_us = period;
            }
        }
    }
    if let Some(mem) = oci.memory {
        if let Some(limit) = mem.limit {
            if limit > 0 {
                limits.memory_max_bytes = Some(limit as u64);
            }
        }
        if let Some(swap) = mem.swap {
            if swap > 0 {
                limits.memory_swap_max_bytes = Some(swap as u64);
            }
        }
    }
    if let Some(pids) = oci.pids {
        if let Some(limit) = pids.limit {
            if limit > 0 {
                limits.pids_max = Some(limit as u64);
            }
        }
    }
    limits
}

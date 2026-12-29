use kestrel_cgroups::{DeviceAccess, DeviceKind, DeviceRule, IoDeviceLimit, ResourceLimits};
use kestrel_oci::{resolve_command, StoredImageMetadata};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::rootfs_files::{resolve_user, UserIds};
use crate::seccomp::{SeccompConfig, SeccompProfile};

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
    /// The alias is how the OCI specification spells it.
    #[serde(alias = "containerID")]
    pub container_id: u32,
    #[serde(alias = "hostID")]
    pub host_id: u32,
    pub size: u32,
}

/// Linux capability names, indexed by capability number.
pub const CAPABILITY_NAMES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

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

/// Paths under `/proc` and `/sys` hidden from containers that bring no list of their own.
const DEFAULT_MASKED_PATHS: [&str; 11] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/sys/devices/virtual/powercap",
    "/sys/firmware",
];

/// Paths made read-only for containers that bring no list of their own.
const DEFAULT_READONLY_PATHS: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Names of the POSIX resource limits, indexed by their Linux number (except on MIPS and SPARC).
pub const RLIMIT_NAMES: [&str; 16] = [
    "RLIMIT_CPU",
    "RLIMIT_FSIZE",
    "RLIMIT_DATA",
    "RLIMIT_STACK",
    "RLIMIT_CORE",
    "RLIMIT_RSS",
    "RLIMIT_NPROC",
    "RLIMIT_NOFILE",
    "RLIMIT_MEMLOCK",
    "RLIMIT_AS",
    "RLIMIT_LOCKS",
    "RLIMIT_SIGPENDING",
    "RLIMIT_MSGQUEUE",
    "RLIMIT_NICE",
    "RLIMIT_RTPRIO",
    "RLIMIT_RTTIME",
];

/// A resource limit; `u64::MAX` means unlimited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rlimit {
    #[serde(rename = "type")]
    pub kind: String,
    pub soft: u64,
    pub hard: u64,
}

/// Security settings requested for a container. The default leaves everything to the image and
/// the runtime's defaults.
#[derive(Debug, Clone, Default)]
pub struct SecurityConfig {
    /// `user[:group]`, by name or number, instead of the image's `USER`.
    pub user: Option<String>,
    /// Groups in addition to those the image lists for the user.
    pub supplemental_groups: Vec<u32>,
    /// Use only `supplemental_groups`, not the image's.
    pub ignore_image_groups: bool,
    /// Capabilities to add to or drop from the default set, with or without `CAP_`, or `ALL`.
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    /// Replaces the default list when not empty.
    pub masked_paths: Vec<String>,
    /// Replaces the default list when not empty.
    pub readonly_paths: Vec<String>,
    pub rlimits: Vec<Rlimit>,
    pub seccomp: SeccompConfig,
    pub apparmor: AppArmorConfig,
    /// Kernel settings of the container's own namespaces.
    pub sysctls: BTreeMap<String, String>,
    /// OOM killer score adjustment (`-1000..=1000`).
    pub oom_score_adj: Option<i32>,
    /// Let setuid programs and file capabilities work, by running without `no_new_privs`. They give no
    /// more than the capabilities that the container may have.
    pub allow_new_privileges: bool,
}

/// The AppArmor profile that confines a container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AppArmorConfig {
    #[default]
    Unconfined,
    /// `KESTREL_APPARMOR_PROFILE`, or none on hosts without AppArmor.
    RuntimeDefault,
    /// A profile by the name it is loaded under.
    Profile(String),
}

impl CapabilitiesSpec {
    /// The default set changed by `add` and `drop`. `ALL` applies before single names, and
    /// dropping wins over adding.
    fn adjusted(add: &[String], drop: &[String]) -> Result<Self, crate::RuntimeError> {
        let parse = |names: &[String]| -> Result<(bool, Vec<String>), crate::RuntimeError> {
            let mut all = false;
            let mut caps = Vec::new();
            for name in names {
                let upper = name.to_ascii_uppercase();
                let full = if upper.starts_with("CAP_") {
                    upper.clone()
                } else {
                    format!("CAP_{upper}")
                };
                if upper == "ALL" {
                    all = true;
                } else if CAPABILITY_NAMES.contains(&full.as_str()) {
                    caps.push(full);
                } else {
                    return Err(crate::RuntimeError::InvalidConfig(format!(
                        "unknown capability '{name}'"
                    )));
                }
            }
            Ok((all, caps))
        };
        let (add_all, add) = parse(add)?;
        let (drop_all, drop) = parse(drop)?;
        let mut caps = if drop_all {
            Vec::new()
        } else if add_all {
            CAPABILITY_NAMES.map(String::from).to_vec()
        } else {
            Self::default_minimal().bounding
        };
        for cap in add {
            if !caps.contains(&cap) {
                caps.push(cap);
            }
        }
        caps.retain(|cap| !drop.contains(cap));
        Ok(Self {
            bounding: caps.clone(),
            effective: caps.clone(),
            inheritable: Vec::new(),
            permitted: caps,
        })
    }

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
    pub additional_gids: Vec<u32>,
    #[serde(default = "enabled")]
    pub no_new_privileges: bool,
    #[serde(default)]
    pub capabilities: CapabilitiesSpec,
    #[serde(default)]
    pub rlimits: Vec<Rlimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apparmor_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selinux_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_score_adj: Option<i32>,
}

fn enabled() -> bool {
    true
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
    /// Which devices may be used in addition to the usual ones. Of several rules, the last counts.
    #[serde(default)]
    pub device_rules: Vec<DeviceRule>,
    #[serde(default)]
    pub cgroups_path: Option<String>,
    #[serde(default)]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub readonly_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp: Option<SeccompProfile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sysctl: BTreeMap<String, String>,
    /// SELinux label for the files of mounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_label: Option<String>,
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
    /// Security settings in a loaded `config.json` that the simulated runtime does not enforce, but
    /// that container managers also set by themselves. Its containers run without them.
    #[serde(skip)]
    pub ignored_settings: Vec<String>,
    /// Like `ignored_settings`, but only set when someone asked for them. Such containers do not run.
    #[serde(skip)]
    pub refused_settings: Vec<String>,
}

fn default_oci_version() -> String {
    OCI_RUNTIME_VERSION.to_string()
}

/// What a container's first process has besides its logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerStdio {
    /// A terminal of its own instead of separate stdout and stderr.
    pub terminal: bool,
    /// An open stdin, which `ContainerRuntime::attach_container` leads to. Otherwise it is empty.
    pub stdin: bool,
    /// End stdin with the first client that attached to it, unless it is a terminal.
    pub stdin_once: bool,
}

/// The options of the tmpfs at `/dev/shm`, as in containerd and Docker.
pub const SHM_OPTIONS: &str = "mode=1777,size=65536k";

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
    /// Devices of the host to allow. Mounting them is up to `mounts`.
    pub device_rules: Vec<DeviceRule>,
    pub namespaces: Vec<NamespaceType>,
    /// Use the PID namespace of this running container instead of a new one.
    pub pid_namespace_of: Option<String>,
    /// Join the network namespace pinned at this absolute path, for example a pod's, instead of a
    /// new one. Without `Network` in `namespaces`, the container stays in the node's.
    pub network_namespace: Option<PathBuf>,
    /// The same for the IPC namespace. Whoever sets it also mounts the `/dev/shm` that goes with it.
    pub ipc_namespace: Option<PathBuf>,
    pub mounts: Vec<MountSpec>,
    pub readonly_rootfs: bool,
    pub rootless: bool,
    pub annotations: BTreeMap<String, String>,
    pub security: SecurityConfig,
    pub stdio: ContainerStdio,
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
    ) -> Result<Self, crate::RuntimeError> {
        let security = &cfg.security;
        let user = resolve_process_user(cfg, &merged_rootfs)?;
        let capabilities = CapabilitiesSpec::adjusted(&security.cap_add, &security.cap_drop)?;
        for limit in &security.rlimits {
            if !RLIMIT_NAMES.contains(&limit.kind.as_str()) || limit.soft > limit.hard {
                return Err(crate::RuntimeError::InvalidConfig(format!(
                    "resource limit {} {}:{}",
                    limit.kind, limit.soft, limit.hard
                )));
            }
        }
        let seccomp = match security.seccomp {
            SeccompConfig::Unconfined => None,
            SeccompConfig::RuntimeDefault => {
                Some(SeccompProfile::runtime_default(&capabilities.bounding))
            }
            SeccompConfig::Profile(ref profile) => Some(profile.clone()),
        };
        let apparmor_profile = match security.apparmor {
            AppArmorConfig::Unconfined => None,
            AppArmorConfig::RuntimeDefault => Some(KESTREL_APPARMOR_PROFILE.to_string()),
            AppArmorConfig::Profile(ref name) => Some(name.clone()),
        };
        check_sysctls(&security.sysctls, &cfg.namespaces)?;
        let paths_or = |paths: &[String], default: &[&str]| -> Vec<String> {
            if paths.is_empty() {
                default.iter().copied().map(String::from).collect()
            } else {
                paths.to_vec()
            }
        };

        let mut env = cfg.image.config.env.clone().unwrap_or_default();
        for item in &cfg.env {
            if let Some((k, _)) = item.split_once('=') {
                env.retain(|existing| existing.split_once('=').map(|(ek, _)| ek) != Some(k));
            }
            env.push(item.clone());
        }
        if !env.iter().any(|e| e.starts_with("PATH=")) {
            env.push(
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            );
        }
        if cfg.stdio.terminal && !env.iter().any(|e| e.starts_with("TERM=")) {
            env.push("TERM=xterm".to_string());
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
        for (ns_type, path) in [
            (NamespaceType::Network, &cfg.network_namespace),
            (NamespaceType::Ipc, &cfg.ipc_namespace),
        ] {
            let Some(path) = path else {
                continue;
            };
            // The simulated runtime also gets paths of Windows here.
            let path = path
                .to_str()
                .filter(|p| p.starts_with('/') || path.is_absolute())
                .ok_or_else(|| {
                    crate::RuntimeError::InvalidConfig(format!(
                        "invalid namespace path '{}'",
                        path.display()
                    ))
                })?;
            for ns in ns_list.iter_mut().filter(|ns| ns.ns_type == ns_type) {
                ns.path = Some(path.to_string());
            }
        }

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

        Ok(Self {
            oci_version: OCI_RUNTIME_VERSION.to_string(),
            hostname,
            process: ProcessSpec {
                terminal: cfg.stdio.terminal,
                args,
                env,
                cwd,
                uid: user.uid,
                gid: user.gid,
                additional_gids: user.groups,
                no_new_privileges: !security.allow_new_privileges,
                capabilities,
                rlimits: security.rlimits.clone(),
                apparmor_profile,
                selinux_label: None,
                oom_score_adj: security.oom_score_adj,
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
                device_rules: cfg.device_rules.clone(),
                cgroups_path: Some(
                    match cfg
                        .annotations
                        .get("io.kubernetes.cri.cgroup-parent")
                        .map(|s| s.trim().trim_matches('/'))
                        .filter(|s| !s.is_empty())
                    {
                        Some(parent) => format!("{parent}/{}", cfg.id),
                        None => format!("kestrel.slice/{}", cfg.id),
                    },
                ),
                masked_paths: paths_or(&security.masked_paths, &DEFAULT_MASKED_PATHS),
                readonly_paths: paths_or(&security.readonly_paths, &DEFAULT_READONLY_PATHS),
                seccomp,
                sysctl: security.sysctls.clone(),
                mount_label: None,
            },
            annotations: cfg.annotations.clone(),
            ignored_settings: Vec::new(),
            refused_settings: Vec::new(),
        })
    }

    /// Parse a standard OCI Runtime Spec (`config.json`) produced by `containerd`, `CRI-O`,
    /// `runc`, or Kestrel itself.
    pub fn from_oci_json(raw: &str) -> Result<Self, crate::RuntimeError> {
        Self::from_oci_json_with(raw, false)
    }

    fn from_oci_json_with(
        raw: &str,
        allow_privilege_escalation: bool,
    ) -> Result<Self, crate::RuntimeError> {
        let parsed: RawOciConfig = serde_json::from_str(raw)?;
        let process = convert_raw_process(parsed.process, allow_privilege_escalation);
        let mut device_rules = convert_raw_device_rules(parsed.linux.resources.as_ref())?;
        device_rules.extend(parsed.linux.device_rules);
        let resources = parsed.linux.resources.map(parse_oci_resources);
        let resources = resources.transpose()?.unwrap_or_default();
        let (ignored_settings, refused_settings) = unsupported_settings(raw)?;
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
                device_rules,
                cgroups_path: parsed.linux.cgroups_path,
                masked_paths: parsed.linux.masked_paths,
                readonly_paths: parsed.linux.readonly_paths,
                seccomp: parsed.linux.seccomp,
                sysctl: parsed.linux.sysctl.unwrap_or_default(),
                mount_label: parsed.linux.mount_label,
            },
            annotations: parsed.annotations,
            ignored_settings,
            refused_settings,
        })
    }

    /// For a runtime that enforces nothing: fail if `config.json` asks for a security setting, and
    /// warn about those that may only be a container manager's defaults.
    pub(crate) fn check_security_settings(&self, id: &str) -> Result<(), crate::RuntimeError> {
        if !self.refused_settings.is_empty() {
            return Err(crate::RuntimeError::InvalidConfig(format!(
                "the simulated runtime does not enforce these requested security settings: {}",
                self.refused_settings.join(", ")
            )));
        }
        if !self.ignored_settings.is_empty() {
            tracing::warn!(
                container = %id,
                "running WITHOUT these requested security settings, which the simulated runtime does not enforce: {}",
                self.ignored_settings.join(", ")
            );
        }
        Ok(())
    }

    /// Use the PID namespace of process `pid` instead of a new one or the node's.
    pub(crate) fn join_pid_namespace(&mut self, pid: u32) {
        let namespaces = &mut self.linux.namespaces;
        namespaces.retain(|ns| ns.ns_type != NamespaceType::Pid);
        namespaces.push(LinuxNamespace {
            ns_type: NamespaceType::Pid,
            path: Some(format!("/proc/{pid}/ns/pid")),
        });
    }

    /// Load `<bundle>/config.json` and resolve relative `root.path` against `bundle`.
    pub fn load_from_bundle(bundle: &std::path::Path) -> Result<Self, crate::RuntimeError> {
        Self::load_from_bundle_with(bundle, false)
    }

    /// As `load_from_bundle`. With `allow_privilege_escalation`, `noNewPrivileges` is off if it is
    /// missing, instead of on.
    pub fn load_from_bundle_with(
        bundle: &std::path::Path,
        allow_privilege_escalation: bool,
    ) -> Result<Self, crate::RuntimeError> {
        let config_path = bundle.join("config.json");
        let raw =
            std::fs::read_to_string(&config_path).map_err(|source| crate::RuntimeError::Io {
                path: config_path.display().to_string(),
                source,
            })?;
        let mut spec = Self::from_oci_json_with(&raw, allow_privilege_escalation)?;
        if spec.root.path.is_relative() {
            spec.root.path = bundle.join(&spec.root.path);
        }
        Ok(spec)
    }
}

/// The identity of the container's process: the requested user, or else the image's `USER`.
fn resolve_process_user(
    cfg: &ContainerCreateConfig,
    rootfs: &Path,
) -> Result<UserIds, crate::RuntimeError> {
    let security = &cfg.security;
    let image_user = cfg.image.config.user.as_deref().filter(|u| !u.is_empty());
    let mut ids = match security.user.as_deref().or(image_user) {
        Some(user) => resolve_user(rootfs, user)?,
        None => UserIds::default(),
    };
    if security.ignore_image_groups {
        ids.groups.clear();
    }
    for gid in &security.supplemental_groups {
        if !ids.groups.contains(gid) {
            ids.groups.push(*gid);
        }
    }

    // A rootless container maps only ID 0, to the user running it.
    if cfg.rootless && ids != UserIds::default() {
        if security.user.is_some() || !security.supplemental_groups.is_empty() {
            return Err(crate::RuntimeError::InvalidConfig(
                "a rootless container can only run as user and group 0".to_string(),
            ));
        }
        tracing::warn!(
            container = %cfg.id,
            "rootless container runs as its user 0 instead of the image's user {}",
            image_user.unwrap_or_default()
        );
        ids = UserIds::default();
    }
    Ok(ids)
}

/// AppArmor profiles that containerd, Docker, CRI-O and Podman give every container on hosts with
/// AppArmor. Podman's ends in its version.
const DEFAULT_APPARMOR_PROFILES: [&str; 5] = [
    KESTREL_APPARMOR_PROFILE,
    "cri-containerd.apparmor.d",
    "docker-default",
    "crio-default",
    "containers-default-",
];

/// The profile in `deploy/apparmor-kestrel-default`, for containers that ask for the default.
pub const KESTREL_APPARMOR_PROFILE: &str = "kestrel-default";

/// Whether container managers use this profile without being asked.
pub(crate) fn is_default_apparmor_profile(profile: &str) -> bool {
    DEFAULT_APPARMOR_PROFILES
        .iter()
        .any(|name| profile == *name || (name.ends_with('-') && profile.starts_with(name)))
}

/// Sysctls that containerd and Docker set by themselves to loosen restrictions.
const DEFAULT_SYSCTLS: [(&str, &str); 2] = [
    ("net.ipv4.ip_unprivileged_port_start", "0"),
    ("net.ipv4.ping_group_range", "0 2147483647"),
];

/// Whether container managers set this without being asked.
pub(crate) fn is_default_sysctl(name: &str, value: &str) -> bool {
    DEFAULT_SYSCTLS.contains(&(name, value))
}

/// Split the name of a sysctl. As in `sysctl.d`, the first separator, `.` or `/`, separates, and
/// the other one stands for a `.` inside a part: `net.ipv4.conf.eth0/1.forwarding`.
fn sysctl_parts(name: &str) -> Result<Vec<String>, crate::RuntimeError> {
    let separator = name.chars().find(|c| matches!(c, '.' | '/')).unwrap_or('.');
    let parts: Vec<String> = name
        .split(separator)
        .map(|part| {
            if separator == '.' {
                part.replace('/', ".")
            } else {
                part.to_string()
            }
        })
        .collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty() || p == "." || p == "..") {
        return Err(crate::RuntimeError::InvalidConfig(format!(
            "invalid sysctl name '{name}'"
        )));
    }
    Ok(parts)
}

/// The file that holds a sysctl.
#[cfg(target_os = "linux")]
pub(crate) fn sysctl_path(name: &str) -> Result<PathBuf, crate::RuntimeError> {
    let mut path = PathBuf::from("/proc/sys");
    path.extend(sysctl_parts(name)?);
    Ok(path)
}

/// Fail unless every one of `sysctls` belongs to one of the container's `own` namespaces. All
/// others would change the whole node.
pub fn check_sysctls<'a>(
    sysctls: impl IntoIterator<Item = (&'a String, &'a String)>,
    own: &[NamespaceType],
) -> Result<(), crate::RuntimeError> {
    const IPC: [&str; 8] = [
        "msgmax",
        "msgmnb",
        "msgmni",
        "sem",
        "shmall",
        "shmmax",
        "shmmni",
        "shm_rmid_forced",
    ];
    for (name, _) in sysctls {
        let parts = sysctl_parts(name)?;
        let namespace = match (parts[0].as_str(), parts[1].as_str(), parts.len()) {
            ("net", ..) => NamespaceType::Network,
            ("fs", "mqueue", 3) => NamespaceType::Ipc,
            ("kernel", setting, 2) if IPC.contains(&setting) => NamespaceType::Ipc,
            ("kernel", "domainname", 2) => NamespaceType::Uts,
            _ => {
                return Err(crate::RuntimeError::InvalidConfig(format!(
                    "sysctl '{name}' cannot be set for one container"
                )));
            }
        };
        if !own.contains(&namespace) {
            return Err(crate::RuntimeError::InvalidConfig(format!(
                "sysctl '{name}' needs a {namespace:?} namespace of the container's own"
            )));
        }
    }
    Ok(())
}

/// Name the security settings in `config.json` that the simulated runtime does not enforce: first those to warn about,
/// then those to refuse because no container manager sets them unasked.
fn unsupported_settings(raw: &str) -> Result<(Vec<String>, Vec<String>), crate::RuntimeError> {
    let config: serde_json::Value = serde_json::from_str(raw)?;
    // containerd puts a seccomp profile on every pod's pause container, and SELinux labels on all
    // containers where SELinux is enabled, so neither shows what the workload asked for.
    let mut ignored = vec![
        "/linux/seccomp",
        "/linux/mountLabel",
        "/process/selinuxLabel",
        "/process/capabilities/ambient",
    ];
    let is_set = |value: &serde_json::Value| match value {
        serde_json::Value::Null => false,
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
        _ => true,
    };
    ignored.retain(|pointer| config.pointer(pointer).is_some_and(is_set));
    let mut ignored: Vec<String> = ignored
        .into_iter()
        .map(|pointer| pointer[1..].replace('/', "."))
        .collect();
    let mut refused = Vec::new();

    let profile = config
        .pointer("/process/apparmorProfile")
        .and_then(|p| p.as_str());
    if let Some(profile) = profile.filter(|p| !p.is_empty() && *p != "unconfined") {
        let is_default = is_default_apparmor_profile(profile);
        let list = if is_default {
            &mut ignored
        } else {
            &mut refused
        };
        list.push("process.apparmorProfile".to_string());
    }
    for (name, value) in config
        .pointer("/linux/sysctl")
        .and_then(|s| s.as_object())
        .into_iter()
        .flatten()
    {
        let is_default = value.as_str().is_some_and(|v| is_default_sysctl(name, v));
        let list = if is_default {
            &mut ignored
        } else {
            &mut refused
        };
        list.push(format!("linux.sysctl.{name}"));
    }
    Ok((ignored, refused))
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
        clean_env: true,
        cwd: if proc_cfg.cwd.is_empty() {
            None
        } else {
            Some(proc_cfg.cwd)
        },
        uid: Some(uid),
        gid: Some(gid),
        additional_gids: proc_cfg.user.map(|u| u.additional_gids),
        apparmor_profile: proc_cfg.apparmor_profile.filter(|p| !p.is_empty()),
        selinux_label: proc_cfg.selinux_label.filter(|l| !l.is_empty()),
        capabilities: proc_cfg.capabilities.map(|c| c.bounding),
        no_new_privileges: proc_cfg.no_new_privileges == Some(true),
        terminal: proc_cfg.terminal,
        timeout: None,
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
    #[serde(default)]
    additional_gids: Vec<u32>,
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
    additional_gids: Vec<u32>,
    #[serde(default)]
    no_new_privileges: Option<bool>,
    #[serde(default)]
    capabilities: Option<CapabilitiesSpec>,
    #[serde(default)]
    rlimits: Vec<Rlimit>,
    #[serde(default)]
    apparmor_profile: Option<String>,
    #[serde(default)]
    oom_score_adj: Option<i32>,
    #[serde(default)]
    selinux_label: Option<String>,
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
    /// Where Kestrel itself writes them.
    #[serde(default)]
    device_rules: Vec<DeviceRule>,
    #[serde(default)]
    cgroups_path: Option<String>,
    #[serde(default)]
    masked_paths: Vec<String>,
    #[serde(default)]
    readonly_paths: Vec<String>,
    #[serde(default)]
    seccomp: Option<SeccompProfile>,
    #[serde(default)]
    sysctl: Option<BTreeMap<String, String>>,
    #[serde(default)]
    mount_label: Option<String>,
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
    #[serde(default)]
    hugepage_limits: Option<Vec<RawOciHugepageLimit>>,
    #[serde(default, rename = "blockIO")]
    block_io: Option<RawOciBlockIo>,
    #[serde(default)]
    unified: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciHugepageLimit {
    page_size: String,
    limit: u64,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciBlockIo {
    #[serde(default)]
    weight: Option<u16>,
    #[serde(default, rename = "weightDevice")]
    weight_device: Option<Vec<serde_json::Value>>,
    #[serde(default, rename = "throttleReadBpsDevice")]
    throttle_read_bps_device: Option<Vec<RawOciThrottle>>,
    #[serde(default, rename = "throttleWriteBpsDevice")]
    throttle_write_bps_device: Option<Vec<RawOciThrottle>>,
    #[serde(default, rename = "throttleReadIOPSDevice")]
    throttle_read_iops_device: Option<Vec<RawOciThrottle>>,
    #[serde(default, rename = "throttleWriteIOPSDevice")]
    throttle_write_iops_device: Option<Vec<RawOciThrottle>>,
}

#[derive(Debug, Deserialize)]
struct RawOciThrottle {
    major: u32,
    minor: u32,
    rate: u64,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciCpu {
    #[serde(default)]
    shares: Option<u64>,
    #[serde(default)]
    quota: Option<i64>,
    #[serde(default)]
    period: Option<u64>,
    #[serde(default)]
    cpus: Option<String>,
    #[serde(default)]
    mems: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciMemory {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    swap: Option<i64>,
    #[serde(default)]
    reservation: Option<i64>,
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

fn convert_raw_process(raw: RawProcessSpec, allow_privilege_escalation: bool) -> ProcessSpec {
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
        additional_gids: raw.user.map_or(raw.additional_gids, |u| u.additional_gids),
        // Container managers leave out `false`, so that only says that nobody asked.
        no_new_privileges: raw.no_new_privileges.unwrap_or(!allow_privilege_escalation),
        capabilities: raw.capabilities.unwrap_or_default(),
        rlimits: raw.rlimits,
        apparmor_profile: raw.apparmor_profile,
        selinux_label: raw.selinux_label,
        oom_score_adj: raw.oom_score_adj,
    }
}

#[derive(Debug, Deserialize)]
struct RawDeviceRule {
    allow: bool,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    major: Option<i64>,
    #[serde(default)]
    minor: Option<i64>,
    #[serde(default)]
    access: Option<String>,
}

/// Read `linux.resources.devices`.
fn convert_raw_device_rules(
    resources: Option<&serde_json::Value>,
) -> Result<Vec<DeviceRule>, crate::RuntimeError> {
    let devices = resources
        .and_then(|r| r.get("devices"))
        .filter(|d| !d.is_null());
    let Some(devices) = devices else {
        return Ok(Vec::new());
    };
    let convert = |raw: RawDeviceRule| {
        let invalid = || crate::RuntimeError::InvalidConfig(format!("device rule {raw:?}"));
        // As in cgroup v1, -1 stands for any number.
        let number = |number: Option<i64>| match number {
            None | Some(-1) => Ok(None),
            Some(number) => u32::try_from(number).map(Some).map_err(|_| invalid()),
        };
        let kind = match raw.kind.as_deref() {
            None | Some("" | "a") => None,
            Some("b") => Some(DeviceKind::Block),
            Some("c" | "u") => Some(DeviceKind::Char),
            Some(_) => return Err(invalid()),
        };
        let access = match raw.access.as_deref() {
            None | Some("") => DeviceAccess::ALL,
            Some(letters) => DeviceAccess::parse(letters).ok_or_else(invalid)?,
        };
        Ok(DeviceRule {
            allow: raw.allow,
            kind,
            major: number(raw.major)?,
            minor: number(raw.minor)?,
            access,
        })
    };
    let raw: Vec<RawDeviceRule> = serde_json::from_value(devices.clone())?;
    raw.into_iter().map(convert).collect()
}

/// Read `linux.resources` of `config.json`, or the same object as `runc update` takes it. Devices are
/// left to `convert_raw_device_rules`.
pub fn parse_oci_resources(val: serde_json::Value) -> Result<ResourceLimits, crate::RuntimeError> {
    // Detect Kestrel's snake_case ResourceLimits format vs standard OCI format.
    if let Some(obj) = val.as_object() {
        if obj.contains_key("cpu_quota_us")
            || obj.contains_key("cpu_period_us")
            || obj.contains_key("memory_max_bytes")
            || obj.contains_key("pids_max")
        {
            return Ok(serde_json::from_value(val)?);
        }
    }
    let oci: RawOciResources = serde_json::from_value(val)?;

    // 0 stands for a value that is not set.
    let limit = |raw: Option<i64>| match raw {
        None | Some(0) => None,
        Some(raw) => Some(u64::try_from(raw).unwrap_or(u64::MAX)),
    };
    let list = |raw: Option<String>| {
        raw.map(|list| list.trim().to_string())
            .filter(|list| !list.is_empty())
    };
    let mut limits = ResourceLimits::default();
    if let Some(cpu) = oci.cpu {
        limits.cpu_weight = cpu
            .shares
            .filter(|shares| *shares > 0)
            .map(oci_cpu_shares_to_weight);
        limits.cpu_quota_us = limit(cpu.quota);
        if let Some(period) = cpu.period.filter(|period| *period > 0) {
            limits.cpu_period_us = period;
        }
        limits.cpuset_cpus = list(cpu.cpus);
        limits.cpuset_mems = list(cpu.mems);
    }
    limits.unified = oci.unified.unwrap_or_default();
    if let Some(mem) = oci.memory {
        limits.memory_max_bytes = limit(mem.limit);
        limits.memory_swap_max_bytes =
            kestrel_cgroups::swap_max_from_total(mem.swap.unwrap_or(0), mem.limit.unwrap_or(0))?;
        // Memory that is protected when the host runs short. `memory.high` would slow the container down.
        if let Some(reservation) = limit(mem.reservation) {
            let value = match reservation {
                u64::MAX => "max".to_string(),
                bytes => bytes.to_string(),
            };
            let name = "memory.low".to_string();
            limits.unified.entry(name).or_insert(value);
        }
    }
    limits.pids_max = limit(oci.pids.and_then(|pids| pids.limit));
    for page in oci.hugepage_limits.unwrap_or_default() {
        limits.hugepage_limits.insert(page.page_size, page.limit);
    }
    if let Some(io) = oci.block_io {
        limits.io_weight = io.weight.filter(|weight| *weight > 0);
        limits.io_limits = convert_raw_throttles(&io);
        if io.weight_device.is_some_and(|devices| !devices.is_empty()) {
            tracing::warn!("ignoring the block I/O weights for single devices");
        }
    }
    Ok(limits)
}

/// OCI has a list for each kind of limit, and cgroup v2 a line for each device.
fn convert_raw_throttles(io: &RawOciBlockIo) -> Vec<IoDeviceLimit> {
    type Limit = fn(&mut IoDeviceLimit) -> &mut Option<u64>;
    let kinds: [(&Option<Vec<RawOciThrottle>>, Limit); 4] = [
        (&io.throttle_read_bps_device, |limit| &mut limit.rbps),
        (&io.throttle_write_bps_device, |limit| &mut limit.wbps),
        (&io.throttle_read_iops_device, |limit| &mut limit.riops),
        (&io.throttle_write_iops_device, |limit| &mut limit.wiops),
    ];
    let mut devices = BTreeMap::new();
    for (list, limit) in kinds {
        for throttle in list.iter().flatten() {
            let (major, minor) = (throttle.major, throttle.minor);
            let device = devices
                .entry((major, minor))
                .or_insert_with(|| IoDeviceLimit {
                    major,
                    minor,
                    rbps: None,
                    wbps: None,
                    riops: None,
                    wiops: None,
                });
            // As in cgroup v1, 0 stands for no limit. The kernel refuses it in cgroup v2.
            let rate = Some(throttle.rate).filter(|rate| *rate > 0);
            *limit(device) = rate.or(Some(u64::MAX));
        }
    }
    devices.into_values().collect()
}

/// What to mount for the mounts of type `cgroup`, which stands for cgroup v1 in the kernel but for any
/// version in `config.json`.
///
/// A container with a cgroup namespace gets a file system of its own, which starts at its cgroup. For
/// others, that would change the options of the host's, so they get the host's directory.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn cgroup_v2_mounts(spec: &OciSpec) -> Vec<MountSpec> {
    let namespaces = &spec.linux.namespaces;
    let has_namespace = namespaces
        .iter()
        .any(|n| n.ns_type == NamespaceType::Cgroup);
    let translate = |mount: &MountSpec| {
        let mut mount = mount.clone();
        let is_bind = mount.options.iter().any(|o| o == "bind" || o == "rbind");
        if mount.fs_type != "cgroup" || is_bind {
            return mount;
        }
        if has_namespace {
            mount.fs_type = "cgroup2".to_string();
        } else {
            mount.fs_type = "bind".to_string();
            mount.source = "/sys/fs/cgroup".to_string();
            mount.options.push("rbind".to_string());
        }
        mount
    };
    spec.mounts.iter().map(translate).collect()
}

#[cfg(test)]
mod tests {
    use super::{cgroup_v2_mounts, OciSpec};

    #[test]
    fn cgroup_mounts_are_those_of_version_2() -> Result<(), crate::RuntimeError> {
        for (namespace, want) in [
            ("cgroup", ("cgroup2", "cgroup", &["nosuid", "ro"][..])),
            (
                "pid",
                ("bind", "/sys/fs/cgroup", &["nosuid", "ro", "rbind"][..]),
            ),
        ] {
            let spec = OciSpec::from_oci_json(&format!(
                r#"{{ "ociVersion": "1.0.2",
                     "process": {{ "args": ["/bin/sh"] }},
                     "root": {{ "path": "/r" }},
                     "mounts": [
                         {{ "destination": "/proc", "type": "proc", "source": "proc" }},
                         {{ "destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup",
                            "options": ["nosuid", "ro"] }},
                         {{ "destination": "/v", "type": "cgroup", "source": "/x",
                            "options": ["rbind"] }}
                     ],
                     "linux": {{ "namespaces": [{{ "type": "{namespace}" }}] }} }}"#
            ))?;
            let mounts = cgroup_v2_mounts(&spec);
            assert_eq!([&mounts[0], &mounts[2]], [&spec.mounts[0], &spec.mounts[2]]);
            let mount = &mounts[1];
            assert_eq!(
                (mount.fs_type.as_str(), mount.source.as_str()),
                (want.0, want.1)
            );
            assert_eq!(mount.options, want.2);
            assert_eq!(mount.destination, "/sys/fs/cgroup");
        }
        Ok(())
    }
}

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::quantity::{
    cpu_millis_to_quota, parse_cpu_millis, parse_memory_bytes, DEFAULT_CPU_PERIOD_US,
};
use crate::stats::CgroupStats;
use crate::CgroupError;

/// Per-device cgroup v2 `io.max` limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoDeviceLimit {
    pub major: u32,
    pub minor: u32,
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

impl IoDeviceLimit {
    pub fn to_cgroup_line(&self) -> Option<String> {
        let mut parts = Vec::new();
        for (name, limit) in [
            ("rbps", self.rbps),
            ("wbps", self.wbps),
            ("riops", self.riops),
            ("wiops", self.wiops),
        ] {
            if let Some(limit) = limit {
                parts.push(format!("{name}={}", limit_value(limit)));
            }
        }
        if parts.is_empty() {
            return None;
        }
        Some(format!("{}:{} {}", self.major, self.minor, parts.join(" ")))
    }
}

/// Resource limits mapped onto cgroup v2 interface files. `None` leaves a setting as it is, and
/// `u64::MAX` as a limit removes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub cpu_quota_us: Option<u64>,
    pub cpu_period_us: u64,
    pub cpu_weight: Option<u16>,
    pub memory_max_bytes: Option<u64>,
    pub memory_high_bytes: Option<u64>,
    /// Swap alone. OCI and CRI count memory in as well, see `swap_max_from_total`.
    pub memory_swap_max_bytes: Option<u64>,
    pub pids_max: Option<u64>,
    #[serde(default)]
    pub io_limits: Vec<IoDeviceLimit>,
    /// From 10 to 1000, as in cgroup v1 and OCI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_weight: Option<u16>,
    /// Lists such as `0-3,7`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset_cpus: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset_mems: Option<String>,
    /// Bytes by page size, such as `2MB`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hugepage_limits: BTreeMap<String, u64>,
    /// Values by cgroup v2 file, such as `memory.high`. They take precedence over all others.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unified: BTreeMap<String, String>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_quota_us: None,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            cpu_weight: None,
            memory_max_bytes: None,
            memory_high_bytes: None,
            memory_swap_max_bytes: None,
            pids_max: None,
            io_limits: Vec::new(),
            io_weight: None,
            cpuset_cpus: None,
            cpuset_mems: None,
            hugepage_limits: BTreeMap::new(),
            unified: BTreeMap::new(),
        }
    }
}

impl ResourceLimits {
    /// Construct `ResourceLimits` from Kubernetes-style quantity strings.
    pub fn from_k8s_spec(
        cpu: Option<&str>,
        memory: Option<&str>,
        pids_max: Option<u64>,
    ) -> Result<Self, CgroupError> {
        let mut limits = Self {
            pids_max,
            ..Self::default()
        };
        if let Some(cpu_str) = cpu {
            let millis = parse_cpu_millis(cpu_str)?;
            let (quota, period) = cpu_millis_to_quota(millis, DEFAULT_CPU_PERIOD_US)?;
            limits.cpu_quota_us = Some(quota);
            limits.cpu_period_us = period;
        }
        if let Some(mem_str) = memory {
            limits.memory_max_bytes = Some(parse_memory_bytes(mem_str)?);
        }
        Ok(limits)
    }

    pub fn validate(&self) -> Result<(), CgroupError> {
        if self.cpu_period_us == 0 {
            return Err(CgroupError::InvalidCpuPeriod(self.cpu_period_us));
        }
        if let Some(weight) = self.cpu_weight {
            if !(1..=10_000).contains(&weight) {
                return Err(CgroupError::InvalidCpuWeight(weight));
            }
        }
        let invalid = |name: &str, value: &str| {
            Err(CgroupError::InvalidSetting(
                name.to_string(),
                format!("{value:?}"),
            ))
        };
        if let Some(weight) = self.io_weight {
            if !(10..=1000).contains(&weight) {
                return invalid("block I/O weight", &weight.to_string());
            }
        }
        for (name, list) in [
            ("cpuset.cpus", &self.cpuset_cpus),
            ("cpuset.mems", &self.cpuset_mems),
        ] {
            let is_list = |list: &str| {
                list.chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-'))
            };
            match list {
                Some(list) if list.is_empty() || !is_list(list) => return invalid(name, list),
                _ => {}
            }
        }
        for size in self.hugepage_limits.keys() {
            let number = ["KB", "MB", "GB"]
                .iter()
                .find_map(|unit| size.strip_suffix(unit));
            if !number.is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())) {
                return invalid("huge page size", size);
            }
        }
        for name in self.unified.keys() {
            // These are names of files.
            let is_allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
            let is_file = name
                .split_once('.')
                .is_some_and(|(controller, _)| !controller.is_empty());
            if !is_file || !name.chars().all(is_allowed) {
                return invalid("unified", name);
            }
        }
        Ok(())
    }
}

/// The limit for swap alone from one for memory and swap together, as OCI and CRI have it. The rules
/// are those of runc: -1 stands for no limit and 0 for a value that is not set.
pub fn swap_max_from_total(total: i64, memory: i64) -> Result<Option<u64>, CgroupError> {
    let invalid = |reason: &str| {
        Err(CgroupError::InvalidSetting(
            format!("memory and swap limit {total}"),
            reason.to_string(),
        ))
    };
    match (total, memory) {
        (-1, _) | (0, -1) => Ok(Some(u64::MAX)),
        (0, _) => Ok(None),
        (_, 0 | -1) => invalid("it needs a memory limit"),
        _ if memory < 0 || total < memory => invalid("it is lower than the memory limit"),
        _ => Ok(Some(total.abs_diff(memory))),
    }
}

/// Manages cgroup v2 hierarchies for containers.
#[derive(Debug, Clone)]
pub struct CgroupManager {
    cgroup_root: PathBuf,
    parent_slice: String,
}

impl Default for CgroupManager {
    fn default() -> Self {
        Self {
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            parent_slice: "kestrel.slice".to_string(),
        }
    }
}

impl CgroupManager {
    pub fn with_root(root: impl Into<PathBuf>, slice: impl Into<String>) -> Self {
        Self {
            cgroup_root: root.into(),
            parent_slice: slice.into(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.cgroup_root
    }

    pub fn slice_path(&self) -> PathBuf {
        self.cgroup_root.join(&self.parent_slice)
    }

    pub fn validate_container_id(container_id: &str) -> Result<(), CgroupError> {
        if container_id.is_empty()
            || !container_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            || container_id == "."
            || container_id == ".."
        {
            return Err(CgroupError::InvalidContainerId(container_id.to_string()));
        }
        Ok(())
    }

    pub fn container_path(&self, container_id: &str) -> Result<PathBuf, CgroupError> {
        Self::validate_container_id(container_id)?;
        Ok(self.slice_path().join(container_id))
    }

    /// The cgroup of a container in the one that kubelet has made for its pod. With kubelet's cgroup
    /// driver `systemd`, `parent` is or ends in the name of a slice, which says where that is.
    /// Without a parent, this is `container_path`.
    pub fn container_path_in(
        &self,
        parent: &str,
        container_id: &str,
    ) -> Result<PathBuf, CgroupError> {
        let default = self.container_path(container_id)?;
        let parent = parent.trim().trim_matches('/');
        let last = parent.rsplit('/').next().unwrap_or_default();
        if parent.is_empty() {
            Ok(default)
        } else if !last.ends_with(".slice") {
            self.resolve_oci_cgroup_path(&format!("{parent}/{container_id}"), false, container_id)
        } else if last.contains(':') {
            Err(CgroupError::InvalidCgroupPath(parent.to_string()))
        } else {
            self.resolve_oci_cgroup_path(&format!("{last}:cri:{container_id}"), true, container_id)
        }
    }

    /// Enable the intersection of `desired` controllers and available controllers in `dir`.
    pub fn enable_subtree_controllers(
        &self,
        dir: &Path,
        desired: &[&str],
    ) -> Result<Vec<String>, CgroupError> {
        let controllers_path = dir.join("cgroup.controllers");
        let available: Vec<String> = if controllers_path.exists() {
            read_string(&controllers_path)?
                .split_whitespace()
                .map(ToOwned::to_owned)
                .collect()
        } else {
            // In simulated/non-kernel cgroup directories, enable all desired controllers.
            desired.iter().map(|s| (*s).to_string()).collect()
        };

        let mut enabled = Vec::new();
        for ctrl in desired {
            if available.iter().any(|a| a == ctrl) {
                enabled.push((*ctrl).to_string());
            }
        }

        if !enabled.is_empty() {
            let content = enabled
                .iter()
                .map(|c| format!("+{c}"))
                .collect::<Vec<_>>()
                .join(" ");
            write_string(&dir.join("cgroup.subtree_control"), &format!("{content}\n"))?;
        }

        Ok(enabled)
    }

    /// Resolve an OCI `linux.cgroupsPath` (cgroupfs or systemd `slice:prefix:name`) under `cgroup_root`.
    pub fn resolve_oci_cgroup_path(
        &self,
        cgroups_path: &str,
        systemd_cgroup: bool,
        fallback_id: &str,
    ) -> Result<PathBuf, CgroupError> {
        let trimmed = cgroups_path.trim();
        if trimmed.is_empty() {
            return self.container_path(fallback_id);
        }
        if trimmed.contains('\0') {
            return Err(CgroupError::InvalidCgroupPath(cgroups_path.to_string()));
        }

        if systemd_cgroup {
            let parts: Vec<&str> = trimmed.split(':').collect();
            if parts.len() == 3 {
                let (slice, prefix, name) = (parts[0], parts[1], parts[2]);
                if slice.is_empty()
                    || prefix.is_empty()
                    || name.is_empty()
                    || slice.contains('/')
                    || prefix.contains('/')
                    || name.contains('/')
                    || slice.contains("..")
                    || prefix.contains("..")
                    || name.contains("..")
                {
                    return Err(CgroupError::InvalidCgroupPath(cgroups_path.to_string()));
                }

                let mut resolved = self.cgroup_root.clone();
                if let Some(stem) = slice.strip_suffix(".slice") {
                    if stem.is_empty() {
                        return Err(CgroupError::InvalidCgroupPath(cgroups_path.to_string()));
                    }
                    let mut prefix_acc = String::new();
                    for seg in stem.split('-') {
                        if seg.is_empty() {
                            return Err(CgroupError::InvalidCgroupPath(cgroups_path.to_string()));
                        }
                        if !prefix_acc.is_empty() {
                            prefix_acc.push('-');
                        }
                        prefix_acc.push_str(seg);
                        resolved.push(format!("{prefix_acc}.slice"));
                    }
                } else {
                    resolved.push(slice);
                }

                resolved.push(format!("{prefix}-{name}.scope"));
                return Ok(resolved);
            }
        }

        let rel = trimmed.trim_start_matches('/');
        if rel.is_empty() {
            return Err(CgroupError::InvalidCgroupPath(cgroups_path.to_string()));
        }
        let mut resolved = self.cgroup_root.clone();
        for comp in Path::new(rel).components() {
            match comp {
                Component::Normal(seg) => resolved.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CgroupError::InvalidCgroupPath(cgroups_path.to_string()));
                }
            }
        }
        Ok(resolved)
    }

    /// Create a cgroup v2 directory at an explicit path, enabling subtree controllers on ancestors.
    pub fn create_at(&self, dir: &Path, limits: &ResourceLimits) -> Result<PathBuf, CgroupError> {
        limits.validate()?;
        let desired = ["cpu", "memory", "pids", "io"];
        // Few containers need these. For one that does, setting the limit fails without them.
        let optional = ["cpuset", "hugetlb"];

        if let Ok(rel) = dir.strip_prefix(&self.cgroup_root) {
            let mut cur = self.cgroup_root.clone();
            if cur.join("cgroup.controllers").exists() {
                let _ = self.enable_subtree_controllers(&cur, &desired)?;
                let _ = self.enable_subtree_controllers(&cur, &optional);
            }
            if let Some(parent_rel) = rel.parent() {
                for comp in parent_rel.components() {
                    if let Component::Normal(seg) = comp {
                        cur.push(seg);
                        create_dir_all(&cur)?;
                        if cur.join("cgroup.controllers").exists() {
                            let _ = self.enable_subtree_controllers(&cur, &desired)?;
                            let _ = self.enable_subtree_controllers(&cur, &optional);
                        }
                    }
                }
            }
        }

        create_dir_all(dir)?;
        self.apply_limits(dir, limits)?;
        Ok(dir.to_path_buf())
    }

    /// Create the container cgroup directory and apply resource limits.
    pub fn create(
        &self,
        container_id: &str,
        limits: &ResourceLimits,
    ) -> Result<PathBuf, CgroupError> {
        let dir = self.container_path(container_id)?;
        self.create_at(&dir, limits)
    }

    /// Apply resource limits to an existing cgroup v2 directory.
    pub fn apply_limits(
        &self,
        cgroup_dir: &Path,
        limits: &ResourceLimits,
    ) -> Result<(), CgroupError> {
        limits.validate()?;

        if let Some(quota_us) = limits.cpu_quota_us {
            write_string(
                &cgroup_dir.join("cpu.max"),
                &format!("{} {}\n", limit_value(quota_us), limits.cpu_period_us),
            )?;
        }
        if let Some(weight) = limits.cpu_weight {
            write_string(&cgroup_dir.join("cpu.weight"), &format!("{weight}\n"))?;
        }
        if let Some(mem_max) = limits.memory_max_bytes {
            write_string(
                &cgroup_dir.join("memory.max"),
                &format!("{}\n", limit_value(mem_max)),
            )?;
        }
        if let Some(mem_high) = limits.memory_high_bytes {
            write_string(
                &cgroup_dir.join("memory.high"),
                &format!("{}\n", limit_value(mem_high)),
            )?;
        }
        if let Some(swap_max) = limits.memory_swap_max_bytes {
            // Kernels that do not count swap lack the file.
            let is_optional = matches!(swap_max, 0 | u64::MAX);
            write_limit(
                &cgroup_dir.join("memory.swap.max"),
                &limit_value(swap_max),
                is_optional,
            )?;
        }
        if let Some(pids_max) = limits.pids_max {
            write_string(
                &cgroup_dir.join("pids.max"),
                &format!("{}\n", limit_value(pids_max)),
            )?;
        }
        if !limits.io_limits.is_empty() {
            let lines = limits.io_limits.iter().filter_map(|l| l.to_cgroup_line());
            write_lines(&cgroup_dir.join("io.max"), lines)?;
        }
        if let Some(weight) = limits.io_weight {
            // The file of the BFQ scheduler, if that is there, has the same range. The conversion is
            // that of runc.
            let bfq = cgroup_dir.join("io.bfq.weight");
            if bfq.exists() {
                write_string(&bfq, &format!("{weight}\n"))?;
            } else {
                let weight = 1 + (u32::from(weight) - 10) * 9999 / 990;
                write_string(&cgroup_dir.join("io.weight"), &format!("{weight}\n"))?;
            }
        }
        for (name, list) in [
            ("cpuset.cpus", &limits.cpuset_cpus),
            ("cpuset.mems", &limits.cpuset_mems),
        ] {
            if let Some(list) = list {
                write_string(&cgroup_dir.join(name), &format!("{list}\n"))?;
            }
        }
        for (size, limit) in &limits.hugepage_limits {
            // Kubelet sets 0 for all sizes that the node has, also without the controller.
            let is_optional = matches!(*limit, 0 | u64::MAX);
            let value = limit_value(*limit);
            write_limit(
                &cgroup_dir.join(format!("hugetlb.{size}.max")),
                &value,
                is_optional,
            )?;
            // Pages reserved but not used yet, since Linux 5.7.
            write_limit(
                &cgroup_dir.join(format!("hugetlb.{size}.rsvd.max")),
                &value,
                true,
            )?;
        }
        for (name, value) in &limits.unified {
            let is_optional = name == "memory.swap.max" && matches!(value.trim(), "0" | "max");
            write_limit(&cgroup_dir.join(name), value.trim_end(), is_optional)?;
        }
        Ok(())
    }

    /// Move a process into a cgroup directory by writing its PID to `cgroup.procs`.
    pub fn add_pid_at(&self, dir: &Path, pid: u32) -> Result<(), CgroupError> {
        write_string(&dir.join("cgroup.procs"), &format!("{pid}\n"))
    }

    /// The cgroup that a process is in, going by its `/proc/<pid>/cgroup`. `None` if that is not `dir` or
    /// below it.
    pub fn cgroup_within(&self, dir: &Path, proc_cgroup: &str) -> Option<PathBuf> {
        let path = proc_cgroup.lines().find_map(|l| l.strip_prefix("0::/"))?;
        // Relative to the root of the reader's cgroup namespace, and `..` leads out of that.
        let is_plain = |part| matches!(part, Component::Normal(_));
        let current = self.cgroup_root.join(path);
        (Path::new(path).components().all(is_plain) && current.starts_with(dir)).then_some(current)
    }

    /// Move a process into this container's cgroup by writing its PID to `cgroup.procs`.
    pub fn add_pid(&self, container_id: &str, pid: u32) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        self.add_pid_at(&dir, pid)
    }

    /// Read all PIDs currently listed in `cgroup.procs` for the given directory.
    pub fn read_pids_at(&self, dir: &Path) -> Result<Vec<u32>, CgroupError> {
        let path = dir.join("cgroup.procs");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = read_string(&path)?;
        let mut pids = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pid = trimmed
                .parse::<u32>()
                .map_err(|e| CgroupError::ParseError {
                    path: path.display().to_string(),
                    reason: format!("invalid pid '{trimmed}': {e}"),
                })?;
            pids.push(pid);
        }
        Ok(pids)
    }

    /// Freeze or thaw all processes inside the container cgroup.
    pub fn set_frozen(&self, container_id: &str, frozen: bool) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        let value = if frozen { "1\n" } else { "0\n" };
        write_string(&dir.join("cgroup.freeze"), value)
    }

    /// Kill all processes inside an explicit cgroup directory using cgroup v2 `cgroup.kill`.
    pub fn kill_all_at(&self, dir: &Path) -> Result<(), CgroupError> {
        write_string(&dir.join("cgroup.kill"), "1\n")
    }

    /// Kill all processes inside the container cgroup using cgroup v2 `cgroup.kill`.
    pub fn kill_all(&self, container_id: &str) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        self.kill_all_at(&dir)
    }

    /// Read current resource accounting statistics for an explicit cgroup directory.
    pub fn read_stats_at(&self, dir: &Path) -> Result<CgroupStats, CgroupError> {
        CgroupStats::read_from_dir(dir)
    }

    /// Read current resource accounting statistics for a container cgroup.
    pub fn read_stats(&self, container_id: &str) -> Result<CgroupStats, CgroupError> {
        let dir = self.container_path(container_id)?;
        self.read_stats_at(&dir)
    }

    /// Remove an explicit cgroup directory (uses `remove_dir` first for kernel cgroupfs).
    pub fn destroy_at(&self, dir: &Path) -> Result<(), CgroupError> {
        if !dir.exists() {
            return Ok(());
        }
        if fs::remove_dir(dir).is_ok() {
            return Ok(());
        }
        fs::remove_dir_all(dir).map_err(|source| CgroupError::Io {
            path: dir.display().to_string(),
            source,
        })
    }

    /// Remove the container cgroup directory.
    pub fn destroy(&self, container_id: &str) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        self.destroy_at(&dir)
    }
}

fn create_dir_all(path: &Path) -> Result<(), CgroupError> {
    fs::create_dir_all(path).map_err(|source| CgroupError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn write_string(path: &Path, content: &str) -> Result<(), CgroupError> {
    fs::write(path, content).map_err(|source| CgroupError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Write each line on its own, as the kernel takes one device at a time.
fn write_lines(path: &Path, lines: impl Iterator<Item = String>) -> Result<(), CgroupError> {
    let write = || {
        let mut file = fs::File::create(path)?;
        for line in lines {
            file.write_all(format!("{line}\n").as_bytes())?;
        }
        Ok(())
    };
    write().map_err(|source| CgroupError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// How cgroup v2 writes a limit.
fn limit_value(limit: u64) -> String {
    match limit {
        u64::MAX => "max".to_string(),
        limit => limit.to_string(),
    }
}

/// Write a limit. One that `is_optional` may lack its file.
fn write_limit(path: &Path, value: &str, is_optional: bool) -> Result<(), CgroupError> {
    match write_string(path, &format!("{value}\n")) {
        Err(_) if is_optional && !path.exists() && path.parent().is_some_and(Path::is_dir) => {
            Ok(())
        }
        result => result,
    }
}

fn read_string(path: &Path) -> Result<String, CgroupError> {
    fs::read_to_string(path).map_err(|source| CgroupError::Io {
        path: path.display().to_string(),
        source,
    })
}

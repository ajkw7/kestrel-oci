use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::quantity::{cpu_millis_to_quota, parse_cpu_millis, parse_memory_bytes, DEFAULT_CPU_PERIOD_US};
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
        if let Some(v) = self.rbps {
            parts.push(format!("rbps={v}"));
        }
        if let Some(v) = self.wbps {
            parts.push(format!("wbps={v}"));
        }
        if let Some(v) = self.riops {
            parts.push(format!("riops={v}"));
        }
        if let Some(v) = self.wiops {
            parts.push(format!("wiops={v}"));
        }
        if parts.is_empty() {
            return None;
        }
        Some(format!("{}:{} {}", self.major, self.minor, parts.join(" ")))
    }
}

/// Resource limits mapped onto cgroup v2 interface files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub cpu_quota_us: Option<u64>,
    pub cpu_period_us: u64,
    pub cpu_weight: Option<u16>,
    pub memory_max_bytes: Option<u64>,
    pub memory_high_bytes: Option<u64>,
    pub memory_swap_max_bytes: Option<u64>,
    pub pids_max: Option<u64>,
    #[serde(default)]
    pub io_limits: Vec<IoDeviceLimit>,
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
        Ok(())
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

    /// Create the container cgroup directory and apply resource limits.
    pub fn create(
        &self,
        container_id: &str,
        limits: &ResourceLimits,
    ) -> Result<PathBuf, CgroupError> {
        limits.validate()?;

        let slice = self.slice_path();
        create_dir_all(&slice)?;
        let desired = ["cpu", "memory", "pids", "io"];
        if self.cgroup_root.join("cgroup.controllers").exists() {
            let _ = self.enable_subtree_controllers(&self.cgroup_root, &desired)?;
        }
        let _ = self.enable_subtree_controllers(&slice, &desired)?;

        let dir = self.container_path(container_id)?;
        create_dir_all(&dir)?;
        self.apply_limits(&dir, limits)?;
        Ok(dir)
    }

    /// Apply resource limits to an existing cgroup v2 directory.
    pub fn apply_limits(&self, cgroup_dir: &Path, limits: &ResourceLimits) -> Result<(), CgroupError> {
        limits.validate()?;

        if let Some(quota_us) = limits.cpu_quota_us {
            write_string(
                &cgroup_dir.join("cpu.max"),
                &format!("{quota_us} {}\n", limits.cpu_period_us),
            )?;
        }
        if let Some(weight) = limits.cpu_weight {
            write_string(&cgroup_dir.join("cpu.weight"), &format!("{weight}\n"))?;
        }
        if let Some(mem_max) = limits.memory_max_bytes {
            write_string(&cgroup_dir.join("memory.max"), &format!("{mem_max}\n"))?;
        }
        if let Some(mem_high) = limits.memory_high_bytes {
            write_string(&cgroup_dir.join("memory.high"), &format!("{mem_high}\n"))?;
        }
        if let Some(swap_max) = limits.memory_swap_max_bytes {
            write_string(&cgroup_dir.join("memory.swap.max"), &format!("{swap_max}\n"))?;
        }
        if let Some(pids_max) = limits.pids_max {
            write_string(&cgroup_dir.join("pids.max"), &format!("{pids_max}\n"))?;
        }
        if !limits.io_limits.is_empty() {
            let lines: Vec<String> = limits
                .io_limits
                .iter()
                .filter_map(IoDeviceLimit::to_cgroup_line)
                .collect();
            if !lines.is_empty() {
                write_string(&cgroup_dir.join("io.max"), &format!("{}\n", lines.join("\n")))?;
            }
        }
        Ok(())
    }

    /// Move a process into this container's cgroup by writing its PID to `cgroup.procs`.
    pub fn add_pid(&self, container_id: &str, pid: u32) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        write_string(&dir.join("cgroup.procs"), &format!("{pid}\n"))
    }

    /// Freeze or thaw all processes inside the container cgroup.
    pub fn set_frozen(&self, container_id: &str, frozen: bool) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        let value = if frozen { "1\n" } else { "0\n" };
        write_string(&dir.join("cgroup.freeze"), value)
    }

    /// Kill all processes inside the container cgroup using cgroup v2 `cgroup.kill`.
    pub fn kill_all(&self, container_id: &str) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        write_string(&dir.join("cgroup.kill"), "1\n")
    }

    /// Read current resource accounting statistics for a container cgroup.
    pub fn read_stats(&self, container_id: &str) -> Result<CgroupStats, CgroupError> {
        let dir = self.container_path(container_id)?;
        CgroupStats::read_from_dir(&dir)
    }

    /// Remove the container cgroup directory.
    pub fn destroy(&self, container_id: &str) -> Result<(), CgroupError> {
        let dir = self.container_path(container_id)?;
        if !dir.exists() {
            return Ok(());
        }
        fs::remove_dir_all(&dir).map_err(|source| CgroupError::Io {
            path: dir.display().to_string(),
            source,
        })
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

fn read_string(path: &Path) -> Result<String, CgroupError> {
    fs::read_to_string(path).map_err(|source| CgroupError::Io {
        path: path.display().to_string(),
        source,
    })
}

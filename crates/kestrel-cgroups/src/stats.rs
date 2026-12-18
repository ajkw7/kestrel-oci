use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::CgroupError;

/// Parsed resource usage statistics from cgroup v2 files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupStats {
    pub cpu_usage_usec: u64,
    pub cpu_user_usec: u64,
    pub cpu_system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
    pub memory_current_bytes: u64,
    pub oom_events: u64,
    pub oom_kill_events: u64,
    pub pids_current: u64,
}

impl CgroupStats {
    /// Read and parse available cgroup v2 stat files in `dir`.
    pub fn read_from_dir(dir: &Path) -> Result<Self, CgroupError> {
        let mut stats = Self::default();

        let cpu_stat_path = dir.join("cpu.stat");
        if cpu_stat_path.exists() {
            let content = read_file(&cpu_stat_path)?;
            stats.parse_cpu_stat(&content, &cpu_stat_path)?;
        }

        let mem_current_path = dir.join("memory.current");
        if mem_current_path.exists() {
            let content = read_file(&mem_current_path)?;
            stats.memory_current_bytes = parse_single_u64(&content, &mem_current_path)?;
        }

        let mem_events_path = dir.join("memory.events");
        if mem_events_path.exists() {
            let content = read_file(&mem_events_path)?;
            stats.parse_memory_events(&content, &mem_events_path)?;
        }

        let pids_current_path = dir.join("pids.current");
        if pids_current_path.exists() {
            let content = read_file(&pids_current_path)?;
            stats.pids_current = parse_single_u64(&content, &pids_current_path)?;
        }

        Ok(stats)
    }

    pub fn parse_cpu_stat(&mut self, content: &str, path: &Path) -> Result<(), CgroupError> {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, val_str)) = line.split_once(' ') else {
                continue;
            };
            let val = val_str.trim().parse::<u64>().map_err(|e| CgroupError::ParseError {
                path: path.display().to_string(),
                reason: format!("invalid value for '{key}': {e}"),
            })?;
            match key {
                "usage_usec" => self.cpu_usage_usec = val,
                "user_usec" => self.cpu_user_usec = val,
                "system_usec" => self.cpu_system_usec = val,
                "nr_periods" => self.nr_periods = val,
                "nr_throttled" => self.nr_throttled = val,
                "throttled_usec" => self.throttled_usec = val,
                _ => {}
            }
        }
        Ok(())
    }

    pub fn parse_memory_events(&mut self, content: &str, path: &Path) -> Result<(), CgroupError> {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, val_str)) = line.split_once(' ') else {
                continue;
            };
            let val = val_str.trim().parse::<u64>().map_err(|e| CgroupError::ParseError {
                path: path.display().to_string(),
                reason: format!("invalid value for '{key}': {e}"),
            })?;
            match key {
                "oom" => self.oom_events = val,
                "oom_kill" => self.oom_kill_events = val,
                _ => {}
            }
        }
        Ok(())
    }
}

fn read_file(path: &Path) -> Result<String, CgroupError> {
    fs::read_to_string(path).map_err(|source| CgroupError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn parse_single_u64(content: &str, path: &Path) -> Result<u64, CgroupError> {
    let trimmed = content.trim();
    if trimmed == "max" {
        return Ok(u64::MAX);
    }
    trimmed.parse::<u64>().map_err(|e| CgroupError::ParseError {
        path: path.display().to_string(),
        reason: format!("expected unsigned integer, got '{trimmed}': {e}"),
    })
}

use thiserror::Error;

pub mod devices;
pub mod manager;
pub mod quantity;
pub mod stats;

pub use devices::{
    allows_all_devices, default_device_rules, device_program, rules_for_host_device, DeviceAccess,
    DeviceKind, DeviceRule, Instruction,
};
pub use manager::{swap_max_from_total, CgroupManager, IoDeviceLimit, ResourceLimits};
pub use quantity::{
    cpu_millis_to_quota, parse_cpu_millis, parse_memory_bytes, DEFAULT_CPU_PERIOD_US,
};
pub use stats::CgroupStats;

#[derive(Debug, Error)]
pub enum CgroupError {
    #[error("invalid container id '{0}': must be non-empty and contain only [a-zA-Z0-9._-]")]
    InvalidContainerId(String),

    #[error("invalid cgroup path '{0}'")]
    InvalidCgroupPath(String),

    #[error("invalid CPU quantity '{0}': {1}")]
    InvalidCpuQuantity(String, String),

    #[error("invalid memory quantity '{0}': {1}")]
    InvalidMemoryQuantity(String, String),

    #[error("invalid cpu weight {0}: must be in range 1..=10000")]
    InvalidCpuWeight(u16),

    #[error("invalid cpu period {0}: must be > 0")]
    InvalidCpuPeriod(u64),

    #[error("invalid resource setting '{0}': {1}")]
    InvalidSetting(String, String),

    #[error("integer overflow while parsing quantity '{0}'")]
    Overflow(String),

    #[error("failed to parse cgroup stat file '{path}': {reason}")]
    ParseError { path: String, reason: String },

    #[error("cgroup I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

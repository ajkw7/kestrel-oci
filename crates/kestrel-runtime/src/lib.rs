use kestrel_cgroups::{CgroupError, CgroupStats, ResourceLimits};
use kestrel_oci::{ContainerConfig, Platform, StoredImageMetadata};
use kestrel_overlayfs::OverlayError;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub mod log_files;
mod rootfs_files;
pub mod seccomp;
pub mod simulated;
pub mod spec;
pub mod state;

#[cfg(target_os = "linux")]
pub mod linux;

pub use seccomp::{SeccompConfig, SeccompProfile};
pub use simulated::SimulatedContainerRuntime;
pub use spec::{
    check_sysctls, load_process_json, oci_cpu_shares_to_weight, parse_oci_resources,
    AppArmorConfig, CapabilitiesSpec, ContainerCreateConfig, ContainerStdio, IdMapping,
    LinuxNamespace, LinuxSpec, MountSpec, NamespaceType, OciSpec, ProcessSpec, Rlimit, RootSpec,
    SecurityConfig, OCI_RUNTIME_VERSION, SHM_OPTIONS,
};
pub use state::{ContainerStatus, OciState, StateStore};

#[cfg(target_os = "linux")]
pub use linux::LinuxContainerRuntime;

/// Call this at the very start of `main` in a program that uses `LinuxContainerRuntime`, before anything
/// starts a thread. The runtime starts the program anew as its helper, and then this does not return.
///
/// A program that cannot do that sets another one with `LinuxContainerRuntime::with_helper`.
pub fn run_helper_if_asked() {
    #[cfg(target_os = "linux")]
    linux::run_if_asked();
}

/// Options for creating a container directly from an OCI bundle directory (`config.json` + pre-mounted rootfs).
#[derive(Debug, Clone)]
pub struct CreateFromBundleOpts {
    pub id: String,
    pub bundle: PathBuf,
    pub pid_file: Option<PathBuf>,
    pub console_socket: Option<PathBuf>,
    pub systemd_cgroup: bool,
    pub inherit_stdio: bool,
    pub no_pivot: bool,
    /// Take a bundle without `noNewPrivileges` as one with `false`, which is what the specification
    /// means by it, instead of `true`.
    pub allow_privilege_escalation: bool,
}

/// Process specification for executing a command inside a running container.
#[derive(Debug, Clone, Default)]
pub struct ExecSpec {
    pub args: Vec<String>,
    /// Variables in addition to the container's own, or instead of them with `clean_env`.
    pub env: Vec<String>,
    pub clean_env: bool,
    /// The container's own if `None`.
    pub cwd: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub additional_gids: Option<Vec<u32>>,
    /// Capabilities to keep. They are always limited to the container's own set, which also
    /// applies when this is `None`.
    pub capabilities: Option<Vec<String>>,
    /// Set `no_new_privs`, also if the container itself runs without.
    pub no_new_privileges: bool,
    /// AppArmor profile and SELinux label instead of the container's own.
    pub apparmor_profile: Option<String>,
    pub selinux_label: Option<String>,
    pub terminal: bool,
    /// Kill the command and fail with `ExecTimeout` if it runs longer than this.
    pub timeout: Option<Duration>,
}

/// Live handles for a streaming exec session started by `ContainerRuntime::start_streaming_exec`.
///
/// Dropping `stdin` signals EOF to the command, unless it is on a terminal. Calling `cancel` terminates
/// the command process group so client disconnects never leak running processes.
///
/// The streams may fail with `ErrorKind::TimedOut` when they cannot go on for a while. Nothing is lost
/// then, and the caller can try again or give up.
pub struct StreamingExecHandle {
    pub stdin: Option<Box<dyn std::io::Write + Send>>,
    pub stdout: Option<Box<dyn std::io::Read + Send>>,
    pub stderr: Option<Box<dyn std::io::Read + Send>>,
    pub resize: ResizeFn,
    pub wait: Box<dyn FnOnce() -> Result<i32, RuntimeError> + Send>,
    pub cancel: Box<dyn Fn() + Send + Sync>,
}

/// Changes the size of a terminal to so many columns and rows.
pub type ResizeFn = Box<dyn Fn(u16, u16) -> Result<(), RuntimeError> + Send + Sync>;

/// The way to a running container's stdin and terminal, as far as it has them. The rules for `stdin` are
/// those of `StreamingExecHandle`.
#[derive(Default)]
pub struct AttachHandle {
    pub stdin: Option<Box<dyn std::io::Write + Send>>,
    pub resize: Option<ResizeFn>,
}

/// How `exec_attached` starts a command. The rules are those of `runc exec`.
#[derive(Debug, Clone, Default)]
pub struct ExecAttachOpts {
    /// Write the PID of the command to this file, as seen by the caller.
    pub pid_file: Option<PathBuf>,
    /// Send the master of the command's terminal to this AF_UNIX socket. Needed by, and only
    /// allowed for, a detached command with a terminal.
    pub console_socket: Option<PathBuf>,
    /// Return as soon as the command runs, and leave it to whoever adopts orphans.
    pub detach: bool,
}

impl ExecAttachOpts {
    pub(crate) fn check(&self, terminal: bool) -> Result<(), RuntimeError> {
        let problem = match (&self.console_socket, self.detach && terminal) {
            (None, true) => "a detached command with a terminal needs a console socket",
            (Some(_), false) => "a console socket needs a detached command with a terminal",
            _ => return Ok(()),
        };
        Err(RuntimeError::InvalidConfig(problem.to_string()))
    }
}

/// Write a PID file, creating its directory.
pub(crate) fn write_pid_file(path: &Path, pid: u32) -> Result<(), RuntimeError> {
    let to_error = |path: &Path, source| RuntimeError::Io {
        path: path.display().to_string(),
        source,
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| to_error(parent, e))?;
    }
    std::fs::write(path, pid.to_string()).map_err(|e| to_error(path, e))
}

/// The configuration of a pause container, whose image holds `program` and nothing else.
pub(crate) fn pause_container(
    id: &str,
    state_root: &Path,
    program: &[u8],
) -> Result<ContainerCreateConfig, RuntimeError> {
    let layer = state_root.join("pause");
    let file = layer.join("pause");
    let to_error = |source| RuntimeError::Io {
        path: file.display().to_string(),
        source,
    };
    if !std::fs::read(&file).is_ok_and(|existing| existing == program) {
        std::fs::create_dir_all(&layer).map_err(to_error)?;
        // Another pod may start one at the same time, or be running it.
        let new = layer.join(format!(".pause-{}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&new, program).map_err(to_error)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o555);
            std::fs::set_permissions(&new, mode).map_err(to_error)?;
        }
        std::fs::rename(&new, &file).map_err(to_error)?;
    }
    Ok(ContainerCreateConfig {
        id: id.to_string(),
        image: StoredImageMetadata {
            reference: "kestrel/pause".to_string(),
            manifest_digest: String::new(),
            config_digest: String::new(),
            layer_digests: Vec::new(),
            lower_dirs: vec![layer],
            total_size_bytes: program.len() as u64,
            config: ContainerConfig::default(),
            platform: Platform::default(),
            pulled_at: String::new(),
        },
        command: Some(vec!["/pause".to_string()]),
        args: None,
        env: Vec::new(),
        cwd: None,
        hostname: None,
        resources: ResourceLimits::default(),
        device_rules: Vec::new(),
        // All its own: whoever takes over this process must gain nothing.
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts: Vec::new(),
        readonly_rootfs: true,
        rootless: false,
        annotations: Default::default(),
        security: SecurityConfig {
            cap_drop: vec!["ALL".to_string()],
            seccomp: SeccompConfig::RuntimeDefault,
            ..SecurityConfig::default()
        },
        stdio: ContainerStdio::default(),
    })
}

/// Captured output and exit status from `exec_in_container`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Parse a POSIX signal name (e.g. `SIGTERM`, `KILL`, `USR1`) or numeric value into a signal number.
pub fn parse_signal(raw: &str) -> Result<i32, RuntimeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidSignal(raw.to_string()));
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        if (0..=64).contains(&num) {
            return Ok(num);
        }
        return Err(RuntimeError::InvalidSignal(raw.to_string()));
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    let sig = match name {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" | "IOT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "CHLD" | "CLD" => 17,
        "CONT" => 18,
        "STKFLT" => 16,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        "URG" => 23,
        "XCPU" => 24,
        "XFSZ" => 25,
        "VTALRM" => 26,
        "PROF" => 27,
        "WINCH" => 28,
        "IO" | "POLL" => 29,
        "PWR" => 30,
        "SYS" => 31,
        _ => {
            return parse_realtime_signal(name)
                .ok_or_else(|| RuntimeError::InvalidSignal(raw.to_string()));
        }
    };
    Ok(sig)
}

/// `RTMIN+3` and the like. C libraries keep the first two for themselves.
fn parse_realtime_signal(name: &str) -> Option<i32> {
    const RTMIN: i32 = 34;
    const RTMAX: i32 = 64;
    let offset = |rest: &str, sign: char| match rest {
        "" => Some(0),
        rest => {
            let number = rest.strip_prefix(sign)?;
            // `parse` would allow another sign.
            let is_number = number.bytes().all(|b| b.is_ascii_digit());
            number
                .parse::<u8>()
                .ok()
                .filter(|_| is_number)
                .map(i32::from)
        }
    };
    let signal = match name.strip_prefix("RTMIN") {
        Some(rest) => RTMIN + offset(rest, '+')?,
        None => RTMAX - offset(name.strip_prefix("RTMAX")?, '-')?,
    };
    (RTMIN..=RTMAX).contains(&signal).then_some(signal)
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("container '{0}' not found")]
    NotFound(String),

    #[error("container '{0}' already exists")]
    AlreadyExists(String),

    #[error("invalid container id '{0}': must be non-empty and contain only [a-zA-Z0-9._-]")]
    InvalidContainerId(String),

    #[error("invalid container state: {0}")]
    InvalidState(String),

    #[error("invalid signal '{0}'")]
    InvalidSignal(String),

    #[error("cannot forward port: {0}")]
    PortForward(String),

    #[error("invalid or unsupported container setting: {0}")]
    InvalidConfig(String),

    #[error("not supported: {0}")]
    Unsupported(String),

    #[error("container command is empty")]
    EmptyCommand,

    #[error("command timed out after {0:?}")]
    ExecTimeout(Duration),

    #[error("overlayfs error: {0}")]
    Overlay(#[from] OverlayError),

    #[error("cgroup error: {0}")]
    Cgroup(#[from] CgroupError),

    #[error("syscall failed during '{op}': {source}")]
    Syscall {
        op: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid NUL byte in argument '{0}'")]
    InvalidCString(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Core container lifecycle interface shared by Linux and simulated runtimes.
pub trait ContainerRuntime: Send + Sync {
    fn create_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError>;
    fn create_from_bundle(&self, opts: CreateFromBundleOpts) -> Result<OciState, RuntimeError>;
    fn start_container(&self, id: &str) -> Result<OciState, RuntimeError>;
    fn run_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError>;
    fn stop_container(&self, id: &str, timeout_secs: u64) -> Result<OciState, RuntimeError>;
    fn kill_container(&self, id: &str, signal: i32, all: bool) -> Result<(), RuntimeError>;
    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError>;
    fn list_containers(&self, include_stopped: bool) -> Result<Vec<OciState>, RuntimeError>;
    fn inspect_container(&self, id: &str) -> Result<OciState, RuntimeError>;
    fn container_logs(&self, id: &str) -> Result<String, RuntimeError>;
    /// The files that hold what the container wrote to stdout and stderr. They may not exist yet.
    fn container_log_paths(&self, id: &str) -> Result<(PathBuf, PathBuf), RuntimeError>;
    fn container_stats(&self, id: &str) -> Result<CgroupStats, RuntimeError>;
    fn update_resources(&self, id: &str, limits: &ResourceLimits) -> Result<(), RuntimeError>;
    fn exec_in_container(&self, id: &str, spec: ExecSpec) -> Result<ExecOutput, RuntimeError>;

    /// Suspend all processes inside a running container (cgroup v2 `cgroup.freeze`).
    fn pause_container(&self, id: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::InvalidState(format!(
            "this runtime cannot pause container '{id}'"
        )))
    }

    /// Resume all processes inside a paused container (cgroup v2 `cgroup.freeze`).
    fn resume_container(&self, id: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::InvalidState(format!(
            "this runtime cannot resume container '{id}'"
        )))
    }

    /// Whether a running container is suspended.
    fn is_paused(&self, id: &str) -> Result<bool, RuntimeError> {
        let _ = id;
        Ok(false)
    }

    /// List host PIDs of processes running inside a container.
    fn container_pids(&self, id: &str) -> Result<Vec<u32>, RuntimeError> {
        let state = self.inspect_container(id)?;
        if state.status != ContainerStatus::Running {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Running",
                state.status
            )));
        }
        Ok(state.pid.into_iter().collect())
    }

    /// Start a command with live stdin/stdout/stderr pipes, resize callback, and cancel callback.
    ///
    /// Default implementation returns `Unsupported` so callers can fall back to buffered
    /// `exec_in_container` on runtimes that do not expose live pipes.
    fn start_streaming_exec(
        &self,
        id: &str,
        _spec: ExecSpec,
    ) -> Result<StreamingExecHandle, RuntimeError> {
        Err(RuntimeError::Unsupported(format!(
            "this runtime has no live streaming exec for container '{id}'"
        )))
    }

    /// Get at the stdin or terminal of a running container that was created with one.
    fn attach_container(&self, _id: &str) -> Result<AttachHandle, RuntimeError> {
        Ok(AttachHandle::default())
    }

    /// Fail unless mounts made below `source` later can reach a container, and with `both_ways` also
    /// the other way round.
    fn check_mount_propagation(
        &self,
        _source: &Path,
        _both_ways: bool,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Remove what creations left that were interrupted. Those of others that go on are left alone.
    fn clean_up_unfinished(&self) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Run a container that does nothing but keep a PID namespace, for others to share through
    /// `ContainerCreateConfig::pid_namespace_of`. It is PID 1 there and adopts orphans.
    fn run_pause_container(&self, id: &str) -> Result<OciState, RuntimeError> {
        Err(RuntimeError::InvalidConfig(format!(
            "this runtime cannot share a PID namespace in '{id}'"
        )))
    }

    /// Create a network namespace with only a loopback interface, which is up, and pin it at
    /// `path`. It lasts until `delete_network_namespace`, also without any process in it and while
    /// the daemon does not run, but not beyond a restart of the node.
    fn create_network_namespace(&self, path: &Path) -> Result<(), RuntimeError> {
        Err(RuntimeError::InvalidConfig(format!(
            "this runtime cannot create the network namespace '{}'",
            path.display()
        )))
    }

    /// Whether a network namespace is pinned at `path`.
    fn has_network_namespace(&self, _path: &Path) -> bool {
        false
    }

    /// Remove the pin at `path`, if there is one. The namespace ends with its last process.
    fn delete_network_namespace(&self, _path: &Path) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Create an IPC namespace, pinned at `path` like a network namespace, and a file system of
    /// `SHM_OPTIONS` at `shm`, to be mounted at `/dev/shm` of the containers that share it.
    fn create_ipc_namespace(&self, path: &Path, _shm: &Path) -> Result<(), RuntimeError> {
        Err(RuntimeError::InvalidConfig(format!(
            "this runtime cannot create the IPC namespace '{}'",
            path.display()
        )))
    }

    /// Whether an IPC namespace is pinned at `path`.
    fn has_ipc_namespace(&self, _path: &Path) -> bool {
        false
    }

    /// Remove what `create_ipc_namespace` made, as far as it is there.
    fn delete_ipc_namespace(&self, _path: &Path, _shm: &Path) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Run a command with the caller's stdio, or on a terminal of its own. Returns its exit code,
    /// or 0 once it runs if it is detached.
    fn exec_attached(
        &self,
        id: &str,
        _spec: ExecSpec,
        _opts: ExecAttachOpts,
    ) -> Result<i32, RuntimeError> {
        Err(RuntimeError::InvalidState(format!(
            "this runtime cannot attach to a command in container '{id}'"
        )))
    }

    /// Connect to `port` on the loopback interface of a pod's network namespace. Never connects
    /// to the node itself.
    fn connect_to_sandbox(&self, sandbox_id: &str, _port: u16) -> Result<TcpStream, RuntimeError> {
        Err(RuntimeError::PortForward(format!(
            "this runtime has no network namespace for pod '{sandbox_id}'"
        )))
    }
}

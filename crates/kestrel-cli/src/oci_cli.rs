use clap::{Args, Parser, Subcommand};
use kestrel_cgroups::{swap_max_from_total, CgroupStats, ResourceLimits};
use kestrel_runtime::{
    load_process_json, oci_cpu_shares_to_weight, parse_signal, ContainerRuntime,
    CreateFromBundleOpts, ExecAttachOpts, ExecSpec, OciState, SimulatedContainerRuntime,
    OCI_RUNTIME_VERSION,
};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `runc`-compatible OCI runtime CLI for `containerd` `io.containerd.runc.v2` (`BinaryName`)
/// and `CRI-O`.
#[derive(Parser, Debug)]
#[command(
    name = "kestrel-runc",
    version,
    about = "Kestrel OCI runc-compatible runtime CLI"
)]
pub struct RuncCli {
    #[command(flatten)]
    pub opts: OciGlobalOpts,

    #[command(subcommand)]
    pub command: OciCommands,
}

#[derive(Args, Debug, Clone)]
pub struct OciGlobalOpts {
    /// Root directory for storage of container state.
    #[arg(long, default_value = "/run/kestrel-runc", global = true)]
    pub root: PathBuf,

    /// Set the log file path where internal debug information is written.
    #[arg(long, global = true)]
    pub log: Option<PathBuf>,

    /// Set the log format ('text' or 'json').
    #[arg(long = "log-format", default_value = "text", global = true)]
    pub log_format: String,

    /// Enable systemd cgroup management (`slice:prefix:name`).
    #[arg(long = "systemd-cgroup", global = true)]
    pub systemd_cgroup: bool,

    /// Enable debug output for logging.
    #[arg(long, global = true)]
    pub debug: bool,

    /// Use cross-platform simulated runtime backend instead of Linux namespaces.
    #[arg(long, global = true)]
    pub simulate: bool,
}

#[derive(Subcommand, Debug)]
pub enum OciCommands {
    /// Create a container from an OCI bundle directory.
    Create {
        /// Path to the root of the bundle directory.
        #[arg(short = 'b', long, default_value = ".")]
        bundle: PathBuf,

        /// Specify the file to write the process ID to.
        #[arg(long = "pid-file")]
        pid_file: Option<PathBuf>,

        /// Path to an AF_UNIX socket for passing the PTY master fd.
        #[arg(long = "console-socket")]
        console_socket: Option<PathBuf>,

        /// Do not use pivot_root to jail process inside rootfs.
        #[arg(long = "no-pivot")]
        no_pivot: bool,

        /// Do not create a new session keyring for the container.
        #[arg(long = "no-new-keyring")]
        no_new_keyring: bool,

        /// Container ID.
        id: String,
    },
    /// Execute the user-defined process in a created container.
    Start {
        /// Container ID.
        id: String,
    },
    /// Output the OCI Runtime State JSON of a container.
    State {
        /// Container ID.
        id: String,
    },
    /// Send the specified signal to the container's process.
    Kill {
        /// Send the signal to all processes inside the container cgroup.
        #[arg(short = 'a', long)]
        all: bool,

        /// Container ID.
        id: String,

        /// Signal name or number (default: SIGTERM).
        #[arg(default_value = "SIGTERM")]
        signal: String,
    },
    /// Delete any resources held by the container.
    Delete {
        /// Force deletion of a running container.
        #[arg(short = 'f', long)]
        force: bool,

        /// Container ID.
        id: String,
    },
    /// List containers created by this runtime.
    List {
        /// Output format ('table' or 'json').
        #[arg(short = 'f', long, default_value = "table")]
        format: String,

        /// Display only container IDs.
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    /// Execute a new process inside a running container.
    Exec {
        /// Path to the JSON file containing the OCI process specification.
        #[arg(short = 'p', long)]
        process: Option<PathBuf>,

        /// Specify the file to write the exec process ID to.
        #[arg(long = "pid-file")]
        pid_file: Option<PathBuf>,

        /// Path to an AF_UNIX socket for passing the PTY master fd.
        #[arg(long = "console-socket")]
        console_socket: Option<PathBuf>,

        /// Current working directory in the container.
        #[arg(long)]
        cwd: Option<String>,

        /// Set environment variables (KEY=VALUE).
        #[arg(short = 'e', long = "env")]
        envs: Vec<String>,

        /// UID (format: `<uid>[:<gid>]`).
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Allocate a pseudo-TTY.
        #[arg(short = 't', long)]
        tty: bool,

        /// Detach from the container's process.
        #[arg(short = 'd', long)]
        detach: bool,

        /// Container ID.
        id: String,

        /// Command and arguments to execute.
        #[arg(trailing_var_arg = true)]
        cmd: Vec<String>,
    },
    /// Update resource constraints of a container.
    Update {
        /// Read the new resource configuration from file (or '-' for stdin).
        #[arg(short = 'r', long)]
        resources: Option<PathBuf>,

        /// Container ID.
        id: String,
    },
    /// Suspend all processes inside the container.
    Pause {
        /// Container ID.
        id: String,
    },
    /// Resume all processes that have been previously paused.
    Resume {
        /// Container ID.
        id: String,
    },
    /// Display the processes running inside a container.
    Ps {
        /// Output format ('table' or 'json').
        #[arg(short = 'f', long, default_value = "table")]
        format: String,

        /// Container ID.
        id: String,

        /// Optional ps arguments (accepted for runc compatibility).
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Display container events such as CPU, memory, and PID usage statistics.
    Events {
        /// Interval between stats samples (e.g. '5s', '500ms').
        #[arg(long, default_value = "5s")]
        interval: String,

        /// Display the container's stats once and exit.
        #[arg(long)]
        stats: bool,

        /// Container ID.
        id: String,
    },
    /// Show OCI Runtime features JSON.
    Features,
    /// Print runtime version and OCI spec version.
    Version,
}

pub fn execute(
    opts: &OciGlobalOpts,
    command: OciCommands,
) -> Result<i32, Box<dyn std::error::Error>> {
    let simulate = opts.simulate || std::env::var("KESTREL_SIMULATE").as_deref() == Ok("1");

    match command {
        OciCommands::Version => {
            println!(
                "kestrel-runc version {}\nspec: {OCI_RUNTIME_VERSION}",
                env!("CARGO_PKG_VERSION")
            );
            Ok(0)
        }
        OciCommands::Features => {
            let features = serde_json::json!({
                "ociVersionMin": "1.0.0",
                "ociVersionMax": OCI_RUNTIME_VERSION,
                "hooks": [],
                "mountOptions": ["ro", "rw", "nosuid", "noexec", "nodev", "relatime", "bind", "rbind", "rprivate", "rslave", "rshared"],
                "linux": {
                    "namespaces": ["cgroup", "ipc", "mount", "network", "pid", "user", "uts"],
                    "capabilities": [
                        "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
                        "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
                        "CAP_NET_BIND_SERVICE", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SYS_CHROOT",
                        "CAP_SYS_PTRACE", "CAP_SYS_ADMIN", "CAP_SYS_NICE", "CAP_MKNOD", "CAP_AUDIT_WRITE"
                    ],
                    "cgroup": {
                        "v2": true,
                        "systemd": true
                    },
                    "seccomp": {
                        "enabled": true,
                        "actions": [
                            "SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS",
                            "SCMP_ACT_KILL_THREAD", "SCMP_ACT_LOG", "SCMP_ACT_TRACE", "SCMP_ACT_TRAP"
                        ],
                        "operators": [
                            "SCMP_CMP_EQ", "SCMP_CMP_GE", "SCMP_CMP_GT", "SCMP_CMP_LE", "SCMP_CMP_LT",
                            "SCMP_CMP_MASKED_EQ", "SCMP_CMP_NE"
                        ]
                    },
                    "apparmor": { "enabled": true },
                    "selinux": { "enabled": true }
                }
            });
            println!("{}", serde_json::to_string_pretty(&features)?);
            Ok(0)
        }
        OciCommands::Create {
            bundle,
            pid_file,
            console_socket,
            no_pivot,
            no_new_keyring: _,
            id,
        } => {
            let abs_bundle = if bundle.is_relative() {
                std::env::current_dir()?.join(&bundle)
            } else {
                bundle
            };
            let create_opts = CreateFromBundleOpts {
                id,
                bundle: abs_bundle,
                pid_file,
                console_socket,
                systemd_cgroup: opts.systemd_cgroup,
                inherit_stdio: true,
                no_pivot,
            };
            with_runtime(&opts.root, simulate, |rt| {
                rt.create_from_bundle(create_opts)?;
                Ok(())
            })?;
            Ok(0)
        }
        OciCommands::Start { id } => {
            with_runtime(&opts.root, simulate, |rt| {
                rt.start_container(&id)?;
                Ok(())
            })?;
            Ok(0)
        }
        OciCommands::State { id } => {
            let state = with_runtime(&opts.root, simulate, |rt| {
                Ok(state_json(rt, &rt.inspect_container(&id)?))
            })?;
            println!("{}", serde_json::to_string_pretty(&state)?);
            Ok(0)
        }
        OciCommands::Kill { all, id, signal } => {
            let sig = parse_signal(&signal)?;
            with_runtime(&opts.root, simulate, |rt| rt.kill_container(&id, sig, all))?;
            Ok(0)
        }
        OciCommands::Delete { force, id } => {
            with_runtime(&opts.root, simulate, |rt| rt.delete_container(&id, force))?;
            Ok(0)
        }
        OciCommands::List { format, quiet } => {
            let states = with_runtime(&opts.root, simulate, |rt| {
                let states = rt.list_containers(true)?;
                Ok(states
                    .into_iter()
                    .map(|s| (state_json(rt, &s), s))
                    .collect::<Vec<_>>())
            })?;
            if quiet {
                for (_, s) in states {
                    println!("{}", s.id);
                }
            } else if format == "json" {
                let list: Vec<serde_json::Value> =
                    states.into_iter().map(|(json, _)| json).collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!(
                    "{:<24} {:<8} {:<10} {:<32} CREATED",
                    "ID", "PID", "STATUS", "BUNDLE"
                );
                for (json, s) in states {
                    let pid = s.pid.map_or_else(|| "-".to_string(), |p| p.to_string());
                    let status = json["status"].as_str().unwrap_or_default();
                    println!(
                        "{:<24} {:<8} {:<10} {:<32} {}",
                        s.id,
                        pid,
                        status,
                        s.bundle.display(),
                        s.created_at
                    );
                }
            }
            Ok(0)
        }
        OciCommands::Exec {
            process,
            pid_file,
            console_socket,
            cwd,
            envs,
            user,
            tty,
            detach,
            id,
            cmd,
        } => {
            let spec = if let Some(proc_path) = process {
                load_process_json(&proc_path)?
            } else {
                let (uid, gid) = parse_user_spec(user.as_deref())?;
                ExecSpec {
                    args: cmd,
                    env: envs,
                    cwd,
                    uid,
                    gid,
                    terminal: tty,
                    ..ExecSpec::default()
                }
            };
            let attach = ExecAttachOpts {
                pid_file,
                console_socket,
                detach,
            };
            with_runtime(&opts.root, simulate, |rt| {
                rt.exec_attached(&id, spec, attach)
            })
        }
        OciCommands::Update { resources, id } => {
            let raw = read_resources_input(resources.as_deref())?;
            let limits = parse_oci_resources(&raw)?;
            with_runtime(&opts.root, simulate, |rt| rt.update_resources(&id, &limits))?;
            Ok(0)
        }
        OciCommands::Pause { id } => {
            with_runtime(&opts.root, simulate, |rt| rt.pause_container(&id))?;
            Ok(0)
        }
        OciCommands::Resume { id } => {
            with_runtime(&opts.root, simulate, |rt| rt.resume_container(&id))?;
            Ok(0)
        }
        OciCommands::Ps {
            format,
            id,
            args: _,
        } => {
            let pids = with_runtime(&opts.root, simulate, |rt| rt.container_pids(&id))?;
            if format == "json" {
                println!("{}", serde_json::to_string(&pids)?);
            } else {
                println!("PID");
                for pid in pids {
                    println!("{pid}");
                }
            }
            Ok(0)
        }
        OciCommands::Events {
            interval,
            stats,
            id,
        } => {
            let wait = parse_interval_duration(&interval)?;
            if stats {
                let sample = with_runtime(&opts.root, simulate, |rt| rt.container_stats(&id))?;
                println!("{}", format_stats_event(&id, &sample));
                return Ok(0);
            }
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            loop {
                let sample = with_runtime(&opts.root, simulate, |rt| rt.container_stats(&id))?;
                if writeln!(handle, "{}", format_stats_event(&id, &sample)).is_err()
                    || handle.flush().is_err()
                {
                    break;
                }
                std::thread::sleep(wait);
            }
            Ok(0)
        }
    }
}

/// The state as runc reports it, which has "paused" besides the statuses of the OCI specification.
fn state_json(rt: &dyn ContainerRuntime, state: &OciState) -> serde_json::Value {
    let mut json = state.to_oci_state_json();
    if rt.is_paused(&state.id).unwrap_or(false) {
        json["status"] = "paused".into();
    }
    json
}

fn parse_user_spec(raw: Option<&str>) -> Result<(Option<u32>, Option<u32>), String> {
    let Some(s) = raw else {
        return Ok((None, None));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("invalid user spec '': expected numeric <uid> or <uid>:<gid>".to_string());
    }
    match trimmed.split_once(':') {
        Some((u, g)) => {
            let uid = u
                .parse::<u32>()
                .map_err(|_| format!("invalid user spec '{s}': UID '{u}' must be a numeric ID"))?;
            let gid = g
                .parse::<u32>()
                .map_err(|_| format!("invalid user spec '{s}': GID '{g}' must be a numeric ID"))?;
            Ok((Some(uid), Some(gid)))
        }
        None => {
            let uid = trimmed.parse::<u32>().map_err(|_| {
                format!("invalid user spec '{s}': UID '{trimmed}' must be a numeric ID")
            })?;
            Ok((Some(uid), None))
        }
    }
}

fn read_resources_input(path: Option<&Path>) -> Result<String, Box<dyn std::error::Error>> {
    match path {
        Some(p) if p != Path::new("-") => Ok(std::fs::read_to_string(p)?),
        _ => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            Ok(buf)
        }
    }
}

fn parse_oci_resources(raw: &str) -> Result<ResourceLimits, String> {
    if let Ok(limits) = serde_json::from_str::<ResourceLimits>(raw) {
        if limits.cpu_period_us > 0 {
            return Ok(limits);
        }
    }
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid resources JSON: {err}"))?;
    let mut limits = ResourceLimits::default();

    if let Some(mem) = val.get("memory").and_then(serde_json::Value::as_object) {
        if let Some(limit) = mem.get("limit").and_then(serde_json::Value::as_i64) {
            if limit < 0 {
                limits.memory_max_bytes = Some(u64::MAX);
            } else if limit > 0 {
                limits.memory_max_bytes = Some(limit as u64);
            }
        }
        if let Some(res) = mem.get("reservation").and_then(serde_json::Value::as_i64) {
            if res < 0 {
                limits.memory_high_bytes = Some(u64::MAX);
            } else if res > 0 {
                limits.memory_high_bytes = Some(res as u64);
            }
        }
        if let Some(swap) = mem.get("swap").and_then(serde_json::Value::as_i64) {
            let mem_limit = mem
                .get("limit")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0);
            limits.memory_swap_max_bytes =
                swap_max_from_total(swap, mem_limit).map_err(|err| err.to_string())?;
        }
    }
    if let Some(cpu) = val.get("cpu").and_then(serde_json::Value::as_object) {
        if let Some(period) = cpu.get("period").and_then(serde_json::Value::as_u64) {
            if period > 0 {
                limits.cpu_period_us = period;
            }
        }
        if let Some(quota) = cpu.get("quota").and_then(serde_json::Value::as_i64) {
            if quota < 0 {
                limits.cpu_quota_us = Some(u64::MAX);
            } else if quota > 0 {
                limits.cpu_quota_us = Some(quota as u64);
            }
        }
        if let Some(shares) = cpu.get("shares").and_then(serde_json::Value::as_u64) {
            if shares > 0 {
                limits.cpu_weight = Some(oci_cpu_shares_to_weight(shares));
            }
        }
        if let Some(cpus) = cpu.get("cpus").and_then(serde_json::Value::as_str) {
            limits.cpuset_cpus = Some(cpus.to_string());
        }
        if let Some(mems) = cpu.get("mems").and_then(serde_json::Value::as_str) {
            limits.cpuset_mems = Some(mems.to_string());
        }
    }
    if let Some(pids) = val.get("pids").and_then(serde_json::Value::as_object) {
        if let Some(limit) = pids.get("limit").and_then(serde_json::Value::as_i64) {
            if limit < 0 {
                limits.pids_max = Some(u64::MAX);
            } else if limit > 0 {
                limits.pids_max = Some(limit as u64);
            }
        }
    }
    Ok(limits)
}

fn parse_interval_duration(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("interval must not be empty".to_string());
    }
    let (num_str, multiplier_ms) = if let Some(s) = trimmed.strip_suffix("ms") {
        (s, 1u64)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_000u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_000u64)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600_000u64)
    } else {
        (trimmed, 1_000u64)
    };
    let value = num_str
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid interval '{raw}'"))?;
    if value == 0 {
        return Err(format!("invalid interval '{raw}': must be > 0"));
    }
    let millis = value
        .checked_mul(multiplier_ms)
        .ok_or_else(|| format!("interval overflow '{raw}'"))?;
    Ok(Duration::from_millis(millis))
}

fn format_stats_event(id: &str, stats: &CgroupStats) -> String {
    serde_json::json!({
        "type": "stats",
        "id": id,
        "data": {
            "cpu": {
                "usage": {
                    "total": stats.cpu_usage_usec.saturating_mul(1_000),
                    "user": stats.cpu_user_usec.saturating_mul(1_000),
                    "kernel": stats.cpu_system_usec.saturating_mul(1_000),
                },
                "throttling": {
                    "periods": stats.nr_periods,
                    "throttledPeriods": stats.nr_throttled,
                    "throttledTime": stats.throttled_usec.saturating_mul(1_000),
                }
            },
            "memory": {
                "usage": {
                    "usage": stats.memory_current_bytes,
                    "limit": stats.memory_max_bytes.unwrap_or(0),
                },
                "inactiveFile": stats.memory_inactive_file_bytes,
                "oomEvents": stats.oom_events,
                "oomKillEvents": stats.oom_kill_events,
            },
            "pids": {
                "current": stats.pids_current,
            }
        }
    })
    .to_string()
}

fn with_runtime<T, F>(root: &Path, simulate: bool, f: F) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnOnce(&dyn ContainerRuntime) -> Result<T, kestrel_runtime::RuntimeError>,
{
    #[cfg(target_os = "linux")]
    if !simulate {
        let rt = kestrel_runtime::LinuxContainerRuntime::open(root)?;
        return Ok(f(&rt)?);
    }
    let _ = simulate;
    let rt = SimulatedContainerRuntime::open(root)?;
    Ok(f(&rt)?)
}

#[cfg(test)]
mod tests {
    use super::{
        execute, format_stats_event, parse_interval_duration, parse_oci_resources, parse_user_spec,
        OciCommands, OciGlobalOpts, RuncCli,
    };
    use clap::Parser;
    use kestrel_cgroups::CgroupStats;
    use std::time::Duration;

    #[test]
    fn parse_user_spec_accepts_numeric_and_rejects_unparseable() {
        assert_eq!(parse_user_spec(None), Ok((None, None)));
        assert_eq!(parse_user_spec(Some("0")), Ok((Some(0), None)));
        assert_eq!(
            parse_user_spec(Some("1000:1001")),
            Ok((Some(1000), Some(1001)))
        );

        assert!(parse_user_spec(Some("nobody")).is_err());
        assert!(parse_user_spec(Some("1000:staff")).is_err());
        assert!(parse_user_spec(Some("root:0")).is_err());
        assert!(parse_user_spec(Some("")).is_err());
        assert!(parse_user_spec(Some("1000:")).is_err());
        assert!(parse_user_spec(Some(":1000")).is_err());
        assert!(parse_user_spec(Some("1:2:3")).is_err());
    }

    #[test]
    fn parse_oci_resources_handles_limits_and_unlimited() -> Result<(), String> {
        let limits = parse_oci_resources(
            r#"{
                "memory": { "limit": 268435456, "swap": 268435456 },
                "cpu": { "quota": 50000, "period": 100000, "shares": 1024 },
                "pids": { "limit": -1 }
            }"#,
        )?;
        assert_eq!(limits.memory_max_bytes, Some(268_435_456));
        assert_eq!(limits.memory_swap_max_bytes, Some(0));
        assert_eq!(limits.cpu_quota_us, Some(50_000));
        assert_eq!(limits.cpu_period_us, 100_000);
        assert_eq!(limits.pids_max, Some(u64::MAX));
        assert!(limits.cpu_weight.is_some());
        Ok(())
    }

    #[test]
    fn parse_interval_duration_supports_units() -> Result<(), String> {
        assert_eq!(
            parse_interval_duration("500ms")?,
            Duration::from_millis(500)
        );
        assert_eq!(parse_interval_duration("5s")?, Duration::from_secs(5));
        assert_eq!(parse_interval_duration("2m")?, Duration::from_secs(120));
        assert_eq!(parse_interval_duration("1h")?, Duration::from_secs(3600));
        assert!(parse_interval_duration("0s").is_err());
        assert!(parse_interval_duration("abc").is_err());
        Ok(())
    }

    #[test]
    fn cli_parses_update_pause_resume_ps_and_events() -> Result<(), Box<dyn std::error::Error>> {
        let _ = RuncCli::try_parse_from(["kestrel-runc", "update", "-r", "res.json", "c1"])?;
        let _ = RuncCli::try_parse_from(["kestrel-runc", "pause", "c1"])?;
        let _ = RuncCli::try_parse_from(["kestrel-runc", "resume", "c1"])?;
        let _ = RuncCli::try_parse_from(["kestrel-runc", "ps", "-f", "json", "c1"])?;
        let _ = RuncCli::try_parse_from(["kestrel-runc", "events", "--stats", "c1"])?;
        Ok(())
    }

    #[test]
    fn exec_rejects_non_numeric_user() {
        let dir = tempfile::tempdir();
        let Ok(tmp) = dir else {
            return;
        };
        let opts = OciGlobalOpts {
            root: tmp.path().to_path_buf(),
            log: None,
            log_format: "text".to_string(),
            systemd_cgroup: false,
            debug: false,
            simulate: true,
        };
        let cmd = OciCommands::Exec {
            process: None,
            pid_file: None,
            console_socket: None,
            cwd: None,
            envs: Vec::new(),
            user: Some("nobody".to_string()),
            tty: false,
            detach: false,
            id: "c1".to_string(),
            cmd: vec!["id".to_string()],
        };
        let err = execute(&opts, cmd);
        assert!(err.is_err());
    }

    #[test]
    fn stats_event_json_contains_expected_fields() -> Result<(), Box<dyn std::error::Error>> {
        let stats = CgroupStats {
            cpu_usage_usec: 100,
            memory_current_bytes: 4096,
            pids_current: 3,
            ..CgroupStats::default()
        };
        let raw = format_stats_event("ctr-1", &stats);
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed["type"], "stats");
        assert_eq!(parsed["id"], "ctr-1");
        assert_eq!(parsed["data"]["cpu"]["usage"]["total"], 100_000);
        assert_eq!(parsed["data"]["memory"]["usage"]["usage"], 4096);
        assert_eq!(parsed["data"]["pids"]["current"], 3);
        Ok(())
    }
}

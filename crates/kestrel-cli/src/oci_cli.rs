use clap::{Args, Parser, Subcommand};
use kestrel_runtime::{
    load_process_json, parse_signal, ContainerRuntime, CreateFromBundleOpts, ExecSpec,
    SimulatedContainerRuntime, OCI_RUNTIME_VERSION,
};
use std::io::Write;
use std::path::{Path, PathBuf};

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
                    }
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
            let state = with_runtime(&opts.root, simulate, |rt| rt.inspect_container(&id))?;
            println!("{}", serde_json::to_string_pretty(&state.to_oci_state_json())?);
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
            let states = with_runtime(&opts.root, simulate, |rt| rt.list_containers(true))?;
            if quiet {
                for s in states {
                    println!("{}", s.id);
                }
            } else if format == "json" {
                let list: Vec<serde_json::Value> =
                    states.iter().map(|s| s.to_oci_state_json()).collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!(
                    "{:<24} {:<8} {:<10} {:<32} CREATED",
                    "ID", "PID", "STATUS", "BUNDLE"
                );
                for s in states {
                    let pid = s.pid.map_or_else(|| "-".to_string(), |p| p.to_string());
                    let status = format!("{:?}", s.status).to_lowercase();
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
            pid_file: _,
            console_socket: _,
            cwd,
            envs,
            user,
            tty,
            detach: _,
            id,
            cmd,
        } => {
            let spec = if let Some(proc_path) = process {
                load_process_json(&proc_path)?
            } else {
                let (uid, gid) = parse_user_spec(user.as_deref());
                ExecSpec {
                    args: cmd,
                    env: envs,
                    cwd,
                    uid,
                    gid,
                    terminal: tty,
                }
            };
            let output = with_runtime(&opts.root, simulate, |rt| rt.exec_in_container(&id, spec))?;
            if !output.stdout.is_empty() {
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(&output.stdout);
                let _ = stdout.flush();
            }
            if !output.stderr.is_empty() {
                let mut stderr = std::io::stderr().lock();
                let _ = stderr.write_all(&output.stderr);
                let _ = stderr.flush();
            }
            Ok(output.exit_code)
        }
    }
}

fn parse_user_spec(raw: Option<&str>) -> (Option<u32>, Option<u32>) {
    let Some(s) = raw else {
        return (None, None);
    };
    match s.split_once(':') {
        Some((u, g)) => (u.parse::<u32>().ok(), g.parse::<u32>().ok()),
        None => (s.parse::<u32>().ok(), None),
    }
}

fn with_runtime<T, F>(
    root: &Path,
    simulate: bool,
    f: F,
) -> Result<T, Box<dyn std::error::Error>>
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

mod oci_cli;

use clap::{Parser, Subcommand};
use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ImageRef, ImageStore, Platform, RegistryClient};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, ContainerStdio, MountSpec, SecurityConfig,
    SimulatedContainerRuntime,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "kestrel",
    version,
    about = "Mini OCI container runtime CLI (namespaces, cgroups v2, overlayfs)"
)]
struct Cli {
    /// Directory for image store and container runtime state.
    #[arg(long, default_value = ".kestrel-state", global = true)]
    state_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pull an OCI image from a Distribution v2 registry.
    Pull {
        image: String,
        #[arg(long)]
        insecure_http: bool,
        /// Platform to pull, such as linux/arm64 [default: linux on the host's architecture]
        #[arg(long)]
        platform: Option<String>,
    },
    /// List locally pulled OCI images.
    Images,
    /// Remove an image from the local store, and the files that no other image or container needs.
    Rmi { image: String },
    /// Create and run a container from a locally pulled (or remote) OCI image.
    Run {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        memory: Option<String>,
        #[arg(long)]
        cpus: Option<String>,
        #[arg(long)]
        pids_max: Option<u64>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long = "env")]
        envs: Vec<String>,
        #[arg(long = "volume")]
        volumes: Vec<String>,
        #[arg(long)]
        rootless: bool,
        #[arg(long)]
        simulate: bool,
        #[arg(long)]
        insecure_http: bool,
        image: String,
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// List containers.
    Ps {
        #[arg(short, long)]
        all: bool,
        #[arg(long)]
        simulate: bool,
    },
    /// Inspect a container's OCI state JSON.
    Inspect {
        id: String,
        #[arg(long)]
        simulate: bool,
    },
    /// Print container stdout logs.
    Logs {
        id: String,
        #[arg(long)]
        simulate: bool,
    },
    /// Stop a running container.
    Stop {
        id: String,
        #[arg(long, default_value_t = 5)]
        timeout: u64,
        #[arg(long)]
        simulate: bool,
    },
    /// Delete a container and tear down its cgroup & overlayfs mount.
    Rm {
        id: String,
        #[arg(short, long)]
        force: bool,
        #[arg(long)]
        simulate: bool,
    },
    /// Run `runc`-compatible OCI lifecycle subcommands (`create`, `start`, `state`, `kill`, `delete`, `exec`, `list`, `features`).
    Oci {
        #[command(flatten)]
        opts: oci_cli::OciGlobalOpts,
        #[command(subcommand)]
        action: oci_cli::OciCommands,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    kestrel_runtime::run_helper_if_asked();
    run()
}

#[tokio::main]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let cli = Cli::parse();
    let image_store = ImageStore::open(cli.state_dir.join("images"))?;

    match cli.command {
        Commands::Pull {
            image,
            insecure_http,
            platform,
        } => {
            let img_ref = ImageRef::from_str(&image)?;
            let plat = platform
                .as_deref()
                .map_or_else(Platform::default, parse_platform);
            let client = RegistryClient::new()
                .with_platform(plat)
                .with_insecure_http(insecure_http);
            let meta = client.pull_image(&img_ref, &image_store).await?;
            println!(
                "Pulled {}\n  digest: {}\n  layers: {}\n  size:   {} bytes",
                meta.reference,
                meta.manifest_digest,
                meta.layer_digests.len(),
                meta.total_size_bytes
            );
        }
        Commands::Images => {
            let images = image_store.list_images()?;
            if images.is_empty() {
                println!("No images in local store.");
            } else {
                println!(
                    "{:<52} {:<20} {:>6} {:>10}",
                    "REFERENCE", "DIGEST", "LAYERS", "SIZE"
                );
                for img in images {
                    let short_digest = img.manifest_digest.chars().take(19).collect::<String>();
                    println!(
                        "{:<52} {:<20} {:>6} {:>10}",
                        img.reference,
                        short_digest,
                        img.layer_digests.len(),
                        img.total_size_bytes
                    );
                }
            }
        }
        Commands::Rmi { image } => {
            let img_ref = ImageRef::from_str(&image)?;
            let state_dir = cli.state_dir.join("runtime");
            #[cfg(target_os = "linux")]
            let containers = kestrel_runtime::LinuxContainerRuntime::open(state_dir)?;
            #[cfg(not(target_os = "linux"))]
            let containers = kestrel_runtime::StateStore::open(state_dir)?;
            image_store.remove_image(&img_ref, || containers.lower_dirs_in_use())?;
            println!("Removed {img_ref}");
        }
        Commands::Run {
            name,
            memory,
            cpus,
            pids_max,
            hostname,
            envs,
            volumes,
            rootless,
            simulate,
            insecure_http,
            image,
            cmd,
        } => {
            let img_ref = ImageRef::from_str(&image)?;
            // The image's files must stay until the container is recorded.
            let hold = image_store.hold().await?;
            let meta = match image_store.get_image(&img_ref) {
                Ok(m) => image_store.renew_layers(m),
                Err(_) => {
                    let client = RegistryClient::new().with_insecure_http(insecure_http);
                    client.pull_image(&img_ref, &image_store).await?
                }
            };
            let id = name.unwrap_or_else(|| {
                format!("kestrel-{}", &Uuid::new_v4().simple().to_string()[..8])
            });
            let resources =
                ResourceLimits::from_k8s_spec(cpus.as_deref(), memory.as_deref(), pids_max)?;
            let mounts = parse_volumes(&volumes)?;
            let cfg = ContainerCreateConfig {
                id: id.clone(),
                image: meta,
                command: if cmd.is_empty() { None } else { Some(cmd) },
                args: None,
                env: envs,
                cwd: None,
                hostname,
                resources,
                device_rules: Vec::new(),
                namespaces: ContainerCreateConfig::default_namespaces(),
                pid_namespace_of: None,
                network_namespace: None,
                ipc_namespace: None,
                mounts,
                readonly_rootfs: false,
                rootless,
                annotations: BTreeMap::new(),
                security: SecurityConfig::default(),
                stdio: ContainerStdio::default(),
            };
            let state = run_with_runtime(&cli.state_dir, simulate, |rt| rt.run_container(cfg))?;
            drop(hold);
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Commands::Ps { all, simulate } => {
            let states = run_with_runtime(&cli.state_dir, simulate, |rt| rt.list_containers(all))?;
            println!("{:<24} {:<10} {:<8} IMAGE", "CONTAINER ID", "STATUS", "PID");
            for s in states {
                let pid = s.pid.map_or_else(|| "-".to_string(), |p| p.to_string());
                println!(
                    "{:<24} {:<10} {:<8} {}",
                    s.id,
                    format!("{:?}", s.status).to_lowercase(),
                    pid,
                    s.image
                );
            }
        }
        Commands::Inspect { id, simulate } => {
            let state = run_with_runtime(&cli.state_dir, simulate, |rt| rt.inspect_container(&id))?;
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Commands::Logs { id, simulate } => {
            let logs = run_with_runtime(&cli.state_dir, simulate, |rt| rt.container_logs(&id))?;
            print!("{logs}");
        }
        Commands::Stop {
            id,
            timeout,
            simulate,
        } => {
            let state = run_with_runtime(&cli.state_dir, simulate, |rt| {
                rt.stop_container(&id, timeout)
            })?;
            println!("Stopped {} ({:?})", state.id, state.status);
        }
        Commands::Rm {
            id,
            force,
            simulate,
        } => {
            run_with_runtime(&cli.state_dir, simulate, |rt| {
                rt.delete_container(&id, force)
            })?;
            println!("Removed {id}");
        }
        Commands::Oci { opts, action } => {
            let code = oci_cli::execute(&opts, action)?;
            if code != 0 {
                std::process::exit(code);
            }
        }
    }

    Ok(())
}

fn run_with_runtime<T, F>(
    state_dir: &Path,
    simulate: bool,
    f: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnOnce(&dyn ContainerRuntime) -> Result<T, kestrel_runtime::RuntimeError>,
{
    #[cfg(target_os = "linux")]
    if !simulate {
        let rt = kestrel_runtime::LinuxContainerRuntime::open(state_dir.join("runtime"))?;
        return Ok(f(&rt)?);
    }
    let _ = simulate;
    let rt = SimulatedContainerRuntime::open(state_dir.join("runtime"))?;
    Ok(f(&rt)?)
}

fn parse_platform(raw: &str) -> Platform {
    match raw.split_once('/') {
        Some((os, arch)) => Platform {
            os: os.to_string(),
            architecture: arch.to_string(),
            variant: None,
        },
        None => Platform::default(),
    }
}

fn parse_volumes(vols: &[String]) -> Result<Vec<MountSpec>, Box<dyn std::error::Error>> {
    let mut mounts = Vec::new();
    for v in vols {
        let parts: Vec<&str> = v.split(':').collect();
        if parts.len() < 2 {
            return Err(format!("invalid volume spec '{v}', expected SRC:DST[:ro]").into());
        }
        let mut options = vec!["bind".to_string()];
        if parts.get(2).copied() == Some("ro") {
            options.push("ro".to_string());
        }
        mounts.push(MountSpec {
            source: parts[0].to_string(),
            destination: parts[1].to_string(),
            fs_type: "none".to_string(),
            options,
        });
    }
    Ok(mounts)
}

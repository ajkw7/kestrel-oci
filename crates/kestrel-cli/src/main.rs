use clap::{Parser, Subcommand};
use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{
    ContainerConfig, ImageRef, ImageStore, MockImageFile, MockRegistry, Platform, RegistryClient,
};
use kestrel_operator::{
    crd_manifest_json, Controller, EnvVar, KubeClient, KubeConfig, MicroWorkload,
    MicroWorkloadSpec, MockKubeServer, NamespacePolicy, ReconcileConfig, Reconciler,
    ResourceRequirements, RestartPolicy,
};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, MountSpec, SimulatedContainerRuntime,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "kestrel",
    version,
    about = "Mini OCI container runtime & Kubernetes operator (namespaces, cgroups v2, overlayfs)"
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
        #[arg(long, default_value = "linux/amd64")]
        platform: String,
    },
    /// List locally pulled OCI images.
    Images,
    /// Remove an image reference from the local store.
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
    /// Print the MicroWorkload Kubernetes CustomResourceDefinition JSON.
    Crd,
    /// Run or demonstrate the Kubernetes MicroWorkload operator.
    Operator {
        #[command(subcommand)]
        sub: OperatorCommands,
    },
}

#[derive(Subcommand)]
enum OperatorCommands {
    /// Run the operator controller against a Kubernetes API server.
    Run {
        #[arg(long)]
        kube_api: Option<String>,
        #[arg(long)]
        kube_token: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value_t = 5)]
        reconcile_interval: u64,
        #[arg(long)]
        insecure_http: bool,
        #[arg(long)]
        simulate: bool,
    },
    /// Run a self-contained demo showcasing create -> pull -> scale -> rolling update -> finalizer delete.
    Demo,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
            let plat = parse_platform(&platform);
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
                println!("{:<52} {:<20} {:>6} {:>10}", "REFERENCE", "DIGEST", "LAYERS", "SIZE");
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
            image_store.remove_image(&img_ref)?;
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
            let meta = match image_store.get_image(&img_ref) {
                Ok(m) => m,
                Err(_) => {
                    let client = RegistryClient::new().with_insecure_http(insecure_http);
                    client.pull_image(&img_ref, &image_store).await?
                }
            };
            let id = name.unwrap_or_else(|| format!("kestrel-{}", &Uuid::new_v4().simple().to_string()[..8]));
            let resources = ResourceLimits::from_k8s_spec(cpus.as_deref(), memory.as_deref(), pids_max)?;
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
                namespaces: ContainerCreateConfig::default_namespaces(),
                mounts,
                readonly_rootfs: false,
                rootless,
                annotations: BTreeMap::new(),
            };
            let state = run_with_runtime(&cli.state_dir, simulate, |rt| rt.run_container(cfg))?;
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
            let state = run_with_runtime(&cli.state_dir, simulate, |rt| rt.stop_container(&id, timeout))?;
            println!("Stopped {} ({:?})", state.id, state.status);
        }
        Commands::Rm {
            id,
            force,
            simulate,
        } => {
            run_with_runtime(&cli.state_dir, simulate, |rt| rt.delete_container(&id, force))?;
            println!("Removed {id}");
        }
        Commands::Crd => {
            println!("{}", serde_json::to_string_pretty(&crd_manifest_json())?);
        }
        Commands::Operator { sub } => match sub {
            OperatorCommands::Run {
                kube_api,
                kube_token,
                namespace,
                reconcile_interval,
                insecure_http,
                simulate,
            } => {
                let kube_cfg = match kube_api {
                    Some(url) => KubeConfig::from_url(url, kube_token),
                    None => KubeConfig::from_in_cluster()?,
                };
                let kube = KubeClient::new(kube_cfg);
                let registry = RegistryClient::new().with_insecure_http(insecure_http);
                let rec_cfg = ReconcileConfig {
                    resync_interval: Duration::from_secs(reconcile_interval),
                    ..ReconcileConfig::default()
                };
                let (_tx, rx) = watch::channel(false);

                #[cfg(target_os = "linux")]
                if !simulate {
                    let rt = Arc::new(kestrel_runtime::LinuxContainerRuntime::open(
                        cli.state_dir.join("runtime"),
                    )?);
                    let reconciler = Arc::new(Reconciler::new(kube.clone(), registry, image_store, rt, rec_cfg));
                    let ctrl = Controller::new(kube, reconciler, namespace, Duration::from_secs(reconcile_interval));
                    ctrl.run(rx).await?;
                    return Ok(());
                }

                let _ = simulate;
                let rt = Arc::new(SimulatedContainerRuntime::open(cli.state_dir.join("runtime"))?);
                let reconciler = Arc::new(Reconciler::new(kube.clone(), registry, image_store, rt, rec_cfg));
                let ctrl = Controller::new(kube, reconciler, namespace, Duration::from_secs(reconcile_interval));
                ctrl.run(rx).await?;
            }
            OperatorCommands::Demo => {
                run_operator_demo().await?;
            }
        },
    }

    Ok(())
}

fn run_with_runtime<T, F>(state_dir: &Path, simulate: bool, f: F) -> Result<T, Box<dyn std::error::Error>>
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

async fn run_operator_demo() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Kestrel Mini Container Runtime & Kubernetes Operator Demo ===");

    let (registry, reg_handle) = MockRegistry::start(true).await?;
    registry
        .publish_image(
            "kestrel/api",
            "1.0",
            ContainerConfig {
                entrypoint: Some(vec!["/bin/kestrel-api".to_string()]),
                env: Some(vec!["APP_NAME=kestrel-api".to_string()]),
                ..ContainerConfig::default()
            },
            vec![
                vec![MockImageFile::text("etc/os-release", "KestrelOS 1.0\n")],
                vec![MockImageFile::text("app/release", "1.0\n")],
            ],
        )
        .await?;
    registry
        .publish_image(
            "kestrel/api",
            "2.0",
            ContainerConfig {
                entrypoint: Some(vec!["/bin/kestrel-api".to_string()]),
                env: Some(vec!["APP_NAME=kestrel-api".to_string()]),
                ..ContainerConfig::default()
            },
            vec![
                vec![MockImageFile::text("etc/os-release", "KestrelOS 1.0\n")],
                vec![MockImageFile::text("app/release", "2.0\n")],
            ],
        )
        .await?;

    let (kube_srv, kube_handle) = MockKubeServer::start().await?;
    let kube = KubeClient::new(KubeConfig::from_url(kube_srv.base_url(), None));
    let tmp = tempfile::TempDir::new()?;
    let store = ImageStore::open(tmp.path().join("images"))?;
    let runtime = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let reconciler = Arc::new(Reconciler::new(
        kube.clone(),
        RegistryClient::new().with_insecure_http(true),
        store,
        Arc::clone(&runtime),
        ReconcileConfig::default(),
    ));

    let img_v1 = format!("{}/kestrel/api:1.0", registry.registry_host());
    let img_v2 = format!("{}/kestrel/api:2.0", registry.registry_host());

    println!("[1/5] Started mock OCI registry (Bearer auth) at {}", registry.addr());
    println!("[2/5] Started mock Kubernetes API server at {}", kube_srv.base_url());

    let wl = MicroWorkload::new(
        "default",
        "demo-api",
        MicroWorkloadSpec {
            image: img_v1,
            replicas: 2,
            command: None,
            args: None,
            env: vec![EnvVar {
                name: "LOG_LEVEL".to_string(),
                value: "info".to_string(),
            }],
            hostname_prefix: Some("demo-api".to_string()),
            resources: ResourceRequirements {
                cpu: Some("500m".to_string()),
                memory: Some("256Mi".to_string()),
                pids_max: Some(64),
            },
            namespaces: NamespacePolicy::default(),
            restart_policy: RestartPolicy::Always,
            volumes: Vec::new(),
        },
    );
    kube.create_workload("default", &wl).await?;
    let _ = reconciler.reconcile("default", "demo-api").await?;
    let _ = reconciler.reconcile("default", "demo-api").await?;
    println!(
        "[3/5] Created MicroWorkload default/demo-api (v1.0, replicas=2) -> {} running",
        runtime.list_containers(false)?.len()
    );

    // Scale 2 -> 3 -> 1.
    let mut wl_state = kube.get_workload("default", "demo-api").await?.ok_or("missing")?;
    wl_state.spec.replicas = 3;
    kube.update_workload("default", &wl_state).await?;
    let _ = reconciler.reconcile("default", "demo-api").await?;
    let count_up = runtime.list_containers(false)?.len();

    let mut wl_state = kube.get_workload("default", "demo-api").await?.ok_or("missing")?;
    wl_state.spec.replicas = 1;
    kube.update_workload("default", &wl_state).await?;
    let _ = reconciler.reconcile("default", "demo-api").await?;
    let count_down = runtime.list_containers(false)?.len();
    println!("[4/5] Scaled 2 -> {count_up} -> {count_down} replicas");

    // Rolling update v1.0 -> v2.0.
    let mut wl_state = kube.get_workload("default", "demo-api").await?.ok_or("missing")?;
    wl_state.spec.image = img_v2;
    kube.update_workload("default", &wl_state).await?;
    let _ = reconciler.reconcile("default", "demo-api").await?;
    let rolled = runtime.list_containers(false)?;
    println!(
        "      Rolling update complete -> container {} running image {}",
        rolled[0].id, rolled[0].image
    );

    // Finalizer-protected deletion.
    kube.delete_workload("default", "demo-api").await?;
    let _ = reconciler.reconcile("default", "demo-api").await?;
    let remaining = runtime.list_containers(true)?.len();
    let cr_exists = kube.get_workload("default", "demo-api").await?.is_some();
    println!(
        "[5/5] Finalizer cleanup complete -> remaining containers={remaining}, CRD exists={cr_exists}"
    );
    println!("=== Demo succeeded ===");

    reg_handle.abort();
    kube_handle.abort();
    Ok(())
}

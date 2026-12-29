use clap::Parser;
use kestrel_cgroups::parse_memory_bytes;
use kestrel_daemon::{
    start_server_with_cri, CniConfig, KestrelCriService, KestrelRuntimeService, ListenEndpoint,
    RuntimeBackend,
};
use kestrel_oci::ImageStore;
use kestrel_runtime::SimulatedContainerRuntime;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "kestreld",
    version,
    about = "Kestrel OCI gRPC node runtime daemon (namespaces, cgroups v2, overlayfs, CRI runtime.v1)"
)]
struct Cli {
    /// Directory for image store and container runtime state.
    #[arg(long, default_value = ".kestrel-state")]
    state_dir: PathBuf,

    /// Listen endpoint (unix:///path/to.sock or tcp://host:port).
    #[arg(long)]
    listen: Option<String>,

    /// Use cross-platform simulated runtime backend instead of Linux namespaces.
    #[arg(long)]
    simulate: bool,

    /// Disable the Kubernetes CRI runtime.v1 gRPC services.
    #[arg(long)]
    disable_cri: bool,

    /// Allow insecure HTTP registry pulls for CRI ImageService/CreateContainer.
    #[arg(long)]
    cri_insecure_http: bool,

    /// Let setuid programs and file capabilities work in the containers of pods, except those with
    /// `allowPrivilegeEscalation: false`. Without this, they work in none.
    #[arg(long)]
    allow_privilege_escalation: bool,

    /// Keep only about this much of each of stdout and stderr of a container, such as 100Mi, and lose
    /// older output. For new containers of the native API and the operator; kubelet limits the logs of
    /// pods. Without this, all output is kept until the container is deleted.
    #[arg(long, value_name = "SIZE", value_parser = parse_memory_bytes, conflicts_with = "simulate")]
    container_log_limit: Option<u64>,

    /// Directory with the CNI network configuration for pods. The first valid file, by name, counts.
    #[arg(long, default_value = "/etc/cni/net.d", conflicts_with = "simulate")]
    cni_conf_dir: PathBuf,

    /// Directories with CNI plugins, separated by commas.
    #[arg(
        long,
        default_value = "/opt/cni/bin",
        value_delimiter = ',',
        conflicts_with = "simulate"
    )]
    cni_bin_dir: Vec<PathBuf>,

    /// Seconds that one run of a CNI plugin may take.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600), conflicts_with = "simulate")]
    cni_timeout: u64,

    /// Directory in which the network namespaces of pods are pinned.
    #[arg(long, default_value = "/run/netns", conflicts_with = "simulate")]
    netns_dir: PathBuf,
}

fn default_listen(simulate: bool) -> &'static str {
    #[cfg(target_os = "linux")]
    if !simulate {
        return "unix:///run/kestrel/kestreld.sock";
    }
    let _ = simulate;
    "tcp://127.0.0.1:50051"
}

fn open_backend(
    state_dir: &std::path::Path,
    simulate: bool,
    log_limit: Option<u64>,
) -> Result<RuntimeBackend, Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    if !simulate {
        let mut rt = kestrel_runtime::LinuxContainerRuntime::open(state_dir.join("runtime"))?;
        if let Some(bytes) = log_limit {
            rt = rt.with_log_limit(bytes)?;
        }
        return Ok(RuntimeBackend::Linux(Arc::new(rt)));
    }
    if !simulate && log_limit.is_some() {
        return Err("--container-log-limit only works on Linux".into());
    }
    let rt = SimulatedContainerRuntime::open(state_dir.join("runtime"))?;
    Ok(RuntimeBackend::Simulated(Arc::new(rt)))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    kestrel_runtime::run_helper_if_asked();
    serve()
}

#[tokio::main]
async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let cli = Cli::parse();
    let listen_raw = cli
        .listen
        .as_deref()
        .unwrap_or_else(|| default_listen(cli.simulate));
    let endpoint = ListenEndpoint::parse(listen_raw)?;

    let image_store = ImageStore::open(cli.state_dir.join("images"))?;
    let backend = open_backend(&cli.state_dir, cli.simulate, cli.container_log_limit)?;
    let mode = backend.mode_name();
    let svc = KestrelRuntimeService::new(image_store.clone(), backend.clone());
    let cri_svc = if cli.disable_cri {
        None
    } else {
        let mut cri = KestrelCriService::new(
            image_store,
            backend,
            cli.state_dir.join("cri"),
            cli.cri_insecure_http,
        )
        .with_new_privileges(cli.allow_privilege_escalation);
        if !cli.simulate {
            cri = cri.with_cni(CniConfig {
                conf_dir: cli.cni_conf_dir,
                bin_dirs: cli.cni_bin_dir,
                netns_dir: cli.netns_dir,
                timeout: Duration::from_secs(cli.cni_timeout),
            });
        }
        cri.clean_up_unfinished();
        cri.check_pod_networks();
        Some(cri)
    };

    let (tx, rx) = watch::channel(false);
    let (bound, handle) = start_server_with_cri(endpoint, svc, cri_svc, rx).await?;

    println!("kestreld listening on {bound} (mode={mode})");
    let _ = std::io::stdout().flush();

    let _ = tokio::signal::ctrl_c().await;
    let _ = tx.send(true);
    handle.await??;
    Ok(())
}

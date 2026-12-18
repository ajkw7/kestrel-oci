use clap::Parser;
use kestrel_daemon::{
    start_server_with_cri, KestrelCriService, KestrelRuntimeService, ListenEndpoint, RuntimeBackend,
};
use kestrel_oci::ImageStore;
use kestrel_runtime::SimulatedContainerRuntime;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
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
) -> Result<RuntimeBackend, Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    if !simulate {
        let rt = kestrel_runtime::LinuxContainerRuntime::open(state_dir.join("runtime"))?;
        return Ok(RuntimeBackend::Linux(Arc::new(rt)));
    }
    let _ = simulate;
    let rt = SimulatedContainerRuntime::open(state_dir.join("runtime"))?;
    Ok(RuntimeBackend::Simulated(Arc::new(rt)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let cli = Cli::parse();
    let listen_raw = cli
        .listen
        .as_deref()
        .unwrap_or_else(|| default_listen(cli.simulate));
    let endpoint = ListenEndpoint::parse(listen_raw)?;

    let image_store = ImageStore::open(cli.state_dir.join("images"))?;
    let backend = open_backend(&cli.state_dir, cli.simulate)?;
    let mode = backend.mode_name();
    let svc = KestrelRuntimeService::new(image_store.clone(), backend.clone());
    let cri_svc = if cli.disable_cri {
        None
    } else {
        Some(KestrelCriService::new(
            image_store,
            backend,
            cli.state_dir.join("cri"),
            cli.cri_insecure_http,
        ))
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

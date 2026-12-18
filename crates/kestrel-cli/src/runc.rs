mod oci_cli;

use clap::Parser;
use oci_cli::RuncCli;
use tracing_subscriber::EnvFilter;

fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    let cli = RuncCli::parse();
    match oci_cli::execute(&cli.opts, cli.command) {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            eprintln!("kestrel-runc error: {err}");
            std::process::exit(1);
        }
    }
}

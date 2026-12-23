mod oci_cli;
mod runc_log;

use clap::Parser;
use oci_cli::{OciGlobalOpts, RuncCli};
use runc_log::{LogFormat, RuncLog};
use tracing_subscriber::EnvFilter;

fn main() {
    kestrel_runtime::run_helper_if_asked();
    let cli = RuncCli::parse();
    let log = match set_up_logging(&cli.opts) {
        Ok(log) => log,
        Err(err) => {
            eprintln!("kestrel-runc error: {err}");
            std::process::exit(1);
        }
    };
    match oci_cli::execute(&cli.opts, cli.command) {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            if let Some(log) = log {
                log.error(&err.to_string());
            }
            eprintln!("kestrel-runc error: {err}");
            std::process::exit(1);
        }
    }
}

/// Log to the file of `--log`, or else to stderr.
fn set_up_logging(opts: &OciGlobalOpts) -> Result<Option<RuncLog>, String> {
    let format = LogFormat::parse(&opts.log_format)?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let Some(path) = opts
        .log
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
    else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
        return Ok(None);
    };
    let log = RuncLog::open(path, format)?;
    log.collect_events(filter)
        .map_err(|err| format!("open log {}: {err}", path.display()))?;
    Ok(Some(log))
}

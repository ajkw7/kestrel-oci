//! The helper of `LinuxContainerRuntime` and nothing else, for `LinuxContainerRuntime::with_helper`. The
//! tests use it, as a test program cannot be its own helper. `kestreld`, `kestrel` and `kestrel-runc` can,
//! and do not need this.

fn main() {
    kestrel_runtime::run_helper_if_asked();
    eprintln!("kestrel-init is started by programs that run containers, not by hand");
    std::process::exit(1);
}

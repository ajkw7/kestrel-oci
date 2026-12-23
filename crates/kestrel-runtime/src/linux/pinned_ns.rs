//! Namespaces that outlive the process that made them.
//!
//! A namespace is pinned by bind-mounting it onto a file, as `ip netns` and containerd do. That
//! needs no process, which could be killed, and no open descriptor, which would be lost when the
//! daemon restarts. CNI plugins take the path of that file as well.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::linux::syscall;
use crate::{RuntimeError, SHM_OPTIONS};

/// Create a network namespace whose loopback interface is up, and pin it at `path`, which must not
/// exist yet.
pub fn create_network(path: &Path) -> Result<(), RuntimeError> {
    pin(path, libc::CLONE_NEWNET, "net", syscall::bring_up_loopback)
}

/// Create an IPC namespace and pin it at `path`, and mount a file system for its `/dev/shm` at
/// `shm`. Neither may exist yet.
pub fn create_ipc(path: &Path, shm: &Path) -> Result<(), RuntimeError> {
    pin(path, libc::CLONE_NEWIPC, "ipc", || Ok(()))?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let mounted = fs::create_dir(shm)
        .map_err(|source| to_error(shm, source))
        .and_then(|()| syscall::mount(Some("shm"), shm, Some("tmpfs"), flags, Some(SHM_OPTIONS)));
    if mounted.is_err() {
        let _ = delete_ipc(path, shm);
    }
    mounted
}

/// Remove what `create_ipc` made, as far as it is there. Containers that still run keep it.
pub fn delete_ipc(path: &Path, shm: &Path) -> Result<(), RuntimeError> {
    // A daemon that was killed while it started the pod may have mounted nothing.
    match syscall::umount2(shm, libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) {
        Err(RuntimeError::Syscall { ref source, .. })
            if matches!(source.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) => {}
        result => result?,
    }
    // This does not remove files, so nothing is lost if it is still mounted after all.
    match fs::remove_dir(shm) {
        Err(source) if source.kind() != ErrorKind::NotFound => return Err(to_error(shm, source)),
        _ => {}
    }
    delete(path)
}

fn to_error(path: &Path, source: std::io::Error) -> RuntimeError {
    RuntimeError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Create a namespace of the kind `flag`, `name` in `/proc/*/ns`, and pin it at `path`. `set_up`
/// runs inside it.
fn pin(
    path: &Path,
    flag: libc::c_int,
    name: &str,
    set_up: fn() -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|source| to_error(path, source))?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(path)
        .map_err(|source| to_error(path, source))?;

    // Only the calling thread changes namespace, so use one that ends here.
    let target = path.to_path_buf();
    let namespace = format!("/proc/thread-self/ns/{name}");
    let pin = move || -> Result<(), RuntimeError> {
        syscall::unshare(flag)?;
        set_up()?;
        syscall::mount(Some(&namespace), &target, None, libc::MS_BIND, None)
    };
    let pinned = std::thread::spawn(pin).join().unwrap_or_else(|_| {
        Err(RuntimeError::InvalidState(format!(
            "creating a namespace of type '{name}' failed"
        )))
    });
    if pinned.is_err() {
        let _ = fs::remove_file(path);
    }
    pinned
}

/// Remove the pin at `path`. After a restart of the node only the file may be left, or nothing.
pub fn delete(path: &Path) -> Result<(), RuntimeError> {
    if syscall::is_namespace(path) {
        syscall::umount2(path, libc::MNT_DETACH)?;
    }
    match fs::remove_file(path) {
        Err(source) if source.kind() != ErrorKind::NotFound => Err(to_error(path, source)),
        _ => Ok(()),
    }
}

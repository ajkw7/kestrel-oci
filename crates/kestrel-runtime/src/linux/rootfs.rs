use std::env;
use std::fs;
use std::path::Path;

use crate::linux::syscall;
use crate::spec::MountSpec;
use crate::RuntimeError;

/// Prepare container rootfs mounts, bind mounts, `/proc`, `/sys`, `/dev`, and execute `pivot_root`.
pub fn setup_container_rootfs(
    merged_rootfs: &Path,
    mounts: &[MountSpec],
    readonly: bool,
) -> Result<(), RuntimeError> {
    // 1. Make mount propagation private so container mounts never leak to host.
    syscall::mount(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)?;

    // 2. Bind-mount merged_rootfs onto itself (required by pivot_root).
    let rootfs_str = merged_rootfs.display().to_string();
    syscall::mount(
        Some(&rootfs_str),
        merged_rootfs,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )?;

    // 3. Apply user-supplied bind mounts inside merged_rootfs.
    for m in mounts {
        let rel = m.destination.trim_start_matches('/');
        let target = merged_rootfs.join(rel);
        let src = Path::new(&m.source);
        if src.is_dir() {
            fs::create_dir_all(&target).map_err(|source| RuntimeError::Io {
                path: target.display().to_string(),
                source,
            })?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|source| RuntimeError::Io {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
            if !target.exists() {
                fs::write(&target, "").map_err(|source| RuntimeError::Io {
                    path: target.display().to_string(),
                    source,
                })?;
            }
        }

        syscall::mount(Some(&m.source), &target, None, libc::MS_BIND | libc::MS_REC, None)?;
        if m.options.iter().any(|o| o == "ro") {
            syscall::mount(
                None,
                &target,
                None,
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                None,
            )?;
        }
    }

    // 4. Mount essential virtual filesystems.
    let proc_dir = merged_rootfs.join("proc");
    create_dir(&proc_dir)?;
    syscall::mount(Some("proc"), &proc_dir, Some("proc"), 0, None)?;

    let sys_dir = merged_rootfs.join("sys");
    create_dir(&sys_dir)?;
    syscall::mount(
        Some("sysfs"),
        &sys_dir,
        Some("sysfs"),
        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;

    let dev_dir = merged_rootfs.join("dev");
    create_dir(&dev_dir)?;
    syscall::mount(
        Some("tmpfs"),
        &dev_dir,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_STRICTATIME,
        Some("mode=755,size=65536k"),
    )?;

    let devpts_dir = dev_dir.join("pts");
    create_dir(&devpts_dir)?;
    syscall::mount(
        Some("devpts"),
        &devpts_dir,
        Some("devpts"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    )?;

    for dev_node in ["null", "zero", "random", "urandom", "tty"] {
        let host_node = Path::new("/dev").join(dev_node);
        if host_node.exists() {
            let target_node = dev_dir.join(dev_node);
            let _ = fs::write(&target_node, "");
            let _ = syscall::mount(
                Some(&host_node.display().to_string()),
                &target_node,
                None,
                libc::MS_BIND,
                None,
            );
        }
    }

    // 5. Pivot root into merged_rootfs and lazily unmount the old host root.
    let put_old = merged_rootfs.join(".pivot_old");
    create_dir(&put_old)?;
    syscall::pivot_root(merged_rootfs, &put_old)?;
    env::set_current_dir("/").map_err(|source| RuntimeError::Io {
        path: "/".to_string(),
        source,
    })?;
    syscall::umount2(Path::new("/.pivot_old"), libc::MNT_DETACH)?;
    let _ = fs::remove_dir("/.pivot_old");

    if readonly {
        syscall::mount(
            None,
            Path::new("/"),
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            None,
        )?;
    }

    Ok(())
}

fn create_dir(path: &Path) -> Result<(), RuntimeError> {
    fs::create_dir_all(path).map_err(|source| RuntimeError::Io {
        path: path.display().to_string(),
        source,
    })
}

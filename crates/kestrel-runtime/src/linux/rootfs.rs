use std::env;
use std::fs;
use std::path::Path;

use crate::linux::syscall;
use crate::spec::MountSpec;
use crate::RuntimeError;

/// Parse OCI mount `options` into a Linux `mount(2)` bitmask and comma-separated data string.
fn parse_mount_options(options: &[String]) -> (libc::c_ulong, Option<String>) {
    let mut flags: libc::c_ulong = 0;
    let mut data: Vec<&str> = Vec::new();
    for opt in options {
        match opt.as_str() {
            "ro" => flags |= libc::MS_RDONLY,
            "rw" => flags &= !libc::MS_RDONLY,
            "nosuid" => flags |= libc::MS_NOSUID,
            "noexec" => flags |= libc::MS_NOEXEC,
            "nodev" => flags |= libc::MS_NODEV,
            "relatime" => flags |= libc::MS_RELATIME,
            "strictatime" => flags |= libc::MS_STRICTATIME,
            "noatime" => flags |= libc::MS_NOATIME,
            "nodiratime" => flags |= libc::MS_NODIRATIME,
            "sync" => flags |= libc::MS_SYNCHRONOUS,
            "dirsync" => flags |= libc::MS_DIRSYNC,
            "bind" => flags |= libc::MS_BIND,
            "rbind" => flags |= libc::MS_BIND | libc::MS_REC,
            "remount" => flags |= libc::MS_REMOUNT,
            "private" => flags |= libc::MS_PRIVATE,
            "rprivate" => flags |= libc::MS_PRIVATE | libc::MS_REC,
            "slave" => flags |= libc::MS_SLAVE,
            "rslave" => flags |= libc::MS_SLAVE | libc::MS_REC,
            "shared" => flags |= libc::MS_SHARED,
            "rshared" => flags |= libc::MS_SHARED | libc::MS_REC,
            "defaults" | "" => {}
            other => data.push(other),
        }
    }
    let data_opt = if data.is_empty() {
        None
    } else {
        Some(data.join(","))
    };
    (flags, data_opt)
}

/// Prepare container rootfs mounts, bind mounts, `/proc`, `/sys`, `/dev`, `maskedPaths`,
/// `readonlyPaths`, and execute `pivot_root`.
pub fn setup_container_rootfs(
    merged_rootfs: &Path,
    mounts: &[MountSpec],
    readonly: bool,
    masked_paths: &[String],
    readonly_paths: &[String],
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

    let has_mount_dest = |dest: &str| mounts.iter().any(|m| m.destination == dest);

    // 3. Apply OCI/user-supplied mounts inside merged_rootfs.
    for m in mounts {
        let rel = m.destination.trim_start_matches('/');
        if rel.is_empty() {
            continue;
        }
        let target = merged_rootfs.join(rel);
        let (flags, data) = parse_mount_options(&m.options);
        let is_bind = (flags & libc::MS_BIND) != 0 || m.fs_type == "bind" || m.fs_type == "none";

        if is_bind {
            let src = Path::new(&m.source);
            if src.is_dir() {
                create_dir(&target)?;
            } else {
                if let Some(parent) = target.parent() {
                    create_dir(parent)?;
                }
                if !target.exists() {
                    fs::write(&target, "").map_err(|source| RuntimeError::Io {
                        path: target.display().to_string(),
                        source,
                    })?;
                }
            }
            let bind_flags = if (flags & libc::MS_REC) != 0 {
                libc::MS_BIND | libc::MS_REC
            } else {
                libc::MS_BIND
            };
            syscall::mount(Some(&m.source), &target, None, bind_flags, None)?;
            if (flags & libc::MS_RDONLY) != 0 {
                syscall::mount(
                    None,
                    &target,
                    None,
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                    None,
                )?;
            }
        } else {
            create_dir(&target)?;
            let fs_type = if m.fs_type.is_empty() {
                None
            } else {
                Some(m.fs_type.as_str())
            };
            let source = if m.source.is_empty() {
                fs_type
            } else {
                Some(m.source.as_str())
            };
            syscall::mount(source, &target, fs_type, flags, data.as_deref())?;
        }
    }

    // 4. Mount essential virtual filesystems if not already specified in `mounts`.
    if !has_mount_dest("/proc") {
        let proc_dir = merged_rootfs.join("proc");
        create_dir(&proc_dir)?;
        syscall::mount(Some("proc"), &proc_dir, Some("proc"), 0, None)?;
    }

    if !has_mount_dest("/sys") {
        let sys_dir = merged_rootfs.join("sys");
        create_dir(&sys_dir)?;
        syscall::mount(
            Some("sysfs"),
            &sys_dir,
            Some("sysfs"),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            None,
        )?;
    }

    let dev_dir = merged_rootfs.join("dev");
    if !has_mount_dest("/dev") {
        create_dir(&dev_dir)?;
        syscall::mount(
            Some("tmpfs"),
            &dev_dir,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_STRICTATIME,
            Some("mode=755,size=65536k"),
        )?;
    }

    if !has_mount_dest("/dev/pts") {
        let devpts_dir = dev_dir.join("pts");
        create_dir(&devpts_dir)?;
        syscall::mount(
            Some("devpts"),
            &devpts_dir,
            Some("devpts"),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )?;
    }

    for dev_node in ["null", "zero", "full", "random", "urandom", "tty"] {
        let host_node = Path::new("/dev").join(dev_node);
        let target_node = dev_dir.join(dev_node);
        if host_node.exists() && !target_node.exists() {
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

    // 6. Apply OCI `maskedPaths`.
    for mp in masked_paths {
        let p = Path::new(mp);
        if !p.exists() {
            continue;
        }
        if p.is_dir() {
            let _ = syscall::mount(
                Some("tmpfs"),
                p,
                Some("tmpfs"),
                libc::MS_RDONLY,
                Some("size=0"),
            );
        } else {
            let _ = syscall::mount(Some("/dev/null"), p, None, libc::MS_BIND, None);
        }
    }

    // 7. Apply OCI `readonlyPaths`.
    for rp in readonly_paths {
        let p = Path::new(rp);
        if !p.exists() {
            continue;
        }
        let _ = syscall::mount(Some(rp), p, None, libc::MS_BIND | libc::MS_REC, None);
        let _ = syscall::mount(
            None,
            p,
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            None,
        );
    }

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

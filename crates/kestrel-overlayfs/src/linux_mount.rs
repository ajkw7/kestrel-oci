#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::options::{OverlayLayout, MAX_MOUNT_DATA};
use crate::{OverlayBackend, OverlayError};

/// Real Linux kernel OverlayFS backend using `mount(2)` and `umount2(2)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxOverlayBackend;

/// Layers may hold any device node, which must not open the host's devices to a container. Nor may
/// setuid files and file capabilities give anything to other users who can reach the mount.
/// A container that may gain privileges drops `nosuid` in its own mount namespace. The others lose
/// nothing by it, as they run with `no_new_privs`. It even lets them run
/// programs with a capability they lack, which the kernel otherwise refuses with `EPERM`.
const MOUNT_FLAGS: libc::c_ulong = libc::MS_NODEV | libc::MS_NOSUID;

impl OverlayBackend for LinuxOverlayBackend {
    fn mount(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        // `trusted.*` attributes cannot be set in one, so layers use `user.overlay.*`.
        let suffix = if in_user_namespace() {
            ",userxattr"
        } else {
            ""
        };
        let mut options = layout.build_mount_options()? + suffix;
        // Open until the file system is mounted.
        let mut layers = Vec::new();
        if options.len() > MAX_MOUNT_DATA {
            let short = layout.rename_layers(|dir| {
                let layer = File::options()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                    .open(dir)
                    .map_err(|source| OverlayError::Io {
                        path: dir.display().to_string(),
                        source,
                    })?;
                let name = format!("/proc/self/fd/{}", layer.as_raw_fd());
                layers.push(layer);
                Ok(name.into())
            })?;
            options = short.build_mount_options()? + suffix;
        }
        let is_new = !layout.upper_dir.exists();
        for dir in [&layout.upper_dir, &layout.work_dir, &layout.merged_dir] {
            fs::create_dir_all(dir).map_err(|source| OverlayError::Io {
                path: dir.display().to_string(),
                source,
            })?;
        }

        if is_new {
            // The container's `/` gets this mode, whatever the daemon's umask is.
            let mode = fs::Permissions::from_mode(0o755);
            fs::set_permissions(&layout.upper_dir, mode).map_err(|source| OverlayError::Io {
                path: layout.upper_dir.display().to_string(),
                source,
            })?;
        }

        let source_c = cstring("overlay")?;
        let target_c = cstring(&layout.merged_dir.display().to_string())?;
        let fstype_c = cstring("overlay")?;
        let data_c = cstring(&options)?;

        // SAFETY: All CStrings are valid, NUL-terminated, and live for the duration of the syscall.
        let rc = unsafe {
            libc::mount(
                source_c.as_ptr(),
                target_c.as_ptr(),
                fstype_c.as_ptr(),
                MOUNT_FLAGS,
                data_c.as_ptr().cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            return Err(OverlayError::MountFailed {
                target: layout.merged_dir.display().to_string(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    fn unmount(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        let merged: &Path = &layout.merged_dir;
        let failed = |source| OverlayError::UnmountFailed {
            target: merged.display().to_string(),
            source,
        };
        let target_c = cstring(&merged.display().to_string())?;

        // There may be none, as after a reboot, or several on top of each other.
        while is_mounted(merged).map_err(failed)? {
            // SAFETY: `target_c` is a valid NUL-terminated path string.
            let rc = unsafe { libc::umount2(target_c.as_ptr(), libc::MNT_DETACH) };
            if rc != 0 {
                return Err(failed(io::Error::last_os_error()));
            }
        }
        Ok(())
    }
}

/// Whether an overlay is mounted on `dir`. Unlike a mount of the same file system, it always has
/// another device number than the directory around it.
fn is_mounted(dir: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        meta => meta?,
    };
    let around = fs::symlink_metadata(dir.parent().unwrap_or(dir))?;
    Ok(meta.dev() != around.dev())
}

/// Whether `dir` carries the kernel's opaque marker, which hides the layers below it.
pub(crate) fn has_opaque_xattr(dir: &Path) -> bool {
    let Ok(dir_c) = cstring(&dir.display().to_string()) else {
        return false;
    };
    // The second one is for overlays mounted in a user namespace.
    [c"trusted.overlay.opaque", c"user.overlay.opaque"]
        .iter()
        .any(|name| {
            let mut value = [0u8; 1];
            // SAFETY: the path and name are NUL-terminated and `value` is one writable byte.
            let n = unsafe {
                libc::lgetxattr(
                    dir_c.as_ptr(),
                    name.as_ptr(),
                    value.as_mut_ptr().cast::<libc::c_void>(),
                    value.len(),
                )
            };
            n == 1 && value == *b"y"
        })
}

/// Whether this process is in a user namespace other than the initial one, which maps all IDs.
fn in_user_namespace() -> bool {
    fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|map| !map.split_whitespace().eq(["0", "0", "4294967295"]))
}

fn cstring(value: &str) -> Result<CString, OverlayError> {
    CString::new(value).map_err(|_| OverlayError::InvalidMountString(value.to_string()))
}

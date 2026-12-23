//! Filesystem operations for unpacked layers, in the form the kernel's OverlayFS expects.
//!
//! Without root, ownership is not applied and `trusted.*` attributes cannot be set. Markers the
//! kernel form cannot represent then stay as OCI `.wh.` files, which the simulated overlay reads.
//! Root of a user namespace cannot set `trusted.*` either, but can mount overlays with `userxattr`,
//! which read `user.overlay.*` instead.
#![cfg_attr(target_os = "linux", allow(unsafe_code))]

use std::fs;
use std::io;
use std::path::Path;

use crate::store::{FileAttrs, SpecialFile};

#[cfg(target_os = "linux")]
pub fn is_privileged() -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(target_os = "linux"))]
pub fn is_privileged() -> bool {
    false
}

#[cfg(unix)]
pub fn make_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub fn make_private(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Write everything below `dir` to the disk. All of the file system is, which takes one call instead
/// of one per file. Layers are only mounted on Linux, so other systems go without.
#[cfg(target_os = "linux")]
pub fn sync_tree(dir: &Path) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let dir = fs::File::open(dir)?;
    // SAFETY: the descriptor is open for as long as `dir` lives.
    match unsafe { libc::syncfs(dir.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn sync_tree(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Make changes to the names in `dir` last. Other systems than Unix do not need or offer this.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(unix) {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Like `fs::remove_dir_all`, but also deletes what is in directories that are read-only to their
/// owner, this user.
pub fn remove_tree(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            make_dirs_writable(dir).map_err(|_| err)?;
            fs::remove_dir_all(dir)
        }
        result => result,
    }
}

/// Neither `dir` nor anything in it is followed if it is a link.
#[cfg(unix)]
fn make_dirs_writable(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() {
            continue;
        }
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode | 0o700))?;
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                dirs.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_dirs_writable(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32, privileged: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Without root the files belong to the user pulling the image, who must be able to read and
    // later remove them.
    let owner_bits = match (privileged, fs::symlink_metadata(path)?.is_dir()) {
        (true, _) => 0,
        (false, true) => 0o700,
        (false, false) => 0o600,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode | owner_bits))
}

#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: u32, _privileged: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn set_owner(path: &Path, attrs: FileAttrs, privileged: bool) -> io::Result<()> {
    if !privileged {
        return Ok(());
    }
    let id =
        |v: u64| u32::try_from(v).map_err(|_| io::Error::other(format!("id {v} out of range")));
    std::os::unix::fs::lchown(path, Some(id(attrs.uid)?), Some(id(attrs.gid)?)).map_err(|err| {
        if err.kind() == io::ErrorKind::InvalidInput {
            // Giving the file to root instead could turn it into a setuid-root program.
            let (uid, gid) = (attrs.uid, attrs.gid);
            return io::Error::other(format!(
                "owner {uid}:{gid} is not mapped in this user namespace"
            ));
        }
        err
    })
}

#[cfg(not(unix))]
pub fn set_owner(_path: &Path, _attrs: FileAttrs, _privileged: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Symlinks are skipped on non-Unix platforms, where creating them needs extra rights.
#[cfg(not(unix))]
pub fn symlink(_target: &Path, _link: &Path) -> io::Result<()> {
    Ok(())
}

/// Create a device or FIFO that nobody may open yet. Does not follow a link at `path`, but fails.
#[cfg(target_os = "linux")]
pub fn make_node(path: &Path, node: SpecialFile) -> io::Result<()> {
    let (kind, major, minor) = match node {
        SpecialFile::Char(major, minor) => (libc::S_IFCHR, major, minor),
        SpecialFile::Block(major, minor) => (libc::S_IFBLK, major, minor),
        SpecialFile::Fifo => (libc::S_IFIFO, 0, 0),
    };
    let path_c = cstring(path)?;
    // SAFETY: `path_c` is a valid NUL-terminated path.
    match unsafe { libc::mknod(path_c.as_ptr(), kind, libc::makedev(major, minor)) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn make_node(_path: &Path, _node: SpecialFile) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Set the file capabilities of the file at `path` itself. A later `chown` or write clears them.
#[cfg(target_os = "linux")]
pub fn set_capability(path: &Path, value: &[u8]) -> io::Result<()> {
    set_xattr(path, c"security.capability", value)
}

#[cfg(not(target_os = "linux"))]
pub fn set_capability(_path: &Path, _value: &[u8]) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Hide `path` in the layers below: a 0:0 character device for the kernel.
pub fn create_whiteout(path: &Path, privileged: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let path_c = cstring(path)?;
        // SAFETY: `path_c` is a valid NUL-terminated path.
        if unsafe { libc::mknod(path_c.as_ptr(), libc::S_IFCHR, 0) } == 0 {
            return Ok(());
        }
        if privileged {
            return Err(io::Error::last_os_error());
        }
    }
    let _ = privileged;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    fs::write(path.with_file_name(format!(".wh.{name}")), "")
}

/// Hide everything the layers below hold in `dir`.
pub fn set_opaque(dir: &Path, privileged: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let name = if privileged && in_user_namespace() {
            c"user.overlay.opaque"
        } else {
            c"trusted.overlay.opaque"
        };
        match set_xattr(dir, name, b"y") {
            Err(err) if privileged => return Err(err),
            Err(_) => {}
            Ok(()) => return Ok(()),
        }
    }
    let _ = privileged;
    fs::write(dir.join(".wh..wh..opq"), "")
}

/// Whether this process is in a user namespace other than the initial one, which maps all IDs.
#[cfg(target_os = "linux")]
fn in_user_namespace() -> bool {
    fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|map| !map.split_whitespace().eq(["0", "0", "4294967295"]))
}

/// Set an attribute of `path` itself, also if it is a link.
#[cfg(target_os = "linux")]
fn set_xattr(path: &Path, name: &std::ffi::CStr, value: &[u8]) -> io::Result<()> {
    let path_c = cstring(path)?;
    // SAFETY: the path and name are NUL-terminated and `value` is readable for its length.
    let rc = unsafe {
        libc::lsetxattr(
            path_c.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast::<libc::c_void>(),
            value.len(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn cstring(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

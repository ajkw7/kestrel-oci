#![allow(unsafe_code)]

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use crate::RuntimeError;

pub const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
pub const PR_CAPBSET_DROP: libc::c_int = 24;

fn to_cstring(s: &str) -> Result<CString, RuntimeError> {
    CString::new(s).map_err(|_| RuntimeError::InvalidCString(s.to_string()))
}

fn path_to_cstring(p: &Path) -> Result<CString, RuntimeError> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| RuntimeError::InvalidCString(p.display().to_string()))
}

pub fn unshare(flags: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: `unshare` takes an integer bitmask of CLONE_NEW* flags.
    let rc = unsafe { libc::unshare(flags) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "unshare".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn mount(
    source: Option<&str>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), RuntimeError> {
    let source_c = match source {
        Some(s) => Some(to_cstring(s)?),
        None => None,
    };
    let target_c = path_to_cstring(target)?;
    let fstype_c = match fstype {
        Some(s) => Some(to_cstring(s)?),
        None => None,
    };
    let data_c = match data {
        Some(s) => Some(to_cstring(s)?),
        None => None,
    };

    // SAFETY: All CStrings live for the duration of the syscall; None maps to NULL.
    let rc = unsafe {
        libc::mount(
            source_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            target_c.as_ptr(),
            fstype_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            flags,
            data_c
                .as_ref()
                .map_or(ptr::null(), |c| c.as_ptr().cast::<libc::c_void>()),
        )
    };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("mount({})", target.display()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn umount2(target: &Path, flags: libc::c_int) -> Result<(), RuntimeError> {
    let target_c = path_to_cstring(target)?;
    // SAFETY: `target_c` is a valid NUL-terminated path.
    let rc = unsafe { libc::umount2(target_c.as_ptr(), flags) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("umount2({})", target.display()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn pivot_root(new_root: &Path, put_old: &Path) -> Result<(), RuntimeError> {
    let new_c = path_to_cstring(new_root)?;
    let old_c = path_to_cstring(put_old)?;
    // SAFETY: Both paths are valid NUL-terminated CStrings passed to SYS_pivot_root.
    let rc = unsafe { libc::syscall(libc::SYS_pivot_root, new_c.as_ptr(), old_c.as_ptr()) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "pivot_root".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn sethostname(name: &str) -> Result<(), RuntimeError> {
    let bytes = name.as_bytes();
    // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes.
    let rc = unsafe { libc::sethostname(bytes.as_ptr().cast::<libc::c_char>(), bytes.len()) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "sethostname".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn set_no_new_privs() -> Result<(), RuntimeError> {
    // SAFETY: Standard prctl call with integer arguments.
    let rc = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "prctl(PR_SET_NO_NEW_PRIVS)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn drop_bounding_cap(cap: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: Standard prctl call dropping capability `cap` from bounding set.
    let rc = unsafe { libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // EINVAL means capability number is beyond the running kernel's CAP_LAST_CAP.
        if err.raw_os_error() == Some(libc::EINVAL) {
            return Ok(());
        }
        return Err(RuntimeError::Syscall {
            op: format!("prctl(PR_CAPBSET_DROP, {cap})"),
            source: err,
        });
    }
    Ok(())
}

pub fn setresuid(uid: u32) -> Result<(), RuntimeError> {
    // SAFETY: Standard POSIX setresuid with scalar IDs.
    let rc = unsafe { libc::setresuid(uid, uid, uid) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "setresuid".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn setresgid(gid: u32) -> Result<(), RuntimeError> {
    // SAFETY: Standard POSIX setresgid with scalar IDs.
    let rc = unsafe { libc::setresgid(gid, gid, gid) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "setresgid".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn fork() -> Result<libc::pid_t, RuntimeError> {
    // SAFETY: Caller is responsible for async-signal-safety between fork and exec.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(RuntimeError::Syscall {
            op: "fork".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(pid)
}

pub fn pipe2_cloexec() -> Result<(libc::c_int, libc::c_int), RuntimeError> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element mutable array.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "pipe2".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok((fds[0], fds[1]))
}

pub fn close_fd(fd: libc::c_int) {
    // SAFETY: Best-effort close of a file descriptor owned by the caller.
    unsafe {
        let _ = libc::close(fd);
    }
}

pub fn read_fd(fd: libc::c_int, buf: &mut [u8]) -> Result<usize, RuntimeError> {
    // SAFETY: `buf` is valid for `buf.len()` writable bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        return Err(RuntimeError::Syscall {
            op: "read".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(n as usize)
}

pub fn write_fd(fd: libc::c_int, buf: &[u8]) -> Result<usize, RuntimeError> {
    // SAFETY: `buf` is valid for `buf.len()` readable bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        return Err(RuntimeError::Syscall {
            op: "write".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(n as usize)
}

pub fn dup2(old_fd: libc::c_int, new_fd: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: Integer file descriptors passed directly to dup2.
    let rc = unsafe { libc::dup2(old_fd, new_fd) };
    if rc < 0 {
        return Err(RuntimeError::Syscall {
            op: "dup2".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn execve(program: &str, args: &[String], env: &[String]) -> Result<(), RuntimeError> {
    let prog_c = to_cstring(program)?;
    let arg_cs: Vec<CString> = args
        .iter()
        .map(|s| to_cstring(s))
        .collect::<Result<Vec<_>, _>>()?;
    let env_cs: Vec<CString> = env
        .iter()
        .map(|s| to_cstring(s))
        .collect::<Result<Vec<_>, _>>()?;

    let mut argv: Vec<*const libc::c_char> = arg_cs.iter().map(|c| c.as_ptr()).collect();
    argv.push(ptr::null());
    let mut envp: Vec<*const libc::c_char> = env_cs.iter().map(|c| c.as_ptr()).collect();
    envp.push(ptr::null());

    // SAFETY: All CStrings and pointer arrays are NUL-terminated and live until execve replaces the process.
    unsafe {
        libc::execve(prog_c.as_ptr(), argv.as_ptr(), envp.as_ptr());
    }
    Err(RuntimeError::Syscall {
        op: format!("execve({program})"),
        source: io::Error::last_os_error(),
    })
}

pub fn kill(pid: u32, signal: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: Standard POSIX kill call with scalar pid and signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, signal) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("kill({pid}, {signal})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn is_pid_alive(pid: u32) -> bool {
    // SAFETY: Signal 0 only checks process existence without sending a signal.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

pub fn waitpid(pid: u32, options: libc::c_int) -> Result<(libc::pid_t, i32), RuntimeError> {
    let mut status: libc::c_int = 0;
    // SAFETY: `status` is a valid stack pointer.
    let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, options) };
    if rc < 0 {
        return Err(RuntimeError::Syscall {
            op: format!("waitpid({pid})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok((rc, status))
}

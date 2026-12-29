#![allow(unsafe_code)]

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Permissions};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

use kestrel_cgroups::Instruction;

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

/// Which of `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV` and `MS_NOEXEC` apply to the mount holding `path`.
pub fn mount_restrictions(path: &Path) -> Result<libc::c_ulong, RuntimeError> {
    let path_c = path_to_cstring(path)?;
    // SAFETY: an all-zero `statvfs` is valid.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path_c` is NUL-terminated and `stat` is a valid `statvfs` to write to.
    let rc = unsafe { libc::statvfs(path_c.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("statvfs({})", path.display()),
            source: io::Error::last_os_error(),
        });
    }
    let mut flags = 0;
    for (st, ms) in [
        (libc::ST_RDONLY, libc::MS_RDONLY),
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
    ] {
        if stat.f_flag & st != 0 {
            flags |= ms;
        }
    }
    Ok(flags)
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

/// Bring up the loopback interface, which is down in a new network namespace.
pub fn bring_up_loopback() -> Result<(), RuntimeError> {
    // SAFETY: `socket` takes scalar arguments.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    let mut rc = sock;
    if sock >= 0 {
        // SAFETY: an all-zero `ifreq` is valid.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in req.ifr_name.iter_mut().zip(b"lo") {
            *dst = *src as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
        // SAFETY: `req` is a valid `ifreq` with a NUL-terminated name.
        rc = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &req) };
    }
    let source = io::Error::last_os_error();
    if sock >= 0 {
        close_fd(sock);
    }
    if rc < 0 {
        return Err(RuntimeError::Syscall {
            op: "bring up lo".to_string(),
            source,
        });
    }
    Ok(())
}

/// The parts of `union bpf_attr` that are used here, each padded to a common size. The kernel wants
/// everything behind what it knows to be zero.
#[repr(C)]
struct BpfLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    rest: [u64; 13],
}

#[repr(C)]
struct BpfAttach {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    rest: [u64; 14],
}

/// Let `program` decide which devices the processes in `cgroup` may use, together with programs
/// that the cgroups above it have. It stays until the cgroup is removed.
pub fn attach_device_program(
    cgroup: &OwnedFd,
    program: &[Instruction],
) -> Result<(), RuntimeError> {
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_PROG_ATTACH: libc::c_long = 8;
    const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
    const BPF_CGROUP_DEVICE: u32 = 6;
    const BPF_F_ALLOW_MULTI: u32 = 2;

    let failed = |op: &str| RuntimeError::Syscall {
        op: format!("bpf({op})"),
        source: io::Error::last_os_error(),
    };
    let load = BpfLoad {
        prog_type: BPF_PROG_TYPE_CGROUP_DEVICE,
        insn_cnt: program.len() as u32,
        insns: program.as_ptr() as u64,
        license: c"Apache-2.0".as_ptr() as u64,
        rest: [0; 13],
    };
    // SAFETY: `load` and what it points to outlive the call, and have the sizes that are given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            &load,
            std::mem::size_of::<BpfLoad>(),
        )
    };
    if fd < 0 {
        return Err(failed("PROG_LOAD"));
    }
    // SAFETY: The kernel has just returned this descriptor, which nothing else owns.
    let loaded = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    let attach = BpfAttach {
        target_fd: cgroup.as_raw_fd() as u32,
        attach_bpf_fd: loaded.as_raw_fd() as u32,
        attach_type: BPF_CGROUP_DEVICE,
        attach_flags: BPF_F_ALLOW_MULTI,
        rest: [0; 14],
    };
    // SAFETY: As above. Both descriptors are open.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_ATTACH,
            &attach,
            std::mem::size_of::<BpfAttach>(),
        )
    };
    if rc != 0 {
        return Err(failed("PROG_ATTACH"));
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

pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` always succeeds.
    unsafe { libc::geteuid() }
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

pub fn setrlimit(resource: usize, soft: u64, hard: u64) -> Result<(), RuntimeError> {
    let limit = libc::rlimit {
        rlim_cur: soft as libc::rlim_t,
        rlim_max: hard as libc::rlim_t,
    };
    // SAFETY: `limit` is a valid `rlimit`.
    let rc = unsafe { libc::setrlimit(resource as _, &limit) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("setrlimit({resource}, {soft}:{hard})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Replace the supplementary groups, which otherwise stay those of the runtime.
pub fn setgroups(gids: &[u32]) -> Result<(), RuntimeError> {
    // SAFETY: `gids` is valid for `gids.len()` elements of `gid_t`.
    let rc = unsafe { libc::setgroups(gids.len(), gids.as_ptr()) };
    if rc != 0 {
        let source = io::Error::last_os_error();
        // A user namespace mapped without privileges must deny setgroups. The groups held there
        // are the unprivileged caller's own.
        let denied =
            std::fs::read_to_string("/proc/self/setgroups").is_ok_and(|v| v.trim() == "deny");
        if denied && gids.is_empty() {
            return Ok(());
        }
        return Err(RuntimeError::Syscall {
            op: "setgroups".to_string(),
            source,
        });
    }
    Ok(())
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Clear the inheritable and ambient capability sets of the calling thread.
pub fn clear_inheritable_caps() -> Result<(), RuntimeError> {
    // Lowering the inheritable set also drops the ambient capabilities.
    change_caps(|set| set.inheritable = 0).map(|_| ())
}

/// Let the programs that the calling thread executes have its capabilities, also if it is not root's.
pub fn keep_caps_on_exec() -> Result<(), RuntimeError> {
    let sets = change_caps(|set| set.inheritable |= set.permitted)?;
    for cap in 0..64 {
        if sets[cap / 32].permitted >> (cap % 32) & 1 == 0 {
            continue;
        }
        // SAFETY: `prctl` with integer arguments.
        let rc = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong,
                cap as libc::c_ulong,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(RuntimeError::Syscall {
                op: format!("prctl(PR_CAP_AMBIENT_RAISE, {cap})"),
                source: io::Error::last_os_error(),
            });
        }
    }
    Ok(())
}

/// Returns the sets as they are then.
fn change_caps(change: impl Fn(&mut CapData)) -> Result<[CapData; 2], RuntimeError> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: version 3 reads and writes one header and two data elements.
    let mut rc = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
    if rc == 0 {
        data.iter_mut().for_each(change);
        // SAFETY: as above.
        rc = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
    }
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "capset".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(data)
}

/// Only for the helper, which has a single thread. In a child of a process with others, locks that they
/// held would stay locked.
pub fn fork() -> Result<libc::pid_t, RuntimeError> {
    // SAFETY: With a single thread, the child can go on like the parent.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(RuntimeError::Syscall {
            op: "fork".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(pid)
}

/// End a forked process, without the exit handlers and buffers that it shares with its parent.
pub fn exit_now(code: libc::c_int) -> ! {
    // SAFETY: `_exit` only ends the process.
    unsafe { libc::_exit(code) }
}

/// Write a message to stderr at once, and go on if that fails, where `eprintln` would panic.
pub fn print_error(message: &str) {
    let _ = write_fd(libc::STDERR_FILENO, format!("{message}\n").as_bytes());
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

/// The read and the write end of a new pipe. Both are closed on `exec`.
pub fn owned_pipe() -> Result<(OwnedFd, OwnedFd), RuntimeError> {
    let (read, write) = pipe2_cloexec()?;
    // SAFETY: both descriptors are new and nothing else owns them.
    Ok(unsafe { (OwnedFd::from_raw_fd(read), OwnedFd::from_raw_fd(write)) })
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

/// A program with its arguments and environment, ready for `execve`.
pub struct Command {
    program: CString,
    args: Vec<CString>,
    env: Vec<CString>,
}

impl Command {
    /// Look `program` up in the `PATH` of `env`, unless it is a path.
    pub fn new(program: &str, args: &[String], env: &[String]) -> Result<Self, RuntimeError> {
        let to_cstrings = |items: &[String]| -> Result<Vec<CString>, RuntimeError> {
            items.iter().map(|s| to_cstring(s)).collect()
        };
        Ok(Self {
            program: to_cstring(&find_program(program, env))?,
            args: to_cstrings(args)?,
            env: to_cstrings(env)?,
        })
    }

    /// Replace the calling process. Returns only if that fails.
    pub fn exec(&self) -> RuntimeError {
        let pointers = |items: &[CString]| -> Vec<*const libc::c_char> {
            items
                .iter()
                .map(|c| c.as_ptr())
                .chain([ptr::null()])
                .collect()
        };
        let argv = pointers(&self.args);
        let envp = pointers(&self.env);
        // Rust ignores SIGPIPE, and programs would inherit that: `yes | head` would not end quietly.
        // SAFETY: restores default actions, and an empty set of blocked signals. `default` is at least as
        // large as the kernel's `sigaction`, whose set of signals has 8 bytes.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            // A newer glibc can leave its internal signals ignored in programs it starts, such as this
            // one. Its `signal` refuses them, so the kernel is asked: all zeroes are the default action.
            let default = [0u64; 4];
            for signal in [32, 33] {
                libc::syscall(
                    libc::SYS_rt_sigaction,
                    signal as libc::c_int,
                    default.as_ptr(),
                    ptr::null_mut::<u64>(),
                    size_of::<u64>(),
                );
            }
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            libc::sigprocmask(libc::SIG_SETMASK, &none, ptr::null_mut());
        }
        // SAFETY: the strings and the arrays end in NUL and live until the process is replaced.
        unsafe {
            libc::execve(self.program.as_ptr(), argv.as_ptr(), envp.as_ptr());
        }
        RuntimeError::Syscall {
            op: format!("execve({})", self.program.to_string_lossy()),
            source: io::Error::last_os_error(),
        }
    }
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

/// Whether process `pid` is gone or only waits to be reaped.
pub fn has_ended(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        let stat = String::from_utf8_lossy(&stat);
        stat.rsplit_once(')').is_none_or(|(_, rest)| {
            matches!(rest.trim_start().chars().next(), Some('Z' | 'X') | None)
        })
    })
}

/// When process `pid` started, in clock ticks since boot. With the PID this identifies a process,
/// as PIDs are reused.
pub fn process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_start_time(&String::from_utf8_lossy(&stat))
}

fn parse_start_time(stat: &str) -> Option<u64> {
    // Field 2 is the program's name in parentheses and may itself hold spaces and parentheses.
    let (_, from_field_3) = stat.rsplit_once(')')?;
    from_field_3.split_whitespace().nth(22 - 3)?.parse().ok()
}

/// Whether `pid` is still the process that started at `start_time`. Without a start time, as in
/// state written by older versions, any process with that PID counts.
pub fn is_same_process(pid: u32, start_time: Option<u64>) -> bool {
    match start_time {
        Some(_) => process_start_time(pid) == start_time,
        None => is_pid_alive(pid),
    }
}

/// Move process `pid`, or the caller if it is 0, into a process group of its own.
pub fn new_process_group(pid: u32) -> Result<(), RuntimeError> {
    // SAFETY: `setpgid` takes scalar arguments.
    let rc = unsafe { libc::setpgid(pid as libc::pid_t, 0) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("setpgid({pid})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Send SIGKILL to every process in the group led by `leader`.
pub fn kill_process_group(leader: u32) -> Result<(), RuntimeError> {
    // SAFETY: `killpg` takes scalar arguments.
    let rc = unsafe { libc::killpg(leader as libc::pid_t, libc::SIGKILL) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("killpg({leader})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Wait until one of `fds` can be read or is at its end, at most for `timeout`. Negative
/// descriptors are skipped.
pub fn poll_readable<const N: usize>(
    fds: [libc::c_int; N],
    timeout: Option<Duration>,
) -> Result<[bool; N], RuntimeError> {
    let mut polled = fds.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let millis = timeout.map_or(-1, |t| {
        // Rounded up, so that a caller waiting for a deadline does not spin just before it.
        libc::c_int::try_from(t.as_millis().saturating_add(1)).unwrap_or(libc::c_int::MAX)
    });
    // SAFETY: `polled` is a valid array of `polled.len()` elements.
    let rc = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, millis) };
    if rc < 0 {
        let source = io::Error::last_os_error();
        if source.kind() == io::ErrorKind::Interrupted {
            return Ok([false; N]);
        }
        return Err(RuntimeError::Syscall {
            op: "poll".to_string(),
            source,
        });
    }
    Ok(polled.map(|p| p.revents != 0))
}

/// Wait at most for `timeout` until `fd` takes more data, or never will.
pub fn poll_writable(fd: libc::c_int, timeout: Duration) -> Result<bool, RuntimeError> {
    let mut polled = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: `polled` is one valid `pollfd`.
    let rc = unsafe { libc::poll(&mut polled, 1, millis) };
    if rc < 0 {
        let source = io::Error::last_os_error();
        if source.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(RuntimeError::Syscall {
            op: "poll".to_string(),
            source,
        });
    }
    Ok(polled.revents != 0)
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

/// Wait until child `pid` has exited and return its exit code, or 128 plus the signal that ended
/// it. The child stays a zombie: until `waitpid` reaps it, its PID still looks alive.
pub fn wait_without_reaping(pid: u32) -> Result<i32, RuntimeError> {
    // SAFETY: an all-zero `siginfo_t` is valid and `waitid` only writes to it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid `siginfo_t`.
    let rc = unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("waitid({pid})"),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: a successful `waitid` filled in the fields for a child's exit.
    let status = unsafe { info.si_status() };
    Ok(if info.si_code == libc::CLD_EXITED {
        status
    } else {
        128 + status
    })
}

/// A descriptor that can be read once process `pid` has ended. Needs Linux 5.3.
pub fn pidfd_open(pid: u32) -> Option<OwnedFd> {
    // SAFETY: `pidfd_open` takes scalar arguments.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    // SAFETY: a successful `pidfd_open` returns a new descriptor that nothing else owns.
    libc::c_int::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Whether child `pid` is a zombie by now. Does not need `/proc`.
pub fn child_has_ended(pid: u32) -> bool {
    // SAFETY: an all-zero `siginfo_t` is valid and `waitid` only writes to it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let options = libc::WEXITED | libc::WNOWAIT | libc::WNOHANG;
    // SAFETY: `info` is a valid `siginfo_t`, whose PID stays 0 if the child is running.
    unsafe { libc::waitid(libc::P_PID, pid, &mut info, options) != 0 || info.si_pid() != 0 }
}

/// Close every descriptor from 3 on except those in `keep`.
pub fn close_other_fds(mut keep: Vec<libc::c_int>) {
    keep.sort_unstable();
    let mut first: libc::c_uint = 3;
    let kept = keep
        .into_iter()
        .filter_map(|fd| libc::c_uint::try_from(fd).ok());
    for next in kept.chain([libc::c_uint::MAX]) {
        if next > first {
            // SAFETY: the caller is a process of the helper that uses no other descriptor any
            // more. Fails on kernels before 5.9, where they stay open.
            unsafe {
                let _ = libc::syscall(libc::SYS_close_range, first, next - 1, 0);
            }
        }
        first = first.max(next.saturating_add(1));
    }
}

pub fn setns(fd: libc::c_int, nstype: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: `fd` is an open namespace file descriptor and `nstype` is a CLONE_NEW* flag or 0.
    let rc = unsafe { libc::setns(fd, nstype) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("setns({fd}, {nstype})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn open_rdonly_cloexec(path: &Path) -> Result<libc::c_int, RuntimeError> {
    let path_c = path_to_cstring(path)?;
    // SAFETY: `path_c` is a valid NUL-terminated path string.
    let fd = unsafe { libc::open(path_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(RuntimeError::Syscall {
            op: format!("open({})", path.display()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(fd)
}

pub fn open_rdwr_cloexec(path: &Path) -> Result<libc::c_int, RuntimeError> {
    let path_c = path_to_cstring(path)?;
    // SAFETY: `path_c` is a valid NUL-terminated path string.
    let fd = unsafe { libc::open(path_c.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
    if fd < 0 {
        return Err(RuntimeError::Syscall {
            op: format!("open({})", path.display()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(fd)
}

pub fn set_umask(mask: libc::mode_t) {
    // SAFETY: umask has no preconditions and cannot fail.
    unsafe { libc::umask(mask) };
}

pub fn setsid() -> Result<libc::pid_t, RuntimeError> {
    // SAFETY: Standard POSIX setsid call.
    let rc = unsafe { libc::setsid() };
    if rc < 0 {
        return Err(RuntimeError::Syscall {
            op: "setsid".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(rc)
}

pub fn open_pty() -> Result<(libc::c_int, std::path::PathBuf), RuntimeError> {
    // SAFETY: Standard POSIX PTY allocation sequence (`posix_openpt`, `grantpt`, `unlockpt`, `ptsname_r`).
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        return Err(RuntimeError::Syscall {
            op: "posix_openpt".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    if unsafe { libc::grantpt(master_fd) } != 0 {
        let source = io::Error::last_os_error();
        close_fd(master_fd);
        return Err(RuntimeError::Syscall {
            op: "grantpt".to_string(),
            source,
        });
    }
    if unsafe { libc::unlockpt(master_fd) } != 0 {
        let source = io::Error::last_os_error();
        close_fd(master_fd);
        return Err(RuntimeError::Syscall {
            op: "unlockpt".to_string(),
            source,
        });
    }
    let mut buf = [0u8; 256];
    let rc = unsafe {
        libc::ptsname_r(
            master_fd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if rc != 0 {
        close_fd(master_fd);
        return Err(RuntimeError::Syscall {
            op: "ptsname_r".to_string(),
            source: io::Error::from_raw_os_error(rc),
        });
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = std::str::from_utf8(&buf[..len]).map_err(|_| {
        RuntimeError::InvalidCString("ptsname_r returned non-UTF-8 path".to_string())
    })?;
    Ok((master_fd, std::path::PathBuf::from(name)))
}

pub fn set_controlling_tty(fd: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: Standard TIOCSCTTY ioctl on an open PTY slave fd.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSCTTY, 0) };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: "ioctl(TIOCSCTTY)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub fn send_fd_over_unix_socket(
    socket_path: &Path,
    fd_to_send: libc::c_int,
) -> Result<(), RuntimeError> {
    let socket = UnixStream::connect(socket_path).map_err(|source| RuntimeError::Io {
        path: socket_path.display().to_string(),
        source,
    })?;
    send_fd(socket.as_raw_fd(), fd_to_send)
}

/// Send the descriptor `fd_to_send` over the connected AF_UNIX socket `sock`.
pub fn send_fd(sock: libc::c_int, fd_to_send: libc::c_int) -> Result<(), RuntimeError> {
    send_fd_with(sock, fd_to_send, 0)
}

/// Like `send_fd`, along with a byte of data.
pub fn send_fd_with(
    sock: libc::c_int,
    fd_to_send: libc::c_int,
    data: u8,
) -> Result<(), RuntimeError> {
    send_fds(sock, &[data], &[fd_to_send])
}

/// The most descriptors that Linux passes at once.
const MAX_FDS: usize = 253;

/// A buffer for a control message with `count` descriptors, aligned for `cmsghdr`, and its size in bytes.
fn control_buffer(count: usize) -> (Vec<u64>, usize) {
    // SAFETY: `CMSG_SPACE` only computes a size.
    let space =
        unsafe { libc::CMSG_SPACE((count * std::mem::size_of::<libc::c_int>()) as u32) } as usize;
    (vec![0; space.div_ceil(8)], space)
}

/// Send `data`, which must not be empty, and descriptors over the connected AF_UNIX socket `sock`.
pub fn send_fds(sock: libc::c_int, data: &[u8], fds: &[libc::c_int]) -> Result<(), RuntimeError> {
    if fds.is_empty() || fds.len() > MAX_FDS {
        return Err(RuntimeError::InvalidState(format!(
            "cannot pass {} descriptors",
            fds.len()
        )));
    }
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: data.len(),
    };
    let (mut control, space) = control_buffer(fds.len());
    // SAFETY: an all-zero `msghdr` is valid.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` points to buffers of the given sizes, which outlive the call, and the one for control
    // messages has room for a header and all of `fds`.
    let sent = unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as u32) as _;
        ptr::copy_nonoverlapping(
            fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(header),
            std::mem::size_of_val(fds),
        );
        libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL)
    };
    if sent < 0 {
        return Err(RuntimeError::Syscall {
            op: "sendmsg(SCM_RIGHTS)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Open the file at `path` below `directory` for writing.
pub fn open_write_at(directory: &OwnedFd, path: &CStr) -> Result<File, RuntimeError> {
    open_at(directory, path, libc::O_WRONLY)
}

/// Open the file at `path` below `directory`, which must exist.
pub fn open_at(directory: &OwnedFd, path: &CStr, mode: libc::c_int) -> Result<File, RuntimeError> {
    // SAFETY: `path` is NUL-terminated. A returned descriptor belongs to nobody else.
    unsafe {
        let fd = libc::openat(directory.as_raw_fd(), path.as_ptr(), mode | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(RuntimeError::Syscall {
                op: format!("open({})", path.to_string_lossy()),
                source: io::Error::last_os_error(),
            });
        }
        Ok(File::from_raw_fd(fd))
    }
}

/// Refer to the file at `path`, and to the mount that it is on, without opening the file itself.
pub fn open_path(path: &Path) -> Result<OwnedFd, RuntimeError> {
    let path_c = path_to_cstring(path)?;
    // SAFETY: `path_c` ends in NUL.
    let fd = unsafe { libc::open(path_c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(RuntimeError::Syscall {
            op: format!("open({})", path.display()),
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: The descriptor is new and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Like `open_path` for `name` in `directory`. A link is not followed.
pub fn open_path_at(directory: &OwnedFd, name: &OsStr) -> io::Result<OwnedFd> {
    let name_c = CString::new(name.as_bytes())?;
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name_c` ends in NUL.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name_c.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The descriptor is new and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Where the link that `link` refers to leads.
pub fn read_link(link: &OwnedFd) -> io::Result<PathBuf> {
    let mut target = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: An empty path means `link` itself, and `target` has the given size.
    let len = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            target.as_mut_ptr().cast::<libc::c_char>(),
            target.len(),
        )
    };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    target.truncate(len as usize);
    Ok(OsString::from_vec(target).into())
}

pub fn make_dir_at(directory: &OwnedFd, name: &OsStr) -> io::Result<()> {
    let name_c = CString::new(name.as_bytes())?;
    // SAFETY: `name_c` ends in NUL.
    match unsafe { libc::mkdirat(directory.as_raw_fd(), name_c.as_ptr(), 0o777) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Create an empty file. Fails if there is anything called `name`, also a link.
pub fn make_file_at(directory: &OwnedFd, name: &OsStr) -> io::Result<()> {
    let name_c = CString::new(name.as_bytes())?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
    let mode: libc::c_uint = 0o666;
    // SAFETY: `name_c` ends in NUL, and the mode has the type that a variadic argument needs.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name_c.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    close_fd(fd);
    Ok(())
}

/// Free the space of the first `end` bytes of `file`, whose size stays.
pub fn punch_hole(file: &File, end: u64) -> io::Result<()> {
    let end = libc::off64_t::try_from(end).map_err(io::Error::other)?;
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    // SAFETY: `fallocate` takes scalar arguments, and the descriptor is open.
    match unsafe { libc::fallocate64(file.as_raw_fd(), mode, 0, end) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The first position from `offset` on that is not in a hole. Fails if there is none.
pub fn seek_data(file: &File, offset: u64) -> io::Result<u64> {
    let offset = libc::off64_t::try_from(offset).map_err(io::Error::other)?;
    // SAFETY: `lseek` takes scalar arguments, and the descriptor is open.
    let found = unsafe { libc::lseek64(file.as_raw_fd(), offset, libc::SEEK_DATA) };
    u64::try_from(found).map_err(|_| io::Error::last_os_error())
}

/// Fail if the working directory is not below the caller's root. A link to a descriptor in `/proc` can
/// lead out of a container.
pub fn check_working_dir() -> Result<(), RuntimeError> {
    let mut path = vec![0u8; libc::PATH_MAX as usize];
    // Not `getcwd`, as C libraries differ in what they make of a directory outside the root.
    // SAFETY: `path` has the given size.
    let len = unsafe { libc::syscall(libc::SYS_getcwd, path.as_mut_ptr(), path.len()) };
    if len < 0 {
        return Err(RuntimeError::Syscall {
            op: "getcwd".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    if path.first() != Some(&b'/') {
        return Err(RuntimeError::InvalidConfig(
            "the working directory is outside the container".to_string(),
        ));
    }
    Ok(())
}

/// Fail unless `fd` is on a proc file system.
pub fn check_is_proc(fd: libc::c_int) -> Result<(), RuntimeError> {
    // SAFETY: an all-zero `statfs` is valid, and `fstatfs` only writes to it.
    let (rc, stat) = unsafe {
        let mut stat: libc::statfs = std::mem::zeroed();
        (libc::fstatfs(fd, &mut stat), stat)
    };
    if rc != 0 || stat.f_type != libc::PROC_SUPER_MAGIC {
        return Err(RuntimeError::InvalidState(
            "/proc is not a proc file system".to_string(),
        ));
    }
    Ok(())
}

/// Whether a devpts is mounted at `path`.
pub fn is_devpts(path: &Path) -> Result<bool, RuntimeError> {
    const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
    let path_c = path_to_cstring(path)?;
    // SAFETY: an all-zero `statfs` is valid, `statfs` only writes to it, and the path ends in NUL.
    let (rc, stat) = unsafe {
        let mut stat: libc::statfs = std::mem::zeroed();
        (libc::statfs(path_c.as_ptr(), &mut stat), stat)
    };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("statfs({})", path.display()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(stat.f_type == DEVPTS_SUPER_MAGIC)
}

/// Whether a namespace is bind-mounted at `path`.
pub fn is_namespace(path: &Path) -> bool {
    let Ok(path_c) = path_to_cstring(path) else {
        return false;
    };
    // SAFETY: an all-zero `statfs` is valid, `statfs` only writes to it, and the path ends in NUL.
    let (rc, stat) = unsafe {
        let mut stat: libc::statfs = std::mem::zeroed();
        (libc::statfs(path_c.as_ptr(), &mut stat), stat)
    };
    rc == 0 && stat.f_type == libc::NSFS_MAGIC
}

/// Give the file at `path` an SELinux label.
pub fn set_selinux_label(path: &Path, label: &str) -> Result<(), RuntimeError> {
    let path_c = path_to_cstring(path)?;
    let label_c = to_cstring(label)?;
    // SAFETY: both strings are NUL-terminated, and the length includes the label's NUL.
    let rc = unsafe {
        libc::setxattr(
            path_c.as_ptr(),
            c"security.selinux".as_ptr(),
            label_c.as_ptr().cast::<libc::c_void>(),
            label_c.as_bytes_with_nul().len(),
            0,
        )
    };
    if rc != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("setxattr({}, security.selinux)", path.display()),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Open a new terminal of the container whose mount namespace the caller is in. Returns the master
/// and the slave.
pub fn open_container_pty() -> Result<(libc::c_int, libc::c_int), RuntimeError> {
    let failed = |op: &str| RuntimeError::Syscall {
        op: op.to_string(),
        source: io::Error::last_os_error(),
    };
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: the path is NUL-terminated.
    let master = unsafe { libc::open(c"/dev/pts/ptmx".as_ptr(), flags) };
    if master < 0 {
        return Err(failed("open(/dev/pts/ptmx)"));
    }
    // SAFETY: `master` is an open descriptor. `TIOCGPTPEER` opens the slave without a path that
    // the container could have replaced. Both fail if `master` is not really a terminal.
    let slave = unsafe {
        match libc::unlockpt(master) {
            0 => libc::ioctl(master, libc::TIOCGPTPEER as _, flags),
            _ => -1,
        }
    };
    if slave < 0 {
        let err = failed("open the terminal's slave");
        close_fd(master);
        return Err(err);
    }
    Ok((master, slave))
}

/// Receive a descriptor and the byte sent with it over the connected AF_UNIX socket `sock`. `None` if
/// the other side closed it instead.
pub fn receive_fd(sock: libc::c_int) -> Result<Option<(OwnedFd, u8)>, RuntimeError> {
    let mut data = [0u8; 1];
    let (_, fds) = receive_fds(sock, &mut data)?;
    Ok(fds.into_iter().next().map(|fd| (fd, data[0])))
}

/// Receive data and descriptors as sent by `send_fds`. Returns the length of the data, 0 at the end.
pub fn receive_fds(
    sock: libc::c_int,
    data: &mut [u8],
) -> Result<(usize, Vec<OwnedFd>), RuntimeError> {
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: data.len(),
    };
    let (mut control, space) = control_buffer(MAX_FDS);
    // SAFETY: an all-zero `msghdr` is valid.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` points to buffers of the given sizes that outlive the call.
    let received = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if received < 0 {
        return Err(RuntimeError::Syscall {
            op: "recvmsg(SCM_RIGHTS)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    let mut fds = Vec::new();
    // SAFETY: the kernel filled in `msg`, and descriptors that it passed belong to nobody else.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        if !header.is_null() && (*header).cmsg_type == libc::SCM_RIGHTS {
            let start = libc::CMSG_DATA(header).cast::<libc::c_int>();
            let length = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
            for i in 0..length / std::mem::size_of::<libc::c_int>() {
                fds.push(OwnedFd::from_raw_fd(ptr::read_unaligned(start.add(i))));
            }
        }
    }
    // As when this process may not open that many.
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(RuntimeError::InvalidState(
            "not all descriptors arrived".to_string(),
        ));
    }
    Ok((received as usize, fds))
}

/// A file in memory that can be executed and, later, sealed.
pub fn executable_memory(name: &CStr) -> Result<File, RuntimeError> {
    // Since Linux 6.3, which warns without it, and may be set to refuse all without it.
    const MFD_EXEC: libc::c_uint = 0x10;
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: `name` ends in NUL. A returned descriptor belongs to nobody else.
    unsafe {
        let mut fd = libc::memfd_create(name.as_ptr(), flags | MFD_EXEC);
        if fd < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            fd = libc::memfd_create(name.as_ptr(), flags);
        }
        if fd < 0 {
            return Err(RuntimeError::Syscall {
                op: "memfd_create".to_string(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(File::from_raw_fd(fd))
    }
}

/// Make a file from `executable_memory` unchangeable for everyone and for good.
pub fn seal(memory: &File) -> Result<(), RuntimeError> {
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: `F_ADD_SEALS` takes an integer.
    if unsafe { libc::fcntl(memory.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(RuntimeError::Syscall {
            op: "fcntl(F_ADD_SEALS)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// A new file with what `fill` writes, open for reading and executing. It is alone on a file system that is
/// read-only for good and mounted nowhere, so nobody can change it, not even through `/proc/<pid>/exe`.
/// Needs `CAP_SYS_ADMIN` and Linux 5.2.
pub fn file_on_read_only_mount(
    name: &CStr,
    fill: impl FnOnce(&mut File) -> Result<(), RuntimeError>,
) -> Result<File, RuntimeError> {
    const FSOPEN_CLOEXEC: libc::c_uint = 1;
    const FSMOUNT_CLOEXEC: libc::c_uint = 1;
    const MOUNT_ATTR_NOSUID: libc::c_uint = 2;
    const MOUNT_ATTR_NODEV: libc::c_uint = 4;
    const FSCONFIG_SET_FLAG: libc::c_uint = 0;
    const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
    const FSCONFIG_CMD_RECONFIGURE: libc::c_uint = 7;

    let check = |op: &str, rc: libc::c_long| {
        if rc < 0 {
            return Err(RuntimeError::Syscall {
                op: op.to_string(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(rc as libc::c_int)
    };
    // SAFETY: all strings end in NUL. A returned descriptor belongs to nobody else.
    let open =
        |op: &str, fd: libc::c_long| check(op, fd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    // SAFETY: `fsopen` takes a string that ends in NUL.
    let context = open("fsopen", unsafe {
        libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), FSOPEN_CLOEXEC)
    })?;
    let configure = |command: libc::c_uint, key: *const libc::c_char| {
        // SAFETY: `key` is null or a string that ends in NUL. These commands take no value.
        check("fsconfig", unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                context.as_raw_fd(),
                command,
                key,
                ptr::null::<libc::c_void>(),
                0,
            )
        })
    };
    configure(FSCONFIG_CMD_CREATE, ptr::null())?;
    // SAFETY: `fsmount` takes a descriptor and flags.
    let mount = open("fsmount", unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            context.as_raw_fd(),
            FSMOUNT_CLOEXEC,
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        )
    })?;
    let open_file = |flags: libc::c_int| {
        // SAFETY: `name` ends in NUL.
        open("openat", unsafe {
            libc::openat(
                mount.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC,
                0o700,
            )
            .into()
        })
        .map(File::from)
    };
    let mut file = open_file(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
    fill(&mut file)?;
    // Like a file in memory, everyone may execute it. The umask does not count here.
    file.set_permissions(Permissions::from_mode(0o555))
        .map_err(|source| RuntimeError::Syscall {
            op: "fchmod".to_string(),
            source,
        })?;
    drop(file);

    configure(FSCONFIG_SET_FLAG, c"ro".as_ptr())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match configure(FSCONFIG_CMD_RECONFIGURE, ptr::null()) {
            // A process that another thread has just started holds the file open until it executes
            // its program.
            Err(RuntimeError::Syscall { source, .. })
                if source.kind() == io::ErrorKind::ResourceBusy && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err),
            Ok(_) => break,
        }
    }
    // Without the other descriptors, nobody can get at the mount or change its options.
    open_file(libc::O_RDONLY)
}

/// Name the calling process for `ps`, until it executes a program. At most 15 bytes count.
pub fn set_process_name(name: &CStr) {
    // SAFETY: `name` ends in NUL.
    let _ = unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
}

/// Tell the terminal `fd` its size. Its foreground processes get SIGWINCH.
pub fn set_terminal_size(fd: libc::c_int, columns: u16, rows: u16) -> Result<(), RuntimeError> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `size` is a valid `winsize` to read.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) } != 0 {
        return Err(RuntimeError::Syscall {
            op: "ioctl(TIOCSWINSZ)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Make the mount at `path` and all below it read-only. Returns false before Linux 5.12, which cannot.
pub fn make_mounts_read_only(path: &Path) -> Result<bool, RuntimeError> {
    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }
    const MOUNT_ATTR_RDONLY: u64 = 1;
    const AT_RECURSIVE: libc::c_int = 0x8000;
    let path_c = path_to_cstring(path)?;
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: `path_c` ends in NUL and `attr` is a `struct mount_attr` of the given size.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            path_c.as_ptr(),
            AT_RECURSIVE,
            &attr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let source = io::Error::last_os_error();
    // Seccomp profiles from before the call existed answer EPERM or ENOSYS.
    if source.raw_os_error() == Some(libc::ENOSYS) {
        return Ok(false);
    }
    Err(RuntimeError::Syscall {
        op: format!("mount_setattr({})", path.display()),
        source,
    })
}

/// Give an open file to `uid`, and leave its group.
pub fn fchown_user(fd: libc::c_int, uid: u32) -> Result<(), RuntimeError> {
    // SAFETY: `fchown` takes scalar arguments.
    if unsafe { libc::fchown(fd, uid, libc::gid_t::MAX) } != 0 {
        return Err(RuntimeError::Syscall {
            op: format!("fchown({fd}, {uid})"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Keep descriptors that the runtime inherited or left open from reaching a container.
/// Without effect before Linux 5.11.
pub fn close_other_fds_on_exec() {
    // SAFETY: only sets a flag on descriptors.
    unsafe {
        let _ = libc::syscall(
            libc::SYS_close_range,
            3,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        );
    }
}

/// Wait until a client of `listener`, an AF_UNIX socket, sends a byte or closes the connection.
pub fn accept_and_wait(listener: OwnedFd) -> Result<(), RuntimeError> {
    // SAFETY: `accept` may leave out the address of the client.
    let conn_fd = unsafe { libc::accept(listener.as_raw_fd(), ptr::null_mut(), ptr::null_mut()) };
    if conn_fd < 0 {
        return Err(RuntimeError::Syscall {
            op: "accept(start.sock)".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    let mut byte = [0u8; 1];
    let _ = read_fd(conn_fd, &mut byte);
    close_fd(conn_fd);
    Ok(())
}

/// Fail if there is no `program` to execute, so that this is known before the container starts.
pub fn check_program(program: &str, env: &[String]) -> Result<(), RuntimeError> {
    let place = if program.contains('/') {
        "the container"
    } else {
        "$PATH"
    };
    if Path::new(&find_program(program, env)).exists() && !program.is_empty() {
        return Ok(());
    }
    Err(RuntimeError::InvalidConfig(format!(
        "executable '{program}' not found in {place}"
    )))
}

fn find_program(program: &str, env: &[String]) -> String {
    if program.contains('/') {
        return program.to_string();
    }
    let path_var = env
        .iter()
        .find_map(|entry| entry.strip_prefix("PATH="))
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    path_var
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join(program))
        .find(|candidate| candidate.exists())
        .map_or_else(
            || program.to_string(),
            |candidate| candidate.display().to_string(),
        )
}

pub fn decode_wait_status(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::{check_working_dir, is_same_process, parse_start_time, process_start_time};
    use std::error::Error;
    use std::ffi::OsStr;
    use std::process::Command;

    #[test]
    fn start_time_is_found_after_any_program_name() {
        let rest = "S 1 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 987654 1000 10";
        assert_eq!(parse_start_time(&format!("42 (sh) {rest}")), Some(987_654));
        assert_eq!(
            parse_start_time(&format!("42 (a) R 7 (b c) {rest}")),
            Some(987_654)
        );
        assert_eq!(parse_start_time("42 (sh) S 1"), None);
    }

    #[test]
    fn a_reused_pid_is_another_process() {
        let pid = std::process::id();
        let started = process_start_time(pid);
        assert!(started.is_some());
        assert!(is_same_process(pid, started));
        assert!(!is_same_process(pid, started.map(|t| t + 1)));
        assert!(is_same_process(pid, None));
    }

    #[test]
    fn a_working_directory_outside_the_root_is_noticed() -> Result<(), Box<dyn Error>> {
        const INNER: &str = "KESTREL_TEST_NEW_ROOT";
        let test = "linux::syscall::tests::a_working_directory_outside_the_root_is_noticed";
        if std::env::var_os(INNER).is_some() {
            let root = tempfile::tempdir()?;
            std::env::set_current_dir("/")?;
            check_working_dir()?;
            std::os::unix::fs::chroot(root.path())?;
            assert!(check_working_dir().is_err());
            std::env::set_current_dir("/")?;
            return Ok(check_working_dir()?);
        }
        let run = |program: &[&OsStr]| {
            Command::new("unshare")
                .args(["--user", "--map-root-user"])
                .args(program)
                .env(INNER, "1")
                .status()
        };
        if !run(&["true".as_ref()]).is_ok_and(|s| s.success()) {
            eprintln!("SKIPPED {test}: unprivileged user namespaces are not available");
            return Ok(());
        }
        let exe = std::env::current_exe()?;
        let args = ["--exact", test].map(OsStr::new);
        assert!(run(&[exe.as_os_str(), args[0], args[1]])?.success());
        Ok(())
    }
}

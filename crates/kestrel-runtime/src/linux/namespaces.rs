use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::linux::syscall;
use crate::spec::{
    IdMapping, LinuxNamespace, NamespaceType, ProcessSpec, CAPABILITY_NAMES, RLIMIT_NAMES,
};
use crate::RuntimeError;

/// Convert a single OCI `NamespaceType` to its Linux `CLONE_NEW*` flag.
pub fn namespace_clone_flag(ns_type: NamespaceType) -> libc::c_int {
    match ns_type {
        NamespaceType::Pid => libc::CLONE_NEWPID,
        NamespaceType::Network => libc::CLONE_NEWNET,
        NamespaceType::Mount => libc::CLONE_NEWNS,
        NamespaceType::Ipc => libc::CLONE_NEWIPC,
        NamespaceType::Uts => libc::CLONE_NEWUTS,
        NamespaceType::User => libc::CLONE_NEWUSER,
        NamespaceType::Cgroup => libc::CLONE_NEWCGROUP,
    }
}

/// Convert OCI `LinuxNamespace` entries into a Linux `unshare(2)` bitmask.
pub fn namespace_flags(namespaces: &[LinuxNamespace]) -> libc::c_int {
    unshare_flags(namespaces)
}

/// Build an `unshare(2)` bitmask containing only namespaces without an existing `path`.
pub fn unshare_flags(namespaces: &[LinuxNamespace]) -> libc::c_int {
    let mut flags: libc::c_int = 0;
    for ns in namespaces {
        if ns.path.as_deref().unwrap_or("").is_empty() {
            flags |= namespace_clone_flag(ns.ns_type);
        }
    }
    flags
}

/// Join existing namespaces specified via `ns.path` using `setns(2)`.
/// Joins `user` namespace first so subsequent joins hold capabilities in the target user ns.
pub fn join_existing_namespaces(namespaces: &[LinuxNamespace]) -> Result<(), RuntimeError> {
    let mut ordered: Vec<&LinuxNamespace> = namespaces
        .iter()
        .filter(|ns| !ns.path.as_deref().unwrap_or("").is_empty())
        .collect();
    ordered.sort_by_key(|ns| match ns.ns_type {
        NamespaceType::User => 0,
        NamespaceType::Mount => 1,
        NamespaceType::Ipc => 2,
        NamespaceType::Uts => 3,
        NamespaceType::Network => 4,
        NamespaceType::Cgroup => 5,
        NamespaceType::Pid => 6,
    });

    for ns in ordered {
        let Some(ref path_str) = ns.path else {
            continue;
        };
        if path_str.is_empty() {
            continue;
        }
        let fd = syscall::open_rdonly_cloexec(Path::new(path_str))?;
        let res = syscall::setns(fd, namespace_clone_flag(ns.ns_type));
        syscall::close_fd(fd);
        res?;
    }
    Ok(())
}

/// Enter all namespaces of a running container process (used by `exec_in_container`).
/// Returns `true` if a new PID namespace was entered (caller should fork a child to take effect).
/// Fails if `pid` is no longer the process that started at `start_time`.
pub fn enter_process_namespaces(pid: u32, start_time: Option<u64>) -> Result<bool, RuntimeError> {
    let entries = [
        ("user", libc::CLONE_NEWUSER),
        ("ipc", libc::CLONE_NEWIPC),
        ("uts", libc::CLONE_NEWUTS),
        ("net", libc::CLONE_NEWNET),
        ("cgroup", libc::CLONE_NEWCGROUP),
        ("pid", libc::CLONE_NEWPID),
        ("mnt", libc::CLONE_NEWNS),
    ];

    let mut namespaces = Vec::new();
    for (name, flag) in entries {
        let target_path = Path::new("/proc")
            .join(pid.to_string())
            .join("ns")
            .join(name);
        let self_path = Path::new("/proc/self/ns").join(name);
        if !target_path.exists() {
            continue;
        }
        let target_link = fs::read_link(&target_path).ok();
        let self_link = fs::read_link(&self_path).ok();
        if target_link.is_some() && target_link == self_link {
            continue;
        }
        let file = fs::File::open(&target_path).map_err(|source| RuntimeError::Io {
            path: target_path.display().to_string(),
            source,
        })?;
        namespaces.push((name, flag, file));
    }
    // If it is still the same process now, it was when the files above were opened.
    if !syscall::is_same_process(pid, start_time) {
        return Err(RuntimeError::InvalidState(format!(
            "process {pid} of the container has exited"
        )));
    }

    let mut entered_pid = false;
    for (name, flag, file) in namespaces {
        if let Err(err) = syscall::setns(file.as_raw_fd(), flag) {
            // Skip user namespace EPERM/EINVAL when already unprivileged or same ns.
            if name == "user" || name == "cgroup" {
                continue;
            }
            return Err(err);
        }
        if name == "pid" {
            entered_pid = true;
        }
    }
    Ok(entered_pid)
}

/// Connect to `port` on the loopback interface of the network namespace of process `pid`.
/// Refuses when that is the caller's own namespace, whose services belong to the node.
pub fn connect_in_network_namespace(pid: u32, port: u16) -> Result<TcpStream, RuntimeError> {
    // Only the calling thread changes namespace, so use one that ends here.
    let connect = move || -> Result<TcpStream, RuntimeError> {
        let target = Path::new("/proc").join(pid.to_string()).join("ns/net");
        let target_ns = fs::File::open(&target).map_err(|source| RuntimeError::Io {
            path: target.display().to_string(),
            source,
        })?;
        let identity = |meta: std::io::Result<fs::Metadata>| {
            meta.map(|m| (m.dev(), m.ino()))
                .map_err(|source| RuntimeError::Io {
                    path: target.display().to_string(),
                    source,
                })
        };
        let own = identity(fs::metadata("/proc/thread-self/ns/net"))?;
        if identity(target_ns.metadata())? == own {
            return Err(RuntimeError::PortForward(
                "the container shares the node's network".to_string(),
            ));
        }
        syscall::setns(target_ns.as_raw_fd(), libc::CLONE_NEWNET)?;
        let addrs = [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ];
        TcpStream::connect(&addrs[..])
            .map_err(|err| RuntimeError::PortForward(format!("port {port}: {err}")))
    };
    std::thread::spawn(connect)
        .join()
        .unwrap_or_else(|_| Err(RuntimeError::PortForward("connecting failed".to_string())))
}

/// Whether this process is in the user namespace that the system started with.
pub fn in_initial_user_namespace() -> bool {
    let maps = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    maps.split_whitespace().eq(["0", "0", "4294967295"])
}

/// Write `uid_map` and `gid_map` for a process in a new user namespace, and `setgroups` for a rootless one.
pub fn write_user_namespace_maps(
    pid: u32,
    uid_maps: &[IdMapping],
    gid_maps: &[IdMapping],
) -> Result<(), RuntimeError> {
    let proc_dir = Path::new("/proc").join(pid.to_string());
    let deny_setgroups = || {
        let path = proc_dir.join("setgroups");
        fs::write(&path, "deny\n").map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })
    };
    if !uid_maps.is_empty() {
        let content = format_id_map(uid_maps);
        let path = proc_dir.join("uid_map");
        fs::write(&path, content).map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }

    if gid_maps.is_empty() {
        // It could not work anyway.
        deny_setgroups()?;
    } else {
        let content = format_id_map(gid_maps);
        let path = proc_dir.join("gid_map");
        let mut written = fs::write(&path, &content);
        // Without privileges on the host, groups can only be mapped once `setgroups` is denied. For all
        // others, that would keep the container from having any but its main group.
        if written
            .as_ref()
            .is_err_and(|err| err.kind() == ErrorKind::PermissionDenied)
        {
            deny_setgroups()?;
            written = fs::write(&path, &content);
        }
        written.map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }

    Ok(())
}

fn format_id_map(maps: &[IdMapping]) -> String {
    maps.iter()
        .map(|m| format!("{} {} {}\n", m.container_id, m.host_id, m.size))
        .collect::<Vec<_>>()
        .join("")
}

/// Take on the user, groups and capabilities of `process`. Both the container's init and
/// processes started by `exec` go through this just before `execve`.
///
/// `confine` installs the seccomp filter as late as possible, as that need not allow what the runtime
/// does. With `no_new_privs`, that is at the very end. Without, it takes `CAP_SYS_ADMIN`, which goes
/// with the user, so the filter must then allow `setresuid`. Runc has the same restriction.
pub fn apply_process_credentials(
    process: &ProcessSpec,
    confine: impl FnOnce() -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    // Raising a hard limit needs a capability that may be dropped next.
    for limit in &process.rlimits {
        let number = RLIMIT_NAMES
            .iter()
            .position(|name| *name == limit.kind)
            .ok_or_else(|| RuntimeError::InvalidConfig(format!("unknown limit {}", limit.kind)))?;
        syscall::setrlimit(number, limit.soft, limit.hard)?;
    }
    drop_capabilities(&process.capabilities.bounding)?;
    syscall::setgroups(&process.additional_gids)?;
    syscall::setresgid(process.gid)?;
    if process.no_new_privileges {
        syscall::set_no_new_privs()?;
        syscall::setresuid(process.uid)?;
        confine()
    } else {
        confine()?;
        syscall::setresuid(process.uid)
    }
}

/// Drop all Linux capabilities not present in `allowed`.
///
/// The bounding set limits what `execve` grants, except for inheritable and ambient
/// capabilities, so those are cleared.
pub fn drop_capabilities(allowed: &[String]) -> Result<(), RuntimeError> {
    // Numbers beyond the running kernel's last capability are ignored.
    for cap in 0..64 {
        let name = CAPABILITY_NAMES.get(cap as usize);
        if name.is_some_and(|name| allowed.iter().any(|a| a == name)) {
            continue;
        }
        syscall::drop_bounding_cap(cap)?;
    }
    syscall::clear_inheritable_caps()
}

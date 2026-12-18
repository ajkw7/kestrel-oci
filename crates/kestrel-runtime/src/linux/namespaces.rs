use std::fs;
use std::path::Path;

use crate::linux::syscall;
use crate::spec::{IdMapping, LinuxNamespace, NamespaceType};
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
pub fn enter_process_namespaces(pid: u32) -> Result<bool, RuntimeError> {
    let entries = [
        ("user", libc::CLONE_NEWUSER),
        ("ipc", libc::CLONE_NEWIPC),
        ("uts", libc::CLONE_NEWUTS),
        ("net", libc::CLONE_NEWNET),
        ("cgroup", libc::CLONE_NEWCGROUP),
        ("pid", libc::CLONE_NEWPID),
        ("mnt", libc::CLONE_NEWNS),
    ];

    let mut entered_pid = false;
    for (name, flag) in entries {
        let target_path = Path::new("/proc").join(pid.to_string()).join("ns").join(name);
        let self_path = Path::new("/proc/self/ns").join(name);
        if !target_path.exists() {
            continue;
        }
        let target_link = fs::read_link(&target_path).ok();
        let self_link = fs::read_link(&self_path).ok();
        if target_link.is_some() && target_link == self_link {
            continue;
        }
        let fd = syscall::open_rdonly_cloexec(&target_path)?;
        let res = syscall::setns(fd, flag);
        syscall::close_fd(fd);
        if let Err(err) = res {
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

/// Write rootless `setgroups`, `uid_map`, and `gid_map` for a process in a new user namespace.
pub fn write_user_namespace_maps(
    pid: u32,
    uid_maps: &[IdMapping],
    gid_maps: &[IdMapping],
) -> Result<(), RuntimeError> {
    let proc_dir = Path::new("/proc").join(pid.to_string());
    let setgroups_path = proc_dir.join("setgroups");
    if setgroups_path.exists() {
        fs::write(&setgroups_path, "deny\n").map_err(|source| RuntimeError::Io {
            path: setgroups_path.display().to_string(),
            source,
        })?;
    }

    if !uid_maps.is_empty() {
        let content = format_id_map(uid_maps);
        let path = proc_dir.join("uid_map");
        fs::write(&path, content).map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }

    if !gid_maps.is_empty() {
        let content = format_id_map(gid_maps);
        let path = proc_dir.join("gid_map");
        fs::write(&path, content).map_err(|source| RuntimeError::Io {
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

/// Drop all Linux capabilities not present in `allowed` and enable `PR_SET_NO_NEW_PRIVS`.
pub fn drop_capabilities(allowed: &[String]) -> Result<(), RuntimeError> {
    for cap in 0..=40 {
        let cap_name = cap_number_to_name(cap);
        if let Some(name) = cap_name {
            if allowed.iter().any(|a| a == name) {
                continue;
            }
        }
        syscall::drop_bounding_cap(cap)?;
    }
    syscall::set_no_new_privs()?;
    Ok(())
}

fn cap_number_to_name(cap: libc::c_int) -> Option<&'static str> {
    match cap {
        0 => Some("CAP_CHOWN"),
        1 => Some("CAP_DAC_OVERRIDE"),
        2 => Some("CAP_DAC_READ_SEARCH"),
        3 => Some("CAP_FOWNER"),
        4 => Some("CAP_FSETID"),
        5 => Some("CAP_KILL"),
        6 => Some("CAP_SETGID"),
        7 => Some("CAP_SETUID"),
        8 => Some("CAP_SETPCAP"),
        10 => Some("CAP_NET_BIND_SERVICE"),
        12 => Some("CAP_NET_ADMIN"),
        13 => Some("CAP_NET_RAW"),
        18 => Some("CAP_SYS_CHROOT"),
        19 => Some("CAP_SYS_PTRACE"),
        21 => Some("CAP_SYS_ADMIN"),
        23 => Some("CAP_SYS_NICE"),
        27 => Some("CAP_MKNOD"),
        29 => Some("CAP_AUDIT_WRITE"),
        _ => None,
    }
}

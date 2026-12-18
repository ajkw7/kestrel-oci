use std::fs;
use std::path::Path;

use crate::linux::syscall;
use crate::spec::{IdMapping, LinuxNamespace, NamespaceType};
use crate::RuntimeError;

/// Convert OCI `LinuxNamespace` entries into a Linux `unshare(2)` bitmask.
pub fn namespace_flags(namespaces: &[LinuxNamespace]) -> libc::c_int {
    let mut flags: libc::c_int = 0;
    for ns in namespaces {
        flags |= match ns.ns_type {
            NamespaceType::Pid => libc::CLONE_NEWPID,
            NamespaceType::Network => libc::CLONE_NEWNET,
            NamespaceType::Mount => libc::CLONE_NEWNS,
            NamespaceType::Ipc => libc::CLONE_NEWIPC,
            NamespaceType::Uts => libc::CLONE_NEWUTS,
            NamespaceType::User => libc::CLONE_NEWUSER,
            NamespaceType::Cgroup => libc::CLONE_NEWCGROUP,
        };
    }
    flags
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

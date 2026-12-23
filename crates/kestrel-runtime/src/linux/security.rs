//! Seccomp, AppArmor, SELinux and sysctls. What a container asks for is checked before anything is
//! created, and a container that cannot get it does not run.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::seccomp::SeccompFilter;
use super::syscall;
use crate::spec::{
    check_sysctls, is_default_apparmor_profile, is_default_sysctl, sysctl_path, LinuxNamespace,
    NamespaceType, OciSpec, ProcessSpec, KESTREL_APPARMOR_PROFILE,
};
use crate::RuntimeError;

fn invalid(problem: String) -> RuntimeError {
    RuntimeError::InvalidConfig(problem)
}

fn io_error(path: &Path, source: std::io::Error) -> RuntimeError {
    RuntimeError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// What the kernel's security modules can do on this host.
#[derive(Debug, Clone, Default)]
struct Host {
    apparmor: bool,
    /// Loaded AppArmor profiles, as `name (mode)` lines, if they can be read.
    apparmor_profiles: Option<String>,
    selinux: bool,
}

impl Host {
    fn detect() -> Self {
        let apparmor = apparmor_enabled(
            fs::read_to_string("/sys/module/apparmor/parameters/enabled"),
            Path::new("/sys/module").exists(),
        );
        Self {
            apparmor,
            apparmor_profiles: fs::read_to_string("/sys/kernel/security/apparmor/profiles")
                .ok()
                .filter(|_| apparmor),
            selinux: Path::new("/sys/fs/selinux/enforce").exists(),
        }
    }
}

/// Whether the host has AppArmor. If that cannot be told, it counts as present: applying a profile
/// then fails if it is not, while a default profile would otherwise be skipped by mistake.
fn apparmor_enabled(parameter: std::io::Result<String>, sees_modules: bool) -> bool {
    match parameter {
        Ok(enabled) => enabled.starts_with('Y'),
        Err(err) => err.kind() != std::io::ErrorKind::NotFound || !sees_modules,
    }
}

/// A process's security settings, checked and ready to apply.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProcessSecurity {
    seccomp: Option<SeccompFilter>,
    apparmor_profile: Option<String>,
    selinux_label: Option<String>,
}

/// A container's security settings, checked and ready to apply.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ContainerSecurity {
    process: ProcessSecurity,
    sysctls: Vec<(String, String)>,
    pub mount_label: Option<String>,
}

fn not_empty(value: Option<&String>) -> Option<String> {
    value.filter(|v| !v.is_empty()).cloned()
}

impl ProcessSecurity {
    /// Check the settings of a process in the container `spec`: its first, or one from `exec`.
    pub fn prepare(process: &ProcessSpec, spec: &OciSpec) -> Result<Self, RuntimeError> {
        Self::prepare_on(&Host::detect(), process, spec)
    }

    fn prepare_on(
        host: &Host,
        process: &ProcessSpec,
        spec: &OciSpec,
    ) -> Result<Self, RuntimeError> {
        let mut apparmor_profile =
            not_empty(process.apparmor_profile.as_ref()).filter(|name| name != "unconfined");
        if let Some(ref name) = apparmor_profile {
            if !host.apparmor {
                if !is_default_apparmor_profile(name) {
                    return Err(invalid(format!(
                        "AppArmor profile '{name}' is requested, but AppArmor is not enabled on this host"
                    )));
                }
                // Container managers name their own profile without being asked.
                apparmor_profile = None;
            } else if let Some(ref loaded) = host.apparmor_profiles {
                let is_loaded = loaded
                    .lines()
                    .filter_map(|line| line.rsplit_once(" ("))
                    .any(|(loaded, _)| loaded == name);
                if !is_loaded {
                    let hint = if name == KESTREL_APPARMOR_PROFILE {
                        "; load it with `apparmor_parser -r deploy/apparmor-kestrel-default`"
                    } else {
                        ""
                    };
                    return Err(invalid(format!(
                        "AppArmor profile '{name}' is not loaded{hint}"
                    )));
                }
            }
        }

        let selinux_label = not_empty(process.selinux_label.as_ref());
        if let (Some(label), false) = (&selinux_label, host.selinux) {
            // Container managers set labels by themselves only where SELinux is enabled.
            return Err(invalid(format!(
                "SELinux label '{label}' is requested, but SELinux is not enabled on this host"
            )));
        }

        Ok(Self {
            seccomp: spec
                .linux
                .seccomp
                .as_ref()
                .map(SeccompFilter::compile)
                .transpose()?,
            apparmor_profile,
            selinux_label,
        })
    }

    /// Whether `apply_labels` has anything to do.
    pub fn has_labels(&self) -> bool {
        self.apparmor_profile.is_some() || self.selinux_label.is_some()
    }

    /// Confine the calling process from its next `execve` on. `proc` is the host's `/proc`: the
    /// container may have put something else in place of its own.
    pub fn apply_labels(&self, proc: &OwnedFd) -> Result<(), RuntimeError> {
        if let Some(ref name) = self.apparmor_profile {
            let command = format!("exec {name}");
            // Older kernels have only the file shared by all security modules.
            let fd = syscall::open_write_at(proc, c"self/attr/apparmor/exec")
                .or_else(|_| syscall::open_write_at(proc, c"self/attr/exec"));
            write_attribute(fd, &command, &format!("AppArmor profile '{name}'"))?;
        }
        if let Some(ref label) = self.selinux_label {
            let fd = syscall::open_write_at(proc, c"self/attr/exec");
            write_attribute(fd, label, &format!("SELinux label '{label}'"))?;
        }
        Ok(())
    }

    /// Install the seccomp filter. See `apply_process_credentials` for when.
    pub fn apply_seccomp(&self) -> Result<(), RuntimeError> {
        self.seccomp.as_ref().map_or(Ok(()), SeccompFilter::install)
    }
}

fn write_attribute(
    file: Result<File, RuntimeError>,
    value: &str,
    what: &str,
) -> Result<(), RuntimeError> {
    file?
        .write_all(value.as_bytes())
        .map_err(|source| RuntimeError::Syscall {
            op: format!("apply {what}"),
            source,
        })
}

impl ContainerSecurity {
    pub fn prepare(spec: &OciSpec) -> Result<Self, RuntimeError> {
        Self::prepare_on(&Host::detect(), spec)
    }

    fn prepare_on(host: &Host, spec: &OciSpec) -> Result<Self, RuntimeError> {
        let process = ProcessSecurity::prepare_on(host, &spec.process, spec)?;
        let profile = spec
            .process
            .apparmor_profile
            .as_deref()
            .unwrap_or("unconfined");
        if process.apparmor_profile.is_none() && !matches!(profile, "" | "unconfined") {
            tracing::warn!(
                "running without AppArmor profile '{profile}': this host has no AppArmor"
            );
        }
        let mount_label = not_empty(spec.linux.mount_label.as_ref());
        if let (Some(label), false) = (&mount_label, host.selinux) {
            return Err(invalid(format!(
                "SELinux mount label '{label}' is requested, but SELinux is not enabled on this host"
            )));
        }

        let namespaces = &spec.linux.namespaces;
        let own: Vec<NamespaceType> = namespaces
            .iter()
            .filter(|ns| !is_host_namespace(ns))
            .map(|ns| ns.ns_type)
            .collect();
        let mut sysctls = Vec::new();
        for (name, value) in &spec.linux.sysctl {
            match check_sysctls([(name, value)], &own) {
                Ok(()) => sysctls.push((name.clone(), value.clone())),
                // These only loosen restrictions, so nothing is lost without them.
                Err(err) if is_default_sysctl(name, value) => {
                    tracing::warn!("running without a container manager's default: {err}");
                }
                Err(err) => return Err(err),
            }
        }
        Ok(Self {
            process,
            sysctls,
            mount_label,
        })
    }

    pub fn process(&self) -> &ProcessSecurity {
        &self.process
    }

    /// Set the sysctls. The caller must be in the container's namespaces, which decide whose
    /// settings change, but still see the host's `/proc`.
    pub fn apply_sysctls(&self) -> Result<(), RuntimeError> {
        for (name, value) in &self.sysctls {
            let path: PathBuf = sysctl_path(name)?;
            let written = OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|mut file| file.write_all(value.as_bytes()));
            match written {
                Ok(()) => {}
                Err(err) if is_default_sysctl(name, value) => {
                    // This runs in the helper, which has no log.
                    syscall::print_error(&format!(
                        "[kestrel-init] warning: running without sysctl {name}={value}: {err}"
                    ));
                }
                Err(source) => return Err(io_error(&path, source)),
            }
        }
        Ok(())
    }
}

/// Whether a container would join a namespace that this process is in.
fn is_host_namespace(ns: &LinuxNamespace) -> bool {
    let Some(path) = ns.path.as_deref().filter(|p| !p.is_empty()) else {
        return false;
    };
    let name = match ns.ns_type {
        NamespaceType::Network => "net",
        NamespaceType::Ipc => "ipc",
        NamespaceType::Uts => "uts",
        // No sysctl depends on the others.
        _ => return false,
    };
    let identity = |path: &Path| fs::metadata(path).map(|m| (m.dev(), m.ino()));
    match (
        identity(Path::new(path)),
        identity(&Path::new("/proc/self/ns").join(name)),
    ) {
        (Ok(theirs), Ok(ours)) => theirs == ours,
        _ => true,
    }
}

/// The data for mounting a file system so that its files get the SELinux label `label`.
pub fn labelled_mount_data(
    fs_type: &str,
    data: Option<String>,
    label: Option<&str>,
) -> Option<String> {
    match label {
        // The kernel labels the files of all others by itself, or it takes no label here.
        Some(label) if matches!(fs_type, "tmpfs" | "devpts" | "ramfs") => {
            let context = format!("context=\"{label}\"");
            Some(data.map_or(context.clone(), |data| format!("{data},{context}")))
        }
        _ => data,
    }
}

/// Open the `/proc` that the caller sees now, to use it after changing namespaces.
pub fn open_proc() -> Result<OwnedFd, RuntimeError> {
    let proc: OwnedFd = File::open("/proc")
        .map_err(|e| io_error(Path::new("/proc"), e))?
        .into();
    syscall::check_is_proc(proc.as_raw_fd())?;
    Ok(proc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn spec(process: &str, linux: &str) -> Result<OciSpec, RuntimeError> {
        OciSpec::from_oci_json(&format!(
            r#"{{ "process": {{ "args": ["true"] {process} }}, "root": {{ "path": "rootfs" }},
                 "linux": {{ {linux} }} }}"#
        ))
    }

    fn refused(host: &Host, spec: &OciSpec) -> String {
        match ContainerSecurity::prepare_on(host, spec) {
            Err(RuntimeError::InvalidConfig(problem)) => problem,
            _ => String::new(),
        }
    }

    #[test]
    fn only_default_apparmor_profiles_may_be_missing() -> Result<(), Box<dyn Error>> {
        let without = Host::default();
        let with = Host {
            apparmor: true,
            apparmor_profiles: Some(
                "docker-default (enforce)\nmy profile (complain)\n".to_string(),
            ),
            selinux: false,
        };
        let profile = |name: &str| spec(&format!(r#", "apparmorProfile": "{name}""#), "");
        for name in [
            "cri-containerd.apparmor.d",
            "containers-default-0.60.0",
            "unconfined",
            "",
        ] {
            let security = ContainerSecurity::prepare_on(&without, &profile(name)?)?;
            assert!(!security.process().has_labels(), "{name}");
        }
        assert!(refused(&without, &profile("my profile")?).contains("not enabled"));
        for name in ["docker-default", "my profile"] {
            let security = ContainerSecurity::prepare_on(&with, &profile(name)?)?;
            assert_eq!(security.process.apparmor_profile.as_deref(), Some(name));
        }
        // Where there is AppArmor, the defaults must work, too.
        for name in ["cri-containerd.apparmor.d", "my", KESTREL_APPARMOR_PROFILE] {
            assert!(
                refused(&with, &profile(name)?).contains("not loaded"),
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn apparmor_counts_as_present_if_unsure() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        assert!(apparmor_enabled(Ok("Y\n".to_string()), true));
        assert!(!apparmor_enabled(Ok("N\n".to_string()), true));
        assert!(!apparmor_enabled(Err(NotFound.into()), true));
        assert!(apparmor_enabled(Err(NotFound.into()), false));
        assert!(apparmor_enabled(Err(PermissionDenied.into()), true));
    }

    #[test]
    fn selinux_labels_need_selinux() -> Result<(), Box<dyn Error>> {
        let label = "system_u:system_r:container_t:s0:c1,c2";
        let process = spec(&format!(r#", "selinuxLabel": "{label}""#), "")?;
        let mounts = spec("", &format!(r#""mountLabel": "{label}""#))?;
        for spec in [&process, &mounts] {
            assert!(refused(&Host::default(), spec).contains(label));
        }
        let host = Host {
            selinux: true,
            ..Host::default()
        };
        let security = ContainerSecurity::prepare_on(&host, &process)?;
        assert_eq!(security.process.selinux_label.as_deref(), Some(label));
        let security = ContainerSecurity::prepare_on(&host, &mounts)?;
        assert_eq!(security.mount_label.as_deref(), Some(label));
        Ok(())
    }

    #[test]
    fn sysctls_never_reach_the_host() -> Result<(), Box<dyn Error>> {
        let host = Host::default();
        let port = r#""net.ipv4.ip_unprivileged_port_start": "0""#;
        let own = r#""namespaces": [{ "type": "network" }, { "type": "ipc" }]"#;
        let hosts = r#""namespaces": [{ "type": "network", "path": "/proc/self/ns/net" }]"#;
        let with = |sysctl: &str, namespaces: &str| {
            spec("", &format!(r#""sysctl": {{ {sysctl} }}, {namespaces}"#))
        };

        let applied = ContainerSecurity::prepare_on(&host, &with(port, own)?)?.sysctls;
        assert_eq!(applied.len(), 1);
        // A default is dropped, but nothing else is.
        assert!(ContainerSecurity::prepare_on(&host, &with(port, hosts)?)?
            .sysctls
            .is_empty());
        let backlog = r#""net.core.somaxconn": "99""#;
        assert!(refused(&host, &with(backlog, hosts)?).contains("somaxconn"));
        Ok(())
    }

    #[test]
    fn mounts_are_labelled_where_possible() {
        let mode = || Some("mode=755".to_string());
        let labelled = |fs_type| labelled_mount_data(fs_type, mode(), Some("a:b:c:s0:c1,c2"));
        assert_eq!(
            labelled("tmpfs").as_deref(),
            Some("mode=755,context=\"a:b:c:s0:c1,c2\"")
        );
        assert_eq!(labelled("proc"), mode());
        assert_eq!(labelled_mount_data("tmpfs", None, None), None);
    }
}

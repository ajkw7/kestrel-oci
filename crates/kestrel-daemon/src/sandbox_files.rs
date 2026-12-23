//! What containers of a pod get from it besides namespaces: `/etc/hostname`, `/etc/hosts`,
//! `/etc/resolv.conf` and `/dev/shm`, in a directory per sandbox and as containerd does it.

use kestrel_runtime::{MountSpec, SHM_OPTIONS};
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use crate::proto::cri_v1::DnsConfig;

/// For a node without `/etc/hosts`.
const DEFAULT_HOSTS: &str = "127.0.0.1\tlocalhost\n::1\tlocalhost\n";

/// The longest name the kernel takes.
const MAX_HOSTNAME: usize = 64;

const ETC_FILES: [&str; 3] = ["hostname", "hosts", "resolv.conf"];

/// The `/dev/shm` of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shm {
    Pod,
    Node,
    Own,
}

/// The files of one sandbox. Its directory need not exist.
pub struct SandboxFiles {
    dir: PathBuf,
}

impl SandboxFiles {
    pub fn new(dir: PathBuf) -> Self {
        // The path ends up in container configurations, which need an absolute one.
        Self {
            dir: std::path::absolute(&dir).unwrap_or(dir),
        }
    }

    /// Where the pod's IPC namespace is pinned.
    pub fn ipc(&self) -> PathBuf {
        self.dir.join("ipc")
    }

    pub fn shm(&self) -> PathBuf {
        self.dir.join("shm")
    }

    /// Without `resolv_conf`, the pod gets a copy of the node's, as of now.
    pub fn create(&self, hostname: &str, resolv_conf: Option<String>) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        set_mode(&self.dir, 0o700)?;
        let of_node = |path: &str| match fs::read(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            result => result.map(Some),
        };
        let hosts = of_node("/etc/hosts")?.unwrap_or_else(|| DEFAULT_HOSTS.into());
        let resolv_conf = match resolv_conf {
            Some(content) => content.into_bytes(),
            None => of_node("/etc/resolv.conf")?.unwrap_or_default(),
        };
        let contents = [format!("{hostname}\n").into_bytes(), hosts, resolv_conf];
        for (name, content) in ETC_FILES.iter().zip(contents) {
            let path = self.dir.join(name);
            fs::File::create_new(&path)?.write_all(&content)?;
            // All users of a container read them, whatever this process's umask is.
            set_mode(&path, 0o644)?;
        }
        Ok(())
    }

    /// The IPC namespace must be gone by now.
    pub fn remove(&self) -> std::io::Result<()> {
        match fs::remove_dir_all(&self.dir) {
            Err(err) if err.kind() != ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    /// Add the files in `/etc` to a container's requested mounts, which take precedence. Containers
    /// may change them for the whole pod, unless their root is read-only.
    pub fn add_etc(&self, mounts: &mut Vec<MountSpec>, readonly_rootfs: bool) {
        let options: &[&str] = match readonly_rootfs {
            true => &["bind", "nosuid", "nodev", "noexec", "ro"],
            false => &["bind", "nosuid", "nodev", "noexec"],
        };
        let mount = |name| bind(&self.dir.join(name), &format!("/etc/{name}"), options);
        add_mounts(mounts, ETC_FILES.map(mount).into());
    }

    /// Add `/dev/shm` to a container's requested mounts, which take precedence.
    pub fn add_shm(&self, mounts: &mut Vec<MountSpec>, shm: Shm) {
        let own = match shm {
            Shm::Pod => Some(bind(
                &self.shm(),
                "/dev/shm",
                &["bind", "nosuid", "nodev", "noexec"],
            )),
            Shm::Node => {
                let of_node = Path::new("/dev/shm");
                of_node
                    .is_dir()
                    .then(|| bind(of_node, "/dev/shm", &["bind"]))
            }
            Shm::Own => Some(own_shm()),
        };
        add_mounts(mounts, own.into_iter().collect());
    }
}

fn own_shm() -> MountSpec {
    let options = ["nosuid", "nodev", "noexec"].into_iter();
    MountSpec {
        destination: "/dev/shm".to_string(),
        fs_type: "tmpfs".to_string(),
        source: "shm".to_string(),
        options: options
            .chain(SHM_OPTIONS.split(','))
            .map(String::from)
            .collect(),
    }
}

fn bind(source: &Path, destination: &str, options: &[&str]) -> MountSpec {
    MountSpec {
        destination: destination.to_string(),
        fs_type: "none".to_string(),
        source: source.display().to_string(),
        options: options.iter().copied().map(String::from).collect(),
    }
}

/// Add those of `own` that `mounts` leaves room for, and put all in an order in which none hides
/// another below it.
fn add_mounts(mounts: &mut Vec<MountSpec>, mut own: Vec<MountSpec>) {
    own.retain(|new| !is_taken(mounts, &new.destination));
    mounts.append(&mut own);
    mounts.sort_by_key(|m| normalized(&m.destination).components().count());
}

/// Whether something is requested at `destination`, or a volume above it in which a file or
/// directory would first have to be created to mount anything there.
fn is_taken(requested: &[MountSpec], destination: &str) -> bool {
    let destination = normalized(destination);
    // The root itself is no volume. Of several mounts at one place, the last is on top.
    let above = requested
        .iter()
        .map(|mount| (normalized(&mount.destination), mount))
        .filter(|(path, _)| path.parent().is_some() && destination.starts_with(path))
        .max_by_key(|(path, _)| path.components().count());
    above.is_some_and(|(path, mount)| match destination.strip_prefix(&path) {
        Ok(rest) if !rest.as_os_str().is_empty() => !Path::new(&mount.source).join(rest).exists(),
        _ => true,
    })
}

fn normalized(path: &str) -> PathBuf {
    let mut normalized = PathBuf::from("/");
    for component in Path::new(path).components() {
        match component {
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir => {
                normalized.pop();
            }
            _ => {}
        }
    }
    normalized
}

/// The content of a `resolv.conf` for `dns`, or `None` if it says nothing. What could add a line or
/// a value of its own is refused, and returned.
pub fn resolv_conf(dns: Option<&DnsConfig>) -> Result<Option<String>, String> {
    let Some(dns) = dns.filter(|dns| **dns != DnsConfig::default()) else {
        return Ok(None);
    };
    let words = |what: &str, words: &[String]| {
        let is_word = |word: &&String| {
            !word.is_empty() && word.len() <= 255 && word.chars().all(|c| c.is_ascii_graphic())
        };
        match words.iter().find(|word| !is_word(word)) {
            Some(word) => Err(format!("invalid DNS {what} {word:?}")),
            None => Ok(words.join(" ")),
        }
    };
    let mut content = String::new();
    if !dns.searches.is_empty() {
        content += &format!("search {}\n", words("search domain", &dns.searches)?);
    }
    for server in &dns.servers {
        if !is_dns_server(server) {
            return Err(format!("invalid DNS server {server:?}"));
        }
        content += &format!("nameserver {server}\n");
    }
    if !dns.options.is_empty() {
        content += &format!("options {}\n", words("option", &dns.options)?);
    }
    Ok(Some(content))
}

/// An address, for IPv6 also one with a zone, such as `fe80::1%eth0`.
fn is_dns_server(server: &str) -> bool {
    match server.split_once('%') {
        Some((address, zone)) => {
            address.parse::<Ipv6Addr>().is_ok()
                && !zone.is_empty()
                && zone.chars().all(|c| c.is_ascii_graphic() && c != '%')
        }
        None => server.parse::<IpAddr>().is_ok(),
    }
}

/// A name that the kernel takes and that is one word of one line.
pub fn is_hostname(name: &str) -> bool {
    let is_allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');
    !name.is_empty() && name.len() <= MAX_HOSTNAME && name.chars().all(is_allowed)
}

/// The node's own name.
pub fn node_hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| is_hostname(name))
        .unwrap_or_else(|| "localhost".to_string())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests;

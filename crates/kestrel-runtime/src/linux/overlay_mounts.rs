//! Finds out which image layers are mounted, for containers whose layers nobody recorded.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use crate::linux::{namespaces, syscall};

/// The overlay file systems that are mounted anywhere on this host, as far as this process can see.
#[derive(Debug, Default)]
pub struct OverlayMounts {
    mounts: BTreeSet<Overlay>,
    /// Whether there are certainly no others.
    complete: bool,
}

#[derive(Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Overlay {
    upper_dir: PathBuf,
    lower_dirs: Vec<PathBuf>,
}

impl OverlayMounts {
    /// Looks into the mount namespaces of all processes: that of a container keeps its root file system,
    /// also where the daemon that mounted it had a namespace of its own and has ended.
    pub fn find() -> Self {
        let mut found = Self {
            mounts: BTreeSet::new(),
            complete: sees_all_processes(),
        };
        let Ok(processes) = fs::read_dir("/proc") else {
            return Self::default();
        };
        let mut seen = BTreeSet::new();
        for process in processes {
            let Ok(process) = process else {
                found.complete = false;
                continue;
            };
            let is_process = |name: &str| name.bytes().all(|b| b.is_ascii_digit());
            if !process.file_name().to_str().is_some_and(is_process) {
                continue;
            }
            let dir = process.path();
            let read = fs::read_link(dir.join("ns/mnt")).and_then(|namespace| {
                if !seen.contains(&namespace) {
                    let table = fs::read(dir.join("mountinfo"))?;
                    found.mounts.extend(overlays_in(&table));
                    seen.insert(namespace);
                }
                Ok(())
            });
            if read.is_err() && !has_ended(&dir) {
                found.complete = false;
            }
        }
        found
    }

    /// The layers of the container with the directory `overlay`. `None` if they are unknown. May list
    /// more than that, but never less.
    pub fn lower_dirs_of(&self, overlay: &Path) -> Option<Vec<PathBuf>> {
        let of = |mounts: &mut dyn Iterator<Item = &Overlay>| -> Vec<PathBuf> {
            mounts.flat_map(|m| m.lower_dirs.clone()).collect()
        };
        // Overlays with many layers are mounted through descriptors, which say nothing later.
        let is_known = |dirs: &Vec<PathBuf>| !dirs.iter().any(|dir| dir.starts_with("/proc"));
        if self.complete {
            // Whichever is the container's. If it is not mounted, as after a reboot, nothing will ever
            // mount it again.
            return Some(of(&mut self.mounts.iter())).filter(is_known);
        }
        // Another daemon may have meant something else by a relative path.
        let upper_dir = overlay.join("upper");
        let dirs = of(&mut self
            .mounts
            .iter()
            .filter(|m| upper_dir.is_absolute() && m.upper_dir == upper_dir));
        Some(dirs).filter(|dirs| !dirs.is_empty() && is_known(dirs))
    }
}

/// Whether `/proc` shows every process of the host, and this one may look into all of them.
fn sees_all_processes() -> bool {
    // `PROC_PID_INIT_INO`, the same on all kernels.
    const INITIAL_PID_NAMESPACE: &str = "pid:[4026531836]";
    let init = fs::read_link("/proc/1/ns/pid");
    init.is_ok_and(|ns| ns == Path::new(INITIAL_PID_NAMESPACE))
        && syscall::effective_uid() == 0
        && namespaces::in_initial_user_namespace()
}

/// Whether the process with this directory in `/proc` is gone, or waits to be reaped with all its
/// threads.
fn has_ended(process: &Path) -> bool {
    let is_zombie = || {
        let stat = fs::read_to_string(process.join("stat"))?;
        let state = stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.bytes().next());
        let threads = fs::read_dir(process.join("task"))?.count();
        Ok(matches!(state, Some(b'Z' | b'X')) && threads <= 1)
    };
    is_zombie().unwrap_or_else(|err: io::Error| {
        err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH)
    })
}

/// The overlay file systems in a `mountinfo` file.
fn overlays_in(mountinfo: &[u8]) -> Vec<Overlay> {
    mountinfo
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
            // After the optional fields: the type, the source and the options of the file system.
            let end = fields.iter().position(|field| *field == b"-")?;
            let &[b"overlay", _, options] = fields.get(end + 1..)? else {
                return None;
            };
            let mut overlay = Overlay::default();
            for option in options.split(|b| *b == b',') {
                if let Some(dir) = option.strip_prefix(b"upperdir=") {
                    // The daemon escapes some characters for `mount`, and the kernel keeps that.
                    overlay.upper_dir = split_dirs(&unescape(dir)).into_iter().next()?;
                } else if let Some(dirs) = option.strip_prefix(b"lowerdir=") {
                    overlay.lower_dirs.extend(split_dirs(&unescape(dirs)));
                } else if let Some(dir) = option.strip_prefix(b"lowerdir+=") {
                    overlay.lower_dirs.push(path(unescape(dir)));
                }
            }
            Some(overlay)
        })
        .collect()
}

fn path(bytes: Vec<u8>) -> PathBuf {
    OsString::from_vec(bytes).into()
}

/// Undo how the kernel writes spaces, commas and the like: as `\054`.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let code = after.get(..3).filter(|_| first == b'\\');
        let code =
            code.and_then(|code| u8::from_str_radix(std::str::from_utf8(code).ok()?, 8).ok());
        bytes.push(code.unwrap_or(first));
        rest = if code.is_some() { &after[3..] } else { after };
    }
    bytes
}

/// Split what `escape_mount_path` has written, with colons in between.
fn split_dirs(list: &[u8]) -> Vec<PathBuf> {
    let mut dirs = vec![Vec::new()];
    let mut bytes = list.iter().copied();
    while let Some(byte) = bytes.next() {
        let byte = match byte {
            b':' => {
                dirs.push(Vec::new());
                continue;
            }
            b'\\' => bytes.next().unwrap_or(byte),
            byte => byte,
        };
        if let Some(dir) = dirs.last_mut() {
            dir.push(byte);
        }
    }
    // Two colons in a row come before layers that only hold data.
    dirs.retain(|dir| !dir.is_empty());
    dirs.into_iter().map(path).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &[u8] = br"24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
90 24 0:50 / /s/containers/a/overlay/merged rw shared:2 master:1 - overlay overlay rw,lowerdir=/s/layers/top:/s/layers/base,upperdir=/s/containers/a/overlay/upper,workdir=/s/containers/a/overlay/work
91 24 0:51 / / rw - overlay overlay rw,lowerdir=/s/with\\\134\072colon\134\054\040x,upperdir=/s\134\054t/containers/b/overlay/upper,workdir=/w
";

    fn dirs(names: &[&str]) -> Option<Vec<PathBuf>> {
        Some(names.iter().map(PathBuf::from).collect())
    }

    #[test]
    fn finds_the_layers_of_a_container() {
        let mut found = OverlayMounts {
            mounts: overlays_in(TABLE).into_iter().collect(),
            complete: false,
        };
        assert_eq!(found.mounts.len(), 2);
        let of = |found: &OverlayMounts, dir: &str| found.lower_dirs_of(Path::new(dir));
        let a = ["/s/layers/top", "/s/layers/base"];
        assert_eq!(of(&found, "/s/containers/a/overlay"), dirs(&a));
        assert_eq!(
            of(&found, "/s,t/containers/b/overlay"),
            dirs(&["/s/with\\:colon, x"])
        );
        // Not mounted, or only out of sight.
        assert_eq!(of(&found, "/s/containers/c/overlay"), None);

        found.complete = true;
        let all = [a[0], a[1], "/s/with\\:colon, x"];
        assert_eq!(of(&found, "/s/containers/c/overlay"), dirs(&all));
        found.mounts.insert(Overlay {
            upper_dir: "/s/containers/d/overlay/upper".into(),
            lower_dirs: vec!["/proc/self/fd/9".into()],
        });
        assert_eq!(of(&found, "/s/containers/c/overlay"), None);
        found.complete = false;
        assert_eq!(of(&found, "/s/containers/d/overlay"), None);
        assert_eq!(of(&found, "/s/containers/a/overlay"), dirs(&a));
        found.complete = true;
        found.mounts.clear();
        assert_eq!(of(&found, "/s/containers/c/overlay"), dirs(&[]));
    }

    #[test]
    fn a_process_that_runs_has_not_ended() {
        assert!(!has_ended(Path::new("/proc/self")));
        assert!(has_ended(Path::new("/proc/0")));
    }
}

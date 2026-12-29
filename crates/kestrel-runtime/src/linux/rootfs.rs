use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::linux::security::labelled_mount_data;
use crate::linux::syscall;
use crate::rootfs_files::{open_in_root, Directory, Entry, FileKind};
use crate::spec::MountSpec;
use crate::RuntimeError;

/// Parse OCI mount `options` into a Linux `mount(2)` bitmask and comma-separated data string.
fn parse_mount_options(options: &[String]) -> (libc::c_ulong, Option<String>) {
    let mut flags: libc::c_ulong = 0;
    let mut data: Vec<&str> = Vec::new();
    for opt in options {
        match opt.as_str() {
            "ro" => flags |= libc::MS_RDONLY,
            "rw" => flags &= !libc::MS_RDONLY,
            "nosuid" => flags |= libc::MS_NOSUID,
            "noexec" => flags |= libc::MS_NOEXEC,
            "nodev" => flags |= libc::MS_NODEV,
            "relatime" => flags |= libc::MS_RELATIME,
            "strictatime" => flags |= libc::MS_STRICTATIME,
            "noatime" => flags |= libc::MS_NOATIME,
            "nodiratime" => flags |= libc::MS_NODIRATIME,
            "sync" => flags |= libc::MS_SYNCHRONOUS,
            "dirsync" => flags |= libc::MS_DIRSYNC,
            "bind" => flags |= libc::MS_BIND,
            "rbind" => flags |= libc::MS_BIND | libc::MS_REC,
            "remount" => flags |= libc::MS_REMOUNT,
            "private" => flags |= libc::MS_PRIVATE,
            "rprivate" => flags |= libc::MS_PRIVATE | libc::MS_REC,
            "slave" => flags |= libc::MS_SLAVE,
            "rslave" => flags |= libc::MS_SLAVE | libc::MS_REC,
            "shared" => flags |= libc::MS_SHARED,
            "rshared" => flags |= libc::MS_SHARED | libc::MS_REC,
            "defaults" | "" => {}
            other => data.push(other),
        }
    }
    let data_opt = if data.is_empty() {
        None
    } else {
        Some(data.join(","))
    };
    (flags, data_opt)
}

/// The mount flags that say how mounts and unmounts travel between namespaces.
const PROPAGATION: libc::c_ulong = libc::MS_PRIVATE | libc::MS_SLAVE | libc::MS_SHARED;

/// The directory in the new root filesystem where `pivot_root` puts the host's.
const PUT_OLD: &str = ".pivot_old";

/// Links in `/dev`, as in runc.
const DEV_LINKS: [(&str, &str); 5] = [
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
    ("ptmx", "pts/ptmx"),
];

/// The mount flags that take something away from a container.
const RESTRICTIONS: libc::c_ulong =
    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

/// The flags to remount a bind mount with. A remount replaces all flags, so those the mount already
/// has must be repeated: they would be lost, and a user namespace may not even clear them.
fn bind_remount_flags(requested: libc::c_ulong, current: libc::c_ulong) -> libc::c_ulong {
    libc::MS_BIND | libc::MS_REMOUNT | ((requested | current) & RESTRICTIONS)
}

/// Add the `RESTRICTIONS` in `requested` to the bind mount at `target`.
fn restrict_bind_mount(target: &Path, requested: libc::c_ulong) -> Result<(), RuntimeError> {
    let flags = bind_remount_flags(requested, syscall::mount_restrictions(target)?);
    syscall::mount(None, target, None, flags, None)
}

/// Bind `source` at `target`, with what is mounted below it if `flags` say so. Mounts made there later,
/// here or on the host, only show on the other side if `flags` ask for that.
fn bind_mount(source: &str, target: &Path, flags: libc::c_ulong) -> Result<(), RuntimeError> {
    let recursive = flags & libc::MS_REC;
    syscall::mount(Some(source), target, None, libc::MS_BIND | recursive, None)?;
    configure_bind_mount(target, flags)
}

/// Give the new bind mount at `target` the propagation and the restrictions in `flags`.
fn configure_bind_mount(target: &Path, flags: libc::c_ulong) -> Result<(), RuntimeError> {
    let recursive = flags & libc::MS_REC;
    // First, so that nothing done to this mount can reach the host.
    let propagation = match flags & PROPAGATION {
        0 => libc::MS_PRIVATE,
        kind => kind,
    };
    syscall::mount(None, target, None, propagation | recursive, None)?;
    if flags & RESTRICTIONS != 0 {
        restrict_bind_mount(target, flags)?;
    }
    if flags & libc::MS_RDONLY != 0 && recursive != 0 {
        // Before Linux 5.12, what is mounted below stays writable, as with runc.
        syscall::make_mounts_read_only(target)?;
    }
    Ok(())
}

impl Directory for OwnedFd {
    fn open(&self, name: &OsStr) -> io::Result<Option<Entry<Self>>> {
        let entry = match syscall::open_path_at(self, name) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            entry => File::from(entry?),
        };
        let is_link = entry.metadata()?.file_type().is_symlink();
        let entry = Self::from(entry);
        Ok(Some(if is_link {
            Entry::Link(syscall::read_link(&entry)?)
        } else {
            Entry::Other(entry)
        }))
    }

    fn create(&self, name: &OsStr, kind: FileKind) -> io::Result<()> {
        match kind {
            FileKind::Directory => syscall::make_dir_at(self, name),
            FileKind::File => syscall::make_file_at(self, name),
        }
    }
}

/// A path to what `file` refers to, wherever that is by now. It leads below what is mounted there later.
fn path_of(file: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// The container's root filesystem before `pivot_root`. Links in it could lead to the host's files, and
/// other containers can change volumes that are mounted already. So whatever is mounted or created goes
/// through descriptors.
struct NewRoot<'a> {
    path: &'a Path,
    /// A file system of our own, with a directory `Directory` and a file `File` to mount on. The kernel
    /// has no way to refer to a new mount on a descriptor, but one can be moved there.
    stage: OwnedFd,
}

impl<'a> NewRoot<'a> {
    fn new(path: &'a Path) -> Result<Self, RuntimeError> {
        let (dir, _) = open_or_create(path, PUT_OLD, FileKind::Directory)?;
        let target = path_of(&dir);
        syscall::mount(Some("tmpfs"), &target, Some("tmpfs"), 0, Some("mode=700"))?;
        // Again, as `dir` is below the new mount.
        let (stage, _) = open_or_create(path, PUT_OLD, FileKind::Directory)?;
        // Volumes that hold this root filesystem must not show it.
        let flags = libc::MS_UNBINDABLE;
        syscall::mount(None, &path_of(&stage), None, flags, None)?;
        for kind in [FileKind::Directory, FileKind::File] {
            let name = format!("{kind:?}");
            stage
                .create(OsStr::new(&name), kind)
                .map_err(|source| RuntimeError::Io { path: name, source })?;
        }
        Ok(Self { path, stage })
    }

    /// `None` if there is nothing at `path`.
    fn find(&self, path: &str) -> Result<Option<(OwnedFd, PathBuf)>, RuntimeError> {
        open_in_root(syscall::open_path(self.path)?, path, None)
    }

    fn open_or_create(
        &self,
        path: &str,
        kind: FileKind,
    ) -> Result<(OwnedFd, PathBuf), RuntimeError> {
        open_or_create(self.path, path, kind)
    }

    /// Mount something on `target`, which is of the given kind. Returns the new mount.
    fn mount(
        &self,
        source: Option<&str>,
        (target, path): &(OwnedFd, PathBuf),
        kind: FileKind,
        fs_type: Option<&str>,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> Result<OwnedFd, RuntimeError> {
        let stage = path_of(&self.stage).join(format!("{kind:?}"));
        let mount = || {
            syscall::mount(source, &stage, fs_type, flags, data)?;
            let mounted = syscall::open_path(&stage)?;
            let stage = stage.display().to_string();
            syscall::mount(Some(&stage), &path_of(target), None, libc::MS_MOVE, None)?;
            Ok(mounted)
        };
        mount().map_err(|err| match err {
            RuntimeError::Syscall { source, .. } => RuntimeError::Syscall {
                op: format!("mount(/{})", path.display()),
                source,
            },
            err => err,
        })
    }

    /// Like `bind_mount`, on a `target` of the given kind.
    fn bind(
        &self,
        source: &str,
        target: &(OwnedFd, PathBuf),
        kind: FileKind,
        flags: libc::c_ulong,
    ) -> Result<(), RuntimeError> {
        let bind = libc::MS_BIND | (flags & libc::MS_REC);
        let mounted = self.mount(Some(source), target, kind, None, bind, None)?;
        configure_bind_mount(&path_of(&mounted), flags)
    }
}

/// Open `path` in the root filesystem `root`, with the path that it has there. What is missing is
/// created, `path` itself as `kind`.
fn open_or_create(
    root: &Path,
    path: &str,
    kind: FileKind,
) -> Result<(OwnedFd, PathBuf), RuntimeError> {
    open_in_root(syscall::open_path(root)?, path, Some(kind))?.ok_or_else(|| RuntimeError::Io {
        path: path.to_string(),
        source: ErrorKind::NotFound.into(),
    })
}

/// How the host's mounts are seen from the container's namespace until its own root is in place: no
/// closer than `mounts` need.
fn host_propagation(mounts: &[MountSpec]) -> libc::c_ulong {
    let wanted = mounts
        .iter()
        .filter(|m| is_bind_mount(m))
        .fold(0, |wanted, m| wanted | parse_mount_options(&m.options).0);
    if wanted & libc::MS_SHARED != 0 {
        libc::MS_SHARED
    } else if wanted & libc::MS_SLAVE != 0 {
        libc::MS_SLAVE
    } else {
        libc::MS_PRIVATE
    }
}

/// Fail unless mounts made below `source` later can reach a container, and with `both_ways` also the
/// other way round.
pub fn check_propagation(source: &Path, both_ways: bool) -> Result<(), RuntimeError> {
    let io_error = |path: &Path, source| RuntimeError::Io {
        path: path.display().to_string(),
        source,
    };
    let real = fs::canonicalize(source).map_err(|e| io_error(source, e))?;
    let table = Path::new("/proc/self/mountinfo");
    let mounts = fs::read_to_string(table).map_err(|e| io_error(table, e))?;
    let kind = propagation_of(&mounts, &real);
    if kind.contains("shared:") || (!both_ways && kind.contains("master:")) {
        return Ok(());
    }
    let needed = if both_ways {
        "shared"
    } else {
        "shared or slave"
    };
    Err(RuntimeError::InvalidConfig(format!(
        "the propagation of '{}' cannot work, because it is not on a {needed} mount",
        source.display()
    )))
}

/// The optional fields in `mountinfo` of the mount that holds `path`.
fn propagation_of(mountinfo: &str, path: &Path) -> String {
    let mut found = (0, String::new());
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(mount_point) = fields.get(4) else {
            continue;
        };
        let mount_point = ["\\040", "\\011", "\\012", "\\134"]
            .iter()
            .zip([" ", "\t", "\n", "\\"])
            .fold((*mount_point).to_string(), |name, (code, char)| {
                name.replace(code, char)
            });
        // Of several at the same place, the last one is on top.
        if path.starts_with(&mount_point) && mount_point.len() >= found.0 {
            let optional = fields.iter().skip(6).take_while(|field| **field != "-");
            found = (
                mount_point.len(),
                optional.copied().collect::<Vec<_>>().join(" "),
            );
        }
    }
    found.1
}

/// Prepare container rootfs mounts, bind mounts, `/proc`, `/sys`, `/dev`, `maskedPaths`,
/// `readonlyPaths`, and execute `pivot_root`. With `allow_suid`, setuid files and file capabilities
/// work, but only for the container: the host's mount stays as it is. New file systems get the SELinux label `mount_label`.
pub fn setup_container_rootfs(
    merged_rootfs: &Path,
    mounts: &[MountSpec],
    readonly: bool,
    allow_suid: bool,
    masked_paths: &[String],
    readonly_paths: &[String],
    mount_label: Option<&str>,
) -> Result<(), RuntimeError> {
    // 1. Keep the container's mounts from reaching the host. Volumes that ask for propagation need the
    // host's mounts as they are, and then what holds the new root must be private at least.
    let from_host = host_propagation(mounts);
    syscall::mount(None, Path::new("/"), None, libc::MS_REC | from_host, None)?;
    if from_host != libc::MS_PRIVATE {
        make_mount_of_private(merged_rootfs)?;
    }

    // 2. Bind-mount merged_rootfs onto itself (required by pivot_root).
    let rootfs_str = merged_rootfs.display().to_string();
    syscall::mount(
        Some(&rootfs_str),
        merged_rootfs,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )?;
    syscall::mount(
        None,
        merged_rootfs,
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )?;
    // Device nodes that came with an image must not work, also without a device cgroup. This also
    // covers root filesystems mounted by others. `/dev` is a mount of its own.
    restrict_bind_mount(merged_rootfs, libc::MS_NODEV)?;
    if allow_suid {
        let kept = syscall::mount_restrictions(merged_rootfs)? & !libc::MS_NOSUID;
        let flags = bind_remount_flags(0, kept);
        syscall::mount(None, merged_rootfs, None, flags, None)?;
    }

    let tmpfs_data = |data: &str| labelled_mount_data("tmpfs", Some(data.to_string()), mount_label);
    let has_mount_dest = |dest: &str| mount_at(mounts, dest).is_some();
    let new_root = NewRoot::new(merged_rootfs)?;
    let mount_default = |fs_type: &str, dest: &str, flags, data: Option<String>| {
        let dir = FileKind::Directory;
        let target = new_root.open_or_create(dest, dir)?;
        let (source, data) = (Some(fs_type), data.as_deref());
        new_root.mount(source, &target, dir, source, flags, data)
    };

    // 3. Mount essential virtual filesystems if not already specified in `mounts`. This comes
    // first, as it would hide mounts below them, such as kubelet's `/dev/termination-log`.
    if !has_mount_dest("/proc") {
        mount_default("proc", "proc", 0, None)?;
    }

    if !has_mount_dest("/sys") {
        mount_default(
            "sysfs",
            "sys",
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            None,
        )?;
    }

    if !has_mount_dest("/dev") {
        mount_default(
            "tmpfs",
            "dev",
            libc::MS_NOSUID | libc::MS_STRICTATIME,
            tmpfs_data("mode=755,size=65536k"),
        )?;
    }

    // 4. Apply OCI/user-supplied mounts inside merged_rootfs.
    let mut dev_is_bind = false;
    for m in mounts {
        if m.destination.trim_start_matches('/').is_empty() {
            continue;
        }
        let (flags, data) = parse_mount_options(&m.options);
        let is_bind = is_bind_mount(m);

        let kind = if is_bind && !Path::new(&m.source).is_dir() {
            FileKind::File
        } else {
            FileKind::Directory
        };
        let target = new_root.open_or_create(&m.destination, kind)?;
        if is_bind {
            new_root.bind(&m.source, &target, kind, flags)?;
        } else {
            let fs_type = if m.fs_type.is_empty() {
                None
            } else {
                Some(m.fs_type.as_str())
            };
            let source = if m.source.is_empty() {
                fs_type
            } else {
                Some(m.source.as_str())
            };
            let data = labelled_mount_data(&m.fs_type, data, mount_label);
            // With a kind of propagation among its flags, `mount` would mount nothing.
            let propagation = flags & PROPAGATION;
            let flags = if propagation == 0 {
                flags
            } else {
                flags & !(propagation | libc::MS_REC)
            };
            let mounted = if flags & libc::MS_REMOUNT == 0 {
                new_root.mount(source, &target, kind, fs_type, flags, data.as_deref())?
            } else {
                syscall::mount(source, &path_of(&target.0), fs_type, flags, data.as_deref())?;
                target.0.try_clone().map_err(|source| RuntimeError::Io {
                    path: m.destination.clone(),
                    source,
                })?
            };
            let mounted = path_of(&mounted);
            if propagation != 0 {
                syscall::mount(None, &mounted, None, propagation, None)?;
            }
            if let (Some(label), "mqueue") = (mount_label, m.fs_type.as_str()) {
                syscall::set_selinux_label(&mounted, label)?;
            }
        }
        // Links in the image can make a volume with another destination end up at `/dev`.
        if new_root
            .find("dev")?
            .is_some_and(|(_, dev)| dev.starts_with(&target.1))
        {
            dev_is_bind = is_bind;
        }
    }

    set_up_dev(&new_root, mounts, dev_is_bind, mount_label)?;
    syscall::umount2(&path_of(&new_root.stage), libc::MNT_DETACH)?;

    // 5. Pivot root into merged_rootfs and lazily unmount the old host root.
    let (put_old, old) = open_or_create(merged_rootfs, PUT_OLD, FileKind::Directory)?;
    syscall::pivot_root(merged_rootfs, &path_of(&put_old))?;
    env::set_current_dir("/").map_err(|source| RuntimeError::Io {
        path: "/".to_string(),
        source,
    })?;
    // Or the host's file systems would be unmounted there as well.
    let old = Path::new("/").join(old);
    syscall::mount(None, &old, None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    syscall::umount2(&old, libc::MNT_DETACH)?;
    let _ = fs::remove_dir(&old);

    // 6. Apply OCI `maskedPaths`.
    for mp in masked_paths {
        let p = Path::new(mp);
        if !p.exists() {
            continue;
        }
        if p.is_dir() {
            syscall::mount(
                Some("tmpfs"),
                p,
                Some("tmpfs"),
                libc::MS_RDONLY,
                tmpfs_data("size=0").as_deref(),
            )?;
        } else {
            bind_mount("/dev/null", p, 0)?;
        }
    }

    // 7. Apply OCI `readonlyPaths`.
    for rp in readonly_paths {
        let p = Path::new(rp);
        if !p.exists() {
            continue;
        }
        bind_mount(rp, p, libc::MS_REC | libc::MS_RDONLY)?;
    }

    if readonly {
        restrict_bind_mount(Path::new("/"), libc::MS_RDONLY)?;
    }

    Ok(())
}

/// Make the mount that holds `path` private.
fn make_mount_of_private(path: &Path) -> Result<(), RuntimeError> {
    for dir in path.ancestors() {
        match syscall::mount(None, dir, None, libc::MS_PRIVATE, None) {
            // Nothing is mounted here.
            Err(RuntimeError::Syscall { ref source, .. })
                if source.raw_os_error() == Some(libc::EINVAL) => {}
            result => return result,
        }
    }
    Ok(())
}

fn is_bind_mount(mount: &MountSpec) -> bool {
    parse_mount_options(&mount.options).0 & libc::MS_BIND != 0
        || matches!(mount.fs_type.as_str(), "bind" | "none")
}

/// The mount that ends up at `destination`, however that is spelled.
fn mount_at<'a>(mounts: &'a [MountSpec], destination: &str) -> Option<&'a MountSpec> {
    // `components` ignores repeated and trailing slashes and `.`.
    let relative = |path: &str| Path::new("/").join(path).components().collect::<PathBuf>();
    mounts
        .iter()
        .rfind(|m| relative(&m.destination) == relative(destination))
}

/// Add to `/dev` what programs expect there: a devpts, the usual devices and links. With `is_bind`,
/// it is a directory of the host's.
fn set_up_dev(
    root: &NewRoot,
    mounts: &[MountSpec],
    is_bind: bool,
    mount_label: Option<&str>,
) -> Result<(), RuntimeError> {
    if mount_at(mounts, "/dev/pts").is_none() {
        let dir = FileKind::Directory;
        // Nothing may be created in a directory of the host's, nor its devpts be hidden.
        let target = match root.find("dev/pts")? {
            Some(found) if is_bind => {
                let path = path_of(&found.0);
                (path.is_dir() && !syscall::is_devpts(&path)?).then_some(found)
            }
            None if is_bind => None,
            _ => Some(root.open_or_create("dev/pts", dir)?),
        };
        if let Some(target) = target {
            let data = labelled_mount_data(
                "devpts",
                Some("newinstance,ptmxmode=0666,mode=0620".to_string()),
                mount_label,
            );
            root.mount(
                Some("devpts"),
                &target,
                dir,
                Some("devpts"),
                libc::MS_NOSUID | libc::MS_NOEXEC,
                data.as_deref(),
            )?;
        }
    }
    if is_bind {
        return Ok(());
    }

    for dev_node in ["null", "zero", "full", "random", "urandom", "tty"] {
        let host_node = Path::new("/dev").join(dev_node);
        let target_node = format!("dev/{dev_node}");
        if host_node.exists() && root.find(&target_node)?.is_none() {
            let file = FileKind::File;
            let _ = root
                .open_or_create(&target_node, file)
                .and_then(|target| root.bind(&host_node.display().to_string(), &target, file, 0));
        }
    }

    let (dev, _) = root.open_or_create("dev", FileKind::Directory)?;
    for (name, target) in DEV_LINKS {
        // Does not follow a link in place of `name`, and leaves alone whatever is there.
        match symlink(target, path_of(&dev).join(name)) {
            Err(err) if err.kind() == ErrorKind::ReadOnlyFilesystem => break,
            Err(err) if err.kind() != ErrorKind::AlreadyExists => {
                return Err(RuntimeError::Io {
                    path: format!("/dev/{name}"),
                    source: err,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{bind_remount_flags, is_bind_mount, mount_at, syscall, RESTRICTIONS};
    use crate::spec::MountSpec;
    use std::path::Path;

    #[test]
    fn mounts_are_found_however_they_are_spelled() {
        let mount = |destination: &str, fs_type: &str, options: &[&str]| MountSpec {
            destination: destination.to_string(),
            fs_type: fs_type.to_string(),
            source: String::new(),
            options: options.iter().map(|o| (*o).to_string()).collect(),
        };
        let mounts = [
            mount("/dev/", "tmpfs", &["nosuid"]),
            mount("dev//./pts", "", &["rbind"]),
        ];
        assert!(mount_at(&mounts, "/dev").is_some_and(|m| !is_bind_mount(m)));
        assert!(mount_at(&mounts, "/dev/pts").is_some_and(is_bind_mount));
        assert!(mount_at(&mounts, "/dev/shm").is_none());
        // The last one is on top.
        let mounts = [mount("/dev", "tmpfs", &[]), mount("/dev", "bind", &[])];
        assert!(mount_at(&mounts, "/dev").is_some_and(is_bind_mount));
    }

    #[test]
    fn read_only_remount_keeps_the_other_restrictions() {
        let kept = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        let remount = libc::MS_BIND | libc::MS_REMOUNT;
        assert_eq!(
            bind_remount_flags(libc::MS_RDONLY, kept),
            remount | libc::MS_RDONLY | kept
        );
        assert_eq!(
            bind_remount_flags(libc::MS_RDONLY, 0),
            remount | libc::MS_RDONLY
        );
        // Requested restrictions count as well, and nothing but restrictions is passed on.
        let requested = libc::MS_REC | libc::MS_NOSUID;
        assert_eq!(
            bind_remount_flags(requested, libc::MS_RDONLY),
            remount | libc::MS_RDONLY | libc::MS_NOSUID
        );
    }

    /// Compares with what the kernel lists for every mount this process can see.
    #[test]
    fn reads_the_restrictions_of_a_mount() -> Result<(), Box<dyn std::error::Error>> {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
        let proc = mounts
            .lines()
            .map(|line| line.split(' ').collect::<Vec<_>>())
            .rfind(|fields| fields.get(4) == Some(&"/proc"))
            .ok_or("/proc is not a mount")?;
        let expected = [
            ("ro", libc::MS_RDONLY),
            ("nosuid", libc::MS_NOSUID),
            ("nodev", libc::MS_NODEV),
            ("noexec", libc::MS_NOEXEC),
        ]
        .iter()
        .filter(|(name, _)| proc[5].split(',').any(|option| option == *name))
        .fold(0, |flags, (_, flag)| flags | flag);
        assert_eq!(syscall::mount_restrictions(Path::new("/proc"))?, expected);
        assert_eq!(expected & !RESTRICTIONS, 0);
        Ok(())
    }
}

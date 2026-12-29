//! Files inside a container's root filesystem, accessed from outside the container.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::RuntimeError;

/// A directory that stays the same one when others rename it or put a link in its place.
#[cfg(any(target_os = "linux", test))]
pub(crate) trait Directory: Sized {
    /// What is called `name` in this directory, if anything. Links are not followed.
    fn open(&self, name: &std::ffi::OsStr) -> std::io::Result<Option<Entry<Self>>>;
    /// Fails if there is anything called `name`, also a link.
    fn create(&self, name: &std::ffi::OsStr, kind: FileKind) -> std::io::Result<()>;
}

#[cfg(any(target_os = "linux", test))]
pub(crate) enum Entry<D> {
    Link(PathBuf),
    Other(D),
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileKind {
    Directory,
    File,
}

/// Open `path` inside `root` and return it with the path that it has there. Links are followed as in
/// `resolve_in_root`. Other containers can change a volume at the same time, so this goes from one
/// open directory to the next, and never uses a path twice.
///
/// If `path` does not exist, it is created as `missing`, or this returns `None`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn open_in_root<D: Directory>(
    root: D,
    path: &str,
    missing: Option<FileKind>,
) -> Result<Option<(D, PathBuf)>, RuntimeError> {
    /// More than a path has links. Others can keep removing what is created here.
    const MAX_DETOURS: usize = 255;
    let failed = |source| RuntimeError::Io {
        path: path.to_string(),
        source,
    };
    // The next name is the last one here.
    let mut pending: Vec<OsString> = Vec::new();
    let add = |pending: &mut Vec<OsString>, path: &Path| {
        let names = path.components().rev().filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        });
        pending.extend(names);
    };
    add(&mut pending, Path::new(path));

    let mut below: Vec<(D, OsString)> = Vec::new();
    let mut detours = 0;
    while let Some(name) = pending.pop() {
        if name == ".." {
            below.pop();
            continue;
        }
        let dir = below.last().map_or(&root, |(dir, _)| dir);
        match dir.open(&name).map_err(failed)? {
            Some(Entry::Other(entry)) => {
                below.push((entry, name));
                continue;
            }
            Some(Entry::Link(target)) => {
                if target.has_root() {
                    below.clear();
                }
                add(&mut pending, &target);
            }
            None => {
                let Some(kind) = missing else {
                    return Ok(None);
                };
                let kind = if pending.is_empty() {
                    kind
                } else {
                    FileKind::Directory
                };
                match dir.create(&name, kind) {
                    Err(err) if err.kind() != std::io::ErrorKind::AlreadyExists => {
                        return Err(failed(err));
                    }
                    // Look at it like at anything else, as it may have been replaced already.
                    _ => pending.push(name),
                }
            }
        }
        detours += 1;
        if detours > MAX_DETOURS {
            return Err(failed(std::io::Error::other("too many symbolic links")));
        }
    }
    let resolved = below.iter().map(|(_, name)| name).collect();
    let entry = below.pop().map_or(root, |(entry, _)| entry);
    Ok(Some((entry, resolved)))
}

/// Resolve `path` inside `root` the way the container will see it: links in the image, absolute
/// ones included, are followed relative to `root` and cannot lead out of it. This runs before
/// `pivot_root`, so following them normally would create files and mounts on the host.
pub(crate) fn resolve_in_root(root: &Path, path: &str) -> Result<PathBuf, RuntimeError> {
    const MAX_LINKS: usize = 40;
    let mut resolved = PathBuf::new();
    let mut links = 0;
    let mut pending: VecDeque<OsString> = VecDeque::new();
    pending.push_back(OsString::from(path));

    while let Some(part) = pending.pop_front() {
        let mut comps = Path::new(&part).components();
        let Some(first) = comps.next() else {
            continue;
        };
        let rest = comps.as_path();
        if !rest.as_os_str().is_empty() {
            pending.push_front(rest.as_os_str().to_owned());
        }
        match first {
            Component::RootDir => resolved.clear(),
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir | Component::Prefix(_) => {}
            Component::Normal(name) => {
                let candidate = root.join(&resolved).join(name);
                match fs::read_link(&candidate) {
                    Ok(link) => {
                        links += 1;
                        if links > MAX_LINKS {
                            return Err(RuntimeError::Io {
                                path: path.to_string(),
                                source: std::io::Error::other("too many symbolic links"),
                            });
                        }
                        pending.push_front(link.into_os_string());
                    }
                    // Not a link, or missing and to be created.
                    Err(_) => resolved.push(name),
                }
            }
        }
    }
    Ok(root.join(resolved))
}

/// Numeric identity of a user as defined by an image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UserIds {
    pub uid: u32,
    pub gid: u32,
    /// Groups that list the user as a member in the image's `/etc/group`.
    pub groups: Vec<u32>,
}

/// Look up `user[:group]`, each a name or a number, in the `/etc/passwd` and `/etc/group` of the
/// image at `root`. Numbers need not be listed there; the group then defaults to 0.
pub(crate) fn resolve_user(root: &Path, user_spec: &str) -> Result<UserIds, RuntimeError> {
    let (user, group) = match user_spec.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (user_spec, None),
    };
    let passwd = read_database(root, "etc/passwd")?;
    let groups = read_database(root, "etc/group")?;
    let entry = find_entry(&passwd, user);
    let unknown = |what: &str, name: &str| {
        RuntimeError::InvalidConfig(format!("{what} '{name}' is not defined in the image"))
    };

    let uid = match entry {
        Some((_, uid, _)) => uid,
        None => parse_id(user).ok_or_else(|| unknown("user", user))?,
    };
    let gid = match group {
        Some(group) => match find_entry(&groups, group) {
            Some((_, gid, _)) => gid,
            None => parse_id(group).ok_or_else(|| unknown("group", group))?,
        },
        None => entry
            .and_then(|(_, _, rest)| parse_id(rest.split(':').next()?))
            .unwrap_or(0),
    };
    let member_of = |name: &str| -> Vec<u32> {
        entries(&groups)
            .filter(|(_, _, members)| members.split(',').any(|m| m.trim() == name))
            .map(|(_, gid, _)| gid)
            .collect()
    };
    Ok(UserIds {
        uid,
        gid,
        groups: entry
            .map(|(name, _, _)| member_of(name))
            .unwrap_or_default(),
    })
}

/// The name, ID and remaining fields of each `name:password:id:rest` line.
fn entries(database: &str) -> impl Iterator<Item = (&str, u32, &str)> {
    database.lines().filter_map(|line| {
        let mut fields = line.splitn(4, ':');
        let name = fields.next()?;
        let id = parse_id(fields.nth(1)?)?;
        Some((name, id, fields.next().unwrap_or("")))
    })
}

fn find_entry<'a>(database: &'a str, key: &str) -> Option<(&'a str, u32, &'a str)> {
    entries(database)
        .find(|(name, _, _)| *name == key)
        .or_else(|| {
            let id = parse_id(key)?;
            entries(database).find(|(_, entry_id, _)| *entry_id == id)
        })
}

/// `u32::MAX` is excluded: to `setresuid` it means "leave unchanged".
fn parse_id(raw: &str) -> Option<u32> {
    raw.parse().ok().filter(|id| *id != u32::MAX)
}

fn read_database(root: &Path, path: &str) -> Result<String, RuntimeError> {
    const MAX_BYTES: u64 = 4 << 20;
    let path = resolve_in_root(root, path)?;
    if !path.is_file() {
        return Ok(String::new());
    }
    let mut content = Vec::new();
    fs::File::open(&path)
        .and_then(|file| file.take(MAX_BYTES).read_to_end(&mut content))
        .map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
    Ok(String::from_utf8_lossy(&content).into_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::{resolve_in_root, resolve_user, UserIds};
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn mount_targets_stay_inside_the_rootfs() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let root = tmp.path().join("rootfs");
        fs::create_dir_all(root.join("run/lock"))?;
        symlink("/run", root.join("abs"))?;
        symlink("../../../..", root.join("run/up"))?;
        symlink("abs/lock", root.join("chain"))?;
        symlink("loop", root.join("loop"))?;

        for (path, want) in [
            ("/etc/hosts", "etc/hosts"),
            ("/abs/secrets", "run/secrets"),
            ("/run/up/etc/shadow", "etc/shadow"),
            ("/chain/x", "run/lock/x"),
            ("/../../etc", "etc"),
        ] {
            assert_eq!(resolve_in_root(&root, path)?, root.join(want), "{path}");
        }
        assert!(resolve_in_root(&root, "/loop/x").is_err());
        Ok(())
    }

    #[test]
    fn users_come_from_the_image() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let root = tmp.path().join("rootfs");
        fs::create_dir_all(root.join("etc"))?;
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\napp:x:101:102::/:/bin/sh\n",
        )?;
        fs::write(
            root.join("etc/group"),
            "root:x:0:\napp:x:102:\nlogs:x:7:bob,app\n",
        )?;

        let ids = |uid, gid, groups: &[u32]| UserIds {
            uid,
            gid,
            groups: groups.to_vec(),
        };
        for (user, want) in [
            ("app", ids(101, 102, &[7])),
            ("101", ids(101, 102, &[7])),
            ("app:logs", ids(101, 7, &[7])),
            ("4000", ids(4000, 0, &[])),
            ("4000:5000", ids(4000, 5000, &[])),
        ] {
            assert_eq!(resolve_user(&root, user)?, want, "{user}");
        }
        assert!(resolve_user(&root, "nobody").is_err());
        assert!(resolve_user(&root, "app:nogroup").is_err());
        assert!(resolve_user(&root, "4294967295").is_err());

        // An image must not make us read the host's files.
        fs::write(tmp.path().join("passwd"), "evil:x:0:0::/:\n")?;
        fs::remove_file(root.join("etc/passwd"))?;
        symlink(tmp.path().join("passwd"), root.join("etc/passwd"))?;
        assert!(resolve_user(&root, "evil").is_err());
        Ok(())
    }
}

#[cfg(test)]
mod walk_tests {
    use super::{open_in_root, Directory, Entry, FileKind};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    #[derive(Clone)]
    enum Inode {
        Directory(BTreeMap<OsString, usize>),
        File,
        Link(PathBuf),
    }

    /// Done once, right after `name` was opened or created.
    struct Swap {
        name: &'static str,
        on_create: bool,
        link_to: &'static str,
    }

    #[derive(Default)]
    struct Disk {
        inodes: Vec<Inode>,
        swap: Option<Swap>,
    }

    #[derive(Clone)]
    struct Node {
        disk: Rc<RefCell<Disk>>,
        inode: usize,
    }

    impl Node {
        /// Another container puts a link in place of `name`.
        fn let_others_in(&self, name: &OsStr, created: bool) {
            let mut disk = self.disk.borrow_mut();
            let is_due = |swap: &Swap| swap.name == name && swap.on_create == created;
            if disk.swap.as_ref().is_some_and(is_due) {
                if let Some(swap) = disk.swap.take() {
                    disk.inodes.push(Inode::Link(swap.link_to.into()));
                    let link = disk.inodes.len() - 1;
                    if let Inode::Directory(names) = &mut disk.inodes[self.inode] {
                        names.insert(name.to_owned(), link);
                    }
                }
            }
        }

        fn add(&self, name: &OsStr, inode: Inode) -> io::Result<()> {
            let mut disk = self.disk.borrow_mut();
            let new = disk.inodes.len();
            match &mut disk.inodes[self.inode] {
                Inode::Directory(names) if names.contains_key(name) => {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                Inode::Directory(names) => names.insert(name.to_owned(), new),
                _ => return Err(io::ErrorKind::NotADirectory.into()),
            };
            disk.inodes.push(inode);
            Ok(())
        }

        /// All paths below this one, links with their targets.
        fn list(&self) -> Vec<String> {
            let mut found = Vec::new();
            let mut todo = vec![(String::new(), self.inode)];
            let disk = self.disk.borrow();
            while let Some((path, inode)) = todo.pop() {
                match &disk.inodes[inode] {
                    Inode::Directory(names) => {
                        found.push(format!("{path}/"));
                        for (name, inode) in names {
                            todo.push((format!("{path}/{}", name.to_string_lossy()), *inode));
                        }
                    }
                    Inode::File => found.push(path),
                    Inode::Link(target) => found.push(format!("{path} -> {}", target.display())),
                }
            }
            found.sort();
            found
        }
    }

    impl Directory for Node {
        fn open(&self, name: &OsStr) -> io::Result<Option<Entry<Self>>> {
            let inode = match &self.disk.borrow().inodes[self.inode] {
                Inode::Directory(names) => names.get(name).copied(),
                _ => return Err(io::ErrorKind::NotADirectory.into()),
            };
            let Some(inode) = inode else {
                return Ok(None);
            };
            if let Inode::Link(target) = &self.disk.borrow().inodes[inode] {
                return Ok(Some(Entry::Link(target.clone())));
            }
            self.let_others_in(name, false);
            let disk = Rc::clone(&self.disk);
            Ok(Some(Entry::Other(Self { disk, inode })))
        }

        fn create(&self, name: &OsStr, kind: FileKind) -> io::Result<()> {
            self.add(
                name,
                match kind {
                    FileKind::Directory => Inode::Directory(BTreeMap::new()),
                    FileKind::File => Inode::File,
                },
            )?;
            self.let_others_in(name, true);
            Ok(())
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A root with these directories and links.
    fn root(dirs: &[&str], links: &[(&str, &str)]) -> Result<Node, Box<dyn std::error::Error>> {
        let root = Node {
            disk: Rc::default(),
            inode: 0,
        };
        root.disk
            .borrow_mut()
            .inodes
            .push(Inode::Directory(BTreeMap::new()));
        for dir in dirs {
            open_in_root(root.clone(), dir, Some(FileKind::Directory))?;
        }
        for (path, target) in links {
            let path = Path::new(path);
            let dir = path.parent().and_then(Path::to_str).unwrap_or_default();
            let (dir, _) = open_in_root(root.clone(), dir, None)?.ok_or("no such directory")?;
            let name = path.file_name().ok_or("no name")?;
            dir.add(name, Inode::Link((*target).into()))?;
        }
        Ok(root)
    }

    #[test]
    fn links_are_followed_inside_the_root() -> TestResult {
        let root = root(
            &["run/lock"],
            &[
                ("abs", "/run"),
                ("run/up", "../../../.."),
                ("chain", "abs/lock"),
                ("dangling", "var/new"),
                ("loop", "loop"),
            ],
        )?;
        for (path, want) in [
            ("/etc/hosts", "etc/hosts"),
            ("/abs/secrets", "run/secrets"),
            ("/run/up/etc/shadow", "etc/shadow"),
            ("/chain/x", "run/lock/x"),
            ("/../../etc", "etc"),
            ("dangling", "var/new"),
            ("/", ""),
        ] {
            let kind = Some(FileKind::Directory);
            let (node, resolved) = open_in_root(root.clone(), path, kind)?.ok_or("missing")?;
            assert_eq!(resolved, Path::new(want), "{path}");
            let (same, _) = open_in_root(root.clone(), want, None)?.ok_or("missing")?;
            assert_eq!(node.inode, same.inode, "{path}");
        }
        assert!(open_in_root(root.clone(), "/loop/x", None).is_err());
        Ok(())
    }

    #[test]
    fn only_what_is_missing_is_created() -> TestResult {
        let root = root(&["etc"], &[])?;
        assert!(open_in_root(root.clone(), "etc/a/b", None)?.is_none());
        assert_eq!(root.list(), ["/", "/etc/"]);
        for _ in 0..2 {
            open_in_root(root.clone(), "etc/a/b", Some(FileKind::File))?.ok_or("missing")?;
            assert_eq!(root.list(), ["/", "/etc/", "/etc/a/", "/etc/a/b"]);
        }
        assert!(open_in_root(root.clone(), "etc/a/b/c", Some(FileKind::File)).is_err());
        // As many directories as a path can have.
        let deep = "d/".repeat(200);
        assert!(open_in_root(root, &deep, Some(FileKind::Directory))?.is_some());
        Ok(())
    }

    #[test]
    fn links_put_in_place_by_others_stay_inside_the_root() -> TestResult {
        let swap = |on_create| Swap {
            name: "sub",
            on_create,
            link_to: "/../../host",
        };
        // Between looking at the directory and using it.
        let open = root(&["vol/sub"], &[])?;
        open.disk.borrow_mut().swap = Some(swap(false));
        let (dir, _) = open_in_root(open.clone(), "vol/sub", None)?.ok_or("missing")?;
        let created = open_in_root(dir.clone(), "file", Some(FileKind::File))?;
        assert!(created.is_some());
        assert_eq!(dir.list(), ["/", "/file"]);
        assert_eq!(open.list(), ["/", "/vol/", "/vol/sub -> /../../host"]);

        // Between creating the directory and opening it.
        let create = root(&["vol"], &[])?;
        create.disk.borrow_mut().swap = Some(swap(true));
        let found = open_in_root(create.clone(), "vol/sub/file", Some(FileKind::File))?;
        assert_eq!(found.map(|(_, path)| path), Some("host/file".into()));
        assert_eq!(
            create.list(),
            [
                "/",
                "/host/",
                "/host/file",
                "/vol/",
                "/vol/sub -> /../../host"
            ]
        );
        Ok(())
    }
}

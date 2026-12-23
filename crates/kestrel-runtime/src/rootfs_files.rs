//! Files inside a container's root filesystem, accessed from outside the container.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::RuntimeError;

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

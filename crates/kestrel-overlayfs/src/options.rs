use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::OverlayError;

pub const WHITEOUT_PREFIX: &str = ".wh.";
pub const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";

/// How long the options for `mount(2)` can be: a page with the NUL at their end. The smallest page counts.
#[cfg(any(target_os = "linux", test))]
pub(crate) const MAX_MOUNT_DATA: usize = 4095;

/// Directory layout for a container's OverlayFS mount.
///
/// `lower_dirs` MUST be ordered **topmost layer first** (matching Linux overlayfs `lowerdir=top:...:base`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayLayout {
    pub base_dir: PathBuf,
    pub lower_dirs: Vec<PathBuf>,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_dir: PathBuf,
}

impl OverlayLayout {
    pub fn new(base_dir: PathBuf, lower_dirs: Vec<PathBuf>) -> Self {
        let upper_dir = base_dir.join("upper");
        let work_dir = base_dir.join("work");
        let merged_dir = base_dir.join("merged");
        Self {
            base_dir,
            lower_dirs,
            upper_dir,
            work_dir,
            merged_dir,
        }
    }

    pub fn validate(&self) -> Result<(), OverlayError> {
        if self.lower_dirs.is_empty() {
            return Err(OverlayError::EmptyLowerDirs);
        }
        Ok(())
    }

    /// Build the Linux kernel `mount(2)` option string for `overlay`.
    ///
    /// Example: `lowerdir=/layers/top:/layers/base,upperdir=/c/upper,workdir=/c/work`
    ///
    /// The kernel refuses to use a layer twice, as some images do. Only the topmost one counts then, as it
    /// hides or repeats everything that the others do.
    pub fn build_mount_options(&self) -> Result<String, OverlayError> {
        self.validate()?;
        let mut seen = BTreeSet::new();
        let lowers = self
            .lower_dirs
            .iter()
            .filter(|dir| seen.insert(*dir))
            .map(|p| escape_mount_path(p))
            .collect::<Vec<_>>()
            .join(":");
        let upper = escape_mount_path(&self.upper_dir);
        let work = escape_mount_path(&self.work_dir);
        Ok(format!("lowerdir={lowers},upperdir={upper},workdir={work}"))
    }

    /// The same layout with other names for its layers, as the kernel does not take more than
    /// `MAX_MOUNT_DATA` bytes. `name` is called once for every layer that counts.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn rename_layers(
        &self,
        mut name: impl FnMut(&Path) -> Result<PathBuf, OverlayError>,
    ) -> Result<Self, OverlayError> {
        let mut seen = BTreeSet::new();
        let layers = self.lower_dirs.iter().filter(|dir| seen.insert(*dir));
        Ok(Self {
            lower_dirs: layers.map(|dir| name(dir)).collect::<Result<_, _>>()?,
            ..self.clone()
        })
    }
}

/// Escape `:`, `,`, and `\` in paths per Linux kernel overlayfs mount option syntax.
pub fn escape_mount_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | ':' | ',' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpperDiffKind {
    AddedOrModified,
    Deleted,
    OpaqueDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpperDiffEntry {
    pub path: PathBuf,
    pub kind: UpperDiffKind,
}

/// Inspect `upper_dir` and classify entries as added/modified, deleted (OCI whiteout), or opaque dir.
pub fn inspect_upper_diff(upper_dir: &Path) -> Result<Vec<UpperDiffEntry>, OverlayError> {
    let mut entries = Vec::new();
    if !upper_dir.exists() {
        return Ok(entries);
    }
    collect_diff_recursive(upper_dir, upper_dir, &mut entries)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn collect_diff_recursive(
    root: &Path,
    current: &Path,
    out: &mut Vec<UpperDiffEntry>,
) -> Result<(), OverlayError> {
    let read_dir = fs::read_dir(current).map_err(|source| OverlayError::Io {
        path: current.display().to_string(),
        source,
    })?;

    for item in read_dir {
        let entry = item.map_err(|source| OverlayError::Io {
            path: current.display().to_string(),
            source,
        })?;
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let rel_dir = path
            .parent()
            .and_then(|p| p.strip_prefix(root).ok())
            .unwrap_or_else(|| Path::new(""));

        if file_name == OPAQUE_WHITEOUT {
            out.push(UpperDiffEntry {
                path: rel_dir.to_path_buf(),
                kind: UpperDiffKind::OpaqueDir,
            });
            continue;
        }

        if let Some(target_name) = file_name.strip_prefix(WHITEOUT_PREFIX) {
            out.push(UpperDiffEntry {
                path: rel_dir.join(target_name),
                kind: UpperDiffKind::Deleted,
            });
            continue;
        }

        let meta = fs::symlink_metadata(&path).map_err(|source| OverlayError::Io {
            path: path.display().to_string(),
            source,
        })?;

        if is_char_zero_zero(&meta) {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push(UpperDiffEntry {
                path: rel,
                kind: UpperDiffKind::Deleted,
            });
            continue;
        }

        let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        out.push(UpperDiffEntry {
            path: rel,
            kind: UpperDiffKind::AddedOrModified,
        });

        if meta.is_dir() {
            collect_diff_recursive(root, &path, out)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn is_char_zero_zero(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    meta.file_type().is_char_device() && meta.rdev() == 0
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn is_char_zero_zero(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::{OverlayLayout, MAX_MOUNT_DATA};
    use crate::OverlayError;
    use std::path::PathBuf;

    #[test]
    fn as_many_layers_as_images_can_have_fit_with_short_names() -> Result<(), OverlayError> {
        let store = "/var/lib/kestrel/images/layers";
        let mut layers: Vec<PathBuf> = (0..127)
            .map(|i| format!("{store}/{i:064x}-v5").into())
            .collect();
        layers.push(layers[0].clone());
        let id = "a".repeat(64);
        let base = format!("/var/lib/kestrel/runtime/containers/{id}/overlay");
        let layout = OverlayLayout::new(base.into(), layers);
        assert!(layout.build_mount_options()?.len() > MAX_MOUNT_DATA);

        let mut fd = 1000;
        let short = layout.rename_layers(|_| {
            fd += 1;
            Ok(format!("/proc/self/fd/{fd}").into())
        })?;
        assert_eq!(short.lower_dirs.len(), 127);
        assert_eq!(short.lower_dirs[0], PathBuf::from("/proc/self/fd/1001"));
        assert_eq!(short.upper_dir, layout.upper_dir);
        let options = format!("{},userxattr", short.build_mount_options()?);
        assert!(options.len() <= MAX_MOUNT_DATA, "{}", options.len());
        Ok(())
    }
}

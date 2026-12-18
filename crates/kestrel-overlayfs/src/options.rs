use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::OverlayError;

pub const WHITEOUT_PREFIX: &str = ".wh.";
pub const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";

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
    pub fn build_mount_options(&self) -> Result<String, OverlayError> {
        self.validate()?;
        let lowers = self
            .lower_dirs
            .iter()
            .map(|p| escape_mount_path(p))
            .collect::<Vec<_>>()
            .join(":");
        let upper = escape_mount_path(&self.upper_dir);
        let work = escape_mount_path(&self.work_dir);
        Ok(format!("lowerdir={lowers},upperdir={upper},workdir={work}"))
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
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_path_buf();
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
fn is_char_zero_zero(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    meta.file_type().is_char_device() && meta.rdev() == 0
}

#[cfg(not(target_os = "linux"))]
fn is_char_zero_zero(_meta: &fs::Metadata) -> bool {
    false
}

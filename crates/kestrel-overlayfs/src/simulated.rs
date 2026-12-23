use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::options::{is_char_zero_zero, OverlayLayout, OPAQUE_WHITEOUT, WHITEOUT_PREFIX};
use crate::{OverlayBackend, OverlayError};

pub const OVERLAY_METADATA_FILE: &str = ".kestrel-overlay.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimulatedOverlayMetadata {
    mount_options: String,
    lower_count: usize,
}

/// Cross-platform simulated OverlayFS backend.
///
/// Replays `lower_dirs` bottom-to-top followed by `upper_dir` into `merged_dir`,
/// honoring OCI whiteout files (`.wh.<name>`) and opaque directory markers (`.wh..wh..opq`),
/// and on Linux their OverlayFS forms (0:0 character devices and `trusted.overlay.opaque`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SimulatedOverlayBackend;

impl OverlayBackend for SimulatedOverlayBackend {
    fn mount(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        let mount_options = layout.build_mount_options()?;
        for dir in [&layout.upper_dir, &layout.work_dir, &layout.merged_dir] {
            fs::create_dir_all(dir).map_err(|source| OverlayError::Io {
                path: dir.display().to_string(),
                source,
            })?;
        }

        // Clear any stale contents in merged_dir before materializing layers.
        clear_dir_contents(&layout.merged_dir)?;

        // Replay lowers from base (last) to top (first).
        for layer in layout.lower_dirs.iter().rev() {
            if layer.exists() {
                apply_layer_dir(layer, &layout.merged_dir)?;
            }
        }

        // Apply upperdir on top if populated.
        if layout.upper_dir.exists() {
            apply_layer_dir(&layout.upper_dir, &layout.merged_dir)?;
        }

        let meta = SimulatedOverlayMetadata {
            mount_options,
            lower_count: layout.lower_dirs.len(),
        };
        let meta_path = layout.base_dir.join(OVERLAY_METADATA_FILE);
        let json = serde_json::to_string_pretty(&meta)?;
        fs::write(&meta_path, json).map_err(|source| OverlayError::Io {
            path: meta_path.display().to_string(),
            source,
        })?;
        Ok(())
    }

    fn unmount(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        if layout.merged_dir.exists() {
            fs::remove_dir_all(&layout.merged_dir).map_err(|source| OverlayError::Io {
                path: layout.merged_dir.display().to_string(),
                source,
            })?;
        }
        let meta_path = layout.base_dir.join(OVERLAY_METADATA_FILE);
        if meta_path.exists() {
            let _ = fs::remove_file(&meta_path);
        }
        Ok(())
    }
}

fn apply_layer_dir(src_dir: &Path, dst_dir: &Path) -> Result<(), OverlayError> {
    fs::create_dir_all(dst_dir).map_err(|source| OverlayError::Io {
        path: dst_dir.display().to_string(),
        source,
    })?;

    // Process opaque whiteout marker first so files created in this same layer survive.
    let opaque_marker = src_dir.join(OPAQUE_WHITEOUT);
    #[cfg(target_os = "linux")]
    let opaque_xattr = crate::linux_mount::has_opaque_xattr(src_dir);
    #[cfg(not(target_os = "linux"))]
    let opaque_xattr = false;
    if opaque_marker.exists() || opaque_xattr {
        clear_dir_contents(dst_dir)?;
    }

    let entries = fs::read_dir(src_dir).map_err(|source| OverlayError::Io {
        path: src_dir.display().to_string(),
        source,
    })?;

    for item in entries {
        let entry = item.map_err(|source| OverlayError::Io {
            path: src_dir.display().to_string(),
            source,
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == OPAQUE_WHITEOUT {
            continue;
        }
        if let Some(target_name) = name.strip_prefix(WHITEOUT_PREFIX) {
            remove_path_if_exists(&dst_dir.join(target_name))?;
            continue;
        }

        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_path).map_err(|source| OverlayError::Io {
            path: src_path.display().to_string(),
            source,
        })?;

        if is_char_zero_zero(&meta) {
            remove_path_if_exists(&dst_path)?;
        } else if meta.is_dir() {
            apply_layer_dir(&src_path, &dst_path)?;
        } else if meta.is_file() {
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent).map_err(|source| OverlayError::Io {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
            if dst_path.is_dir() {
                remove_path_if_exists(&dst_path)?;
            }
            fs::copy(&src_path, &dst_path).map_err(|source| OverlayError::Io {
                path: dst_path.display().to_string(),
                source,
            })?;
        }
    }
    Ok(())
}

fn clear_dir_contents(dir: &Path) -> Result<(), OverlayError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|source| OverlayError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for item in entries {
        let entry = item.map_err(|source| OverlayError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        remove_path_if_exists(&entry.path())?;
    }
    Ok(())
}

fn remove_path_if_exists(path: &Path) -> Result<(), OverlayError> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        fs::remove_dir_all(path).map_err(|source| OverlayError::Io {
            path: path.display().to_string(),
            source,
        })
    } else {
        fs::remove_file(path).map_err(|source| OverlayError::Io {
            path: path.display().to_string(),
            source,
        })
    }
}

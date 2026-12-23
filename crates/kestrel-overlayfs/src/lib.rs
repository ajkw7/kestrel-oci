use std::path::PathBuf;
use thiserror::Error;

pub mod options;
pub mod simulated;

#[cfg(target_os = "linux")]
pub mod linux_mount;

pub use options::{
    escape_mount_path, inspect_upper_diff, OverlayLayout, UpperDiffEntry, UpperDiffKind,
};
pub use simulated::SimulatedOverlayBackend;

#[cfg(target_os = "linux")]
pub use linux_mount::LinuxOverlayBackend;

#[derive(Debug, Error)]
pub enum OverlayError {
    #[error("overlayfs requires at least one lowerdir layer")]
    EmptyLowerDirs,

    #[error("invalid mount option string containing NUL byte: {0}")]
    InvalidMountString(String),

    #[error("overlayfs mount failed on '{target}': {source}")]
    MountFailed {
        target: String,
        #[source]
        source: std::io::Error,
    },

    #[error("overlayfs unmount failed on '{target}': {source}")]
    UnmountFailed {
        target: String,
        #[source]
        source: std::io::Error,
    },

    #[error("overlayfs I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("overlayfs metadata serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Backend trait abstracting Linux kernel `mount(2)` and simulated overlayfs.
pub trait OverlayBackend: Send + Sync {
    fn mount(&self, layout: &OverlayLayout) -> Result<(), OverlayError>;
    fn unmount(&self, layout: &OverlayLayout) -> Result<(), OverlayError>;
}

/// High-level overlayfs manager for container rootfs directories.
#[derive(Debug, Clone)]
pub struct OverlayManager<B: OverlayBackend> {
    backend: B,
}

impl<B: OverlayBackend> OverlayManager<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn prepare_and_mount(
        &self,
        base_dir: PathBuf,
        lower_dirs: Vec<PathBuf>,
    ) -> Result<OverlayLayout, OverlayError> {
        let layout = OverlayLayout::new(base_dir, lower_dirs);
        layout.validate()?;
        self.backend.mount(&layout)?;
        Ok(layout)
    }

    pub fn unmount_and_cleanup(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        self.backend.unmount(layout)?;
        if layout.base_dir.exists() {
            std::fs::remove_dir_all(&layout.base_dir).map_err(|source| OverlayError::Io {
                path: layout.base_dir.display().to_string(),
                source,
            })?;
        }
        Ok(())
    }

    pub fn diff(&self, layout: &OverlayLayout) -> Result<Vec<UpperDiffEntry>, OverlayError> {
        inspect_upper_diff(&layout.upper_dir)
    }
}

#[cfg(target_os = "linux")]
pub fn default_backend() -> LinuxOverlayBackend {
    LinuxOverlayBackend
}

#[cfg(not(target_os = "linux"))]
pub fn default_backend() -> SimulatedOverlayBackend {
    SimulatedOverlayBackend
}

#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs;
use std::io;
use std::path::Path;

use crate::options::OverlayLayout;
use crate::{OverlayBackend, OverlayError};

/// Real Linux kernel OverlayFS backend using `mount(2)` and `umount2(2)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxOverlayBackend;

impl OverlayBackend for LinuxOverlayBackend {
    fn mount(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        let options = layout.build_mount_options()?;
        for dir in [&layout.upper_dir, &layout.work_dir, &layout.merged_dir] {
            fs::create_dir_all(dir).map_err(|source| OverlayError::Io {
                path: dir.display().to_string(),
                source,
            })?;
        }

        let source_c = cstring("overlay")?;
        let target_c = cstring(&layout.merged_dir.display().to_string())?;
        let fstype_c = cstring("overlay")?;
        let data_c = cstring(&options)?;

        // SAFETY: All CStrings are valid, NUL-terminated, and live for the duration of the syscall.
        let rc = unsafe {
            libc::mount(
                source_c.as_ptr(),
                target_c.as_ptr(),
                fstype_c.as_ptr(),
                0,
                data_c.as_ptr().cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            return Err(OverlayError::MountFailed {
                target: layout.merged_dir.display().to_string(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    fn unmount(&self, layout: &OverlayLayout) -> Result<(), OverlayError> {
        let merged: &Path = &layout.merged_dir;
        if !merged.exists() {
            return Ok(());
        }
        let target_c = cstring(&merged.display().to_string())?;

        // SAFETY: `target_c` is a valid NUL-terminated path string.
        let rc = unsafe { libc::umount2(target_c.as_ptr(), libc::MNT_DETACH) };
        if rc != 0 {
            return Err(OverlayError::UnmountFailed {
                target: merged.display().to_string(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }
}

fn cstring(value: &str) -> Result<CString, OverlayError> {
    CString::new(value).map_err(|_| OverlayError::InvalidMountString(value.to_string()))
}

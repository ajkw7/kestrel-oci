//! Holes at the start of a container's logs, where the space of what was copied elsewhere is given back.
//! Offsets in the files stay the same. Only Linux has them, and there not every file system.

use std::fs::File;
use std::io;
use std::path::Path;

/// Free the space of the first `end` bytes of a log. They read as zeros then.
#[cfg(target_os = "linux")]
pub fn free_start(path: &Path, end: u64) -> io::Result<()> {
    let file = File::options().write(true).open(path)?;
    crate::linux::syscall::punch_hole(&file, end)
}

#[cfg(not(target_os = "linux"))]
pub fn free_start(_path: &Path, _end: u64) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Fail if the start of files in `dir` cannot be freed.
pub fn check_support(dir: &Path) -> io::Result<()> {
    let path = dir.join(format!(".holes-{}", uuid::Uuid::new_v4().simple()));
    std::fs::write(&path, [0; 1])?;
    let result = free_start(&path, 1);
    let _ = std::fs::remove_file(&path);
    result
}

/// Where to go on reading at `offset`: behind the hole if there is one. May move the file's position.
#[cfg(target_os = "linux")]
pub fn skip_hole(file: &File, offset: u64) -> u64 {
    crate::linux::syscall::seek_data(file, offset).map_or(offset, |data| data.max(offset))
}

#[cfg(not(target_os = "linux"))]
pub fn skip_hole(_file: &File, offset: u64) -> u64 {
    offset
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{free_start, skip_hole};
    use std::fs::{self, File};
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn a_log_can_lose_its_start() -> Result<(), Box<dyn std::error::Error>> {
        const MIB: usize = 1 << 20;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stdout.log");
        fs::write(&path, vec![b'x'; 3 * MIB])?;
        File::open(&path)?.sync_all()?;
        assert_eq!(skip_hole(&File::open(&path)?, 5), 5);
        let before = fs::metadata(&path)?.blocks();
        match free_start(&path, 2 * MIB as u64) {
            Err(err) if err.kind() == std::io::ErrorKind::Unsupported => return Ok(()),
            result => result?,
        }
        let meta = fs::metadata(&path)?;
        assert_eq!(meta.len(), 3 * MIB as u64);
        assert!(meta.blocks() < before);
        let file = File::open(&path)?;
        assert_eq!(skip_hole(&file, 0), 2 * MIB as u64);
        assert_eq!(skip_hole(&file, 2 * MIB as u64 + 7), 2 * MIB as u64 + 7);
        // At the end there is neither data nor a hole.
        assert_eq!(skip_hole(&file, 3 * MIB as u64), 3 * MIB as u64);
        Ok(())
    }
}

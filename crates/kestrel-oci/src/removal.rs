use std::collections::BTreeSet;
use std::fmt::Display;
use std::fs::{self, DirEntry, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::layer_fs;
use crate::reference::{key_of, ImageName, ImageRef, Reference};
use crate::spec::StoredImageMetadata;
use crate::store::{io_err, read_ref, ImageStore};
use crate::OciError;

/// How long a removal waits for pulls and new containers before it leaves the files to a later one.
const LOCK_TIMEOUT: Duration = Duration::from_secs(3);

/// While this exists, no removal deletes blobs or layers, in this process or another. Needed from
/// before files are looked up until a reference or a container's record names them.
#[must_use]
#[derive(Debug)]
pub struct StoreHold {
    _lock: FileLock,
}

#[must_use]
#[derive(Debug)]
pub(crate) struct FileLock(pub(crate) File);

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the file is not enough: a container's process forked meanwhile may have a copy.
        let _ = self.0.unlock();
    }
}

/// Names of files in `blobs/sha256/` and of directories in `layers/`, in lower case.
#[derive(Default)]
struct Needed {
    blobs: BTreeSet<String>,
    layers: BTreeSet<String>,
}

impl ImageStore {
    /// Waits for a removal that is deleting files.
    pub async fn hold(&self) -> Result<StoreHold, OciError> {
        let (file, path) = self.lock_file("lock")?;
        let lock = move || file.lock_shared().map(|()| FileLock(file));
        tokio::task::spawn_blocking(move || lock().map(|_lock| StoreHold { _lock }))
            .await
            .unwrap_or_else(|err| Err(io::Error::other(err)))
            .map_err(|source| io_err(&path, source))
    }

    /// Remove a reference, and then all blobs and layers that nothing needs any more, including what
    /// earlier removals and interrupted pulls left.
    ///
    /// `in_use` lists the layer directories of all containers. It is called once no container can be
    /// created, provided that whoever creates them has a `StoreHold`. If it fails, or another
    /// reference is unreadable, no files are deleted.
    pub fn remove_image<E: Display>(
        &self,
        image_ref: &ImageRef,
        in_use: impl FnOnce() -> Result<Vec<PathBuf>, E>,
    ) -> Result<(), OciError> {
        let lock = self.lock_refs(true)?;
        // Of two, this one is outdated. It comes first, so that it is never the only one left.
        let mut refs: Vec<PathBuf> = self.plain_ref_path(image_ref)?.into_iter().collect();
        refs.push(self.ref_path(image_ref));
        self.remove_refs(lock, &refs, &image_ref.to_string(), in_use)
    }

    /// Like `remove_image`, for all references to the image with this manifest digest.
    pub fn remove_image_by_digest<E: Display>(
        &self,
        manifest_digest: &str,
        in_use: impl FnOnce() -> Result<Vec<PathBuf>, E>,
    ) -> Result<(), OciError> {
        self.remove_matching(
            |image| image.manifest_digest == manifest_digest,
            manifest_digest,
            in_use,
        )
    }

    /// Like `remove_image`, for all references that `name` stands for: one if it has a tag.
    pub fn remove_image_by_name<E: Display>(
        &self,
        name: &ImageName,
        in_use: impl FnOnce() -> Result<Vec<PathBuf>, E>,
    ) -> Result<(), OciError> {
        match name {
            ImageName::Ref(image_ref) if matches!(image_ref.reference, Reference::Tag(_)) => {
                self.remove_image(image_ref, in_use)
            }
            _ => self.remove_matching(|image| name.matches(image), &name.to_string(), in_use),
        }
    }

    fn remove_matching<E: Display>(
        &self,
        matches: impl Fn(&StoredImageMetadata) -> bool,
        image: &str,
        in_use: impl FnOnce() -> Result<Vec<PathBuf>, E>,
    ) -> Result<(), OciError> {
        let lock = self.lock_refs(true)?;
        let refs: Vec<PathBuf> = self
            .read_refs()?
            .chunk_by(|(_, a), (_, b)| a.reference == b.reference)
            .filter(|files| matches(&files[0].1))
            .flat_map(|files| files.iter().rev().map(|(path, _)| path.clone()))
            .collect();
        self.remove_refs(lock, &refs, image, in_use)
    }

    fn remove_refs<E: Display>(
        &self,
        lock: FileLock,
        refs: &[PathBuf],
        image: &str,
        in_use: impl FnOnce() -> Result<Vec<PathBuf>, E>,
    ) -> Result<(), OciError> {
        let mut found = false;
        for path in refs {
            match fs::remove_file(path) {
                Ok(()) => found = true,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(io_err(path, source)),
            }
        }
        if found {
            // After a power failure, no reference may be back whose files are gone.
            let dir = self.root().join("refs");
            layer_fs::sync_dir(&dir).map_err(|source| io_err(&dir, source))?;
        }
        drop(lock);
        self.collect_garbage(in_use)?;
        if found {
            Ok(())
        } else {
            Err(OciError::ImageNotFound(image.to_string()))
        }
    }

    fn collect_garbage<E: Display>(
        &self,
        in_use: impl FnOnce() -> Result<Vec<PathBuf>, E>,
    ) -> Result<(), OciError> {
        let Some(_lock) = self.lock_exclusively()? else {
            tracing::info!("the image store is in use; the next image removal frees the space");
            return Ok(());
        };
        let needed = self.needed_by_refs().map_err(|err| err.to_string());
        let needed = needed.and_then(|mut needed| {
            let lower_dirs = in_use().map_err(|err| err.to_string())?;
            needed
                .layers
                .extend(lower_dirs.iter().filter_map(|dir| dir_name(dir)));
            Ok(needed)
        });
        let needed = match needed {
            Ok(needed) => needed,
            Err(err) => {
                tracing::warn!("cannot tell which image files are needed, so all are kept: {err}");
                return Ok(());
            }
        };

        let blobs = self.root().join("blobs");
        let mut result = Ok(());
        if is_real_dir(&blobs)? {
            result = sweep(&blobs.join("sha256"), |entry, name| {
                let garbage =
                    is_temporary(name) || (is_digest(name) && !needed.blobs.contains(name));
                if garbage && entry.file_type()?.is_file() {
                    fs::remove_file(entry.path())?;
                }
                Ok(())
            });
        }
        let layers = self.root().join("layers");
        result.and(sweep(&layers, |entry, name| {
            let garbage = is_temporary(name) || (is_layer(name) && !needed.layers.contains(name));
            if !garbage || !entry.file_type()?.is_dir() {
                return Ok(());
            }
            let mut path = entry.path();
            if !is_temporary(name) {
                // Pulls reuse whatever has the name of a layer, so it must never be incomplete.
                let renamed = layers.join(format!(".tmp-{}", Uuid::new_v4()));
                fs::rename(&path, &renamed)?;
                path = renamed;
            }
            layer_fs::remove_tree(&path)
        }))
    }

    /// All references, with the files that hold them, sorted by reference. Where one also has a file
    /// under the name that the first version knows, that comes last and is outdated.
    pub(crate) fn read_refs(&self) -> Result<Vec<(PathBuf, StoredImageMetadata)>, OciError> {
        let refs_dir = self.root().join("refs");
        let mut refs = Vec::new();
        for item in fs::read_dir(&refs_dir).map_err(|source| io_err(&refs_dir, source))? {
            let path = item.map_err(|source| io_err(&refs_dir, source))?.path();
            let is_json = path.extension().is_some_and(|ext| ext == "json");
            // One that is being written.
            let is_unfinished = path
                .file_stem()
                .and_then(|name| name.to_str())
                .is_some_and(is_temporary);
            if !is_json || is_unfinished {
                continue;
            }
            // It may have been removed meanwhile.
            if let Some(meta) = read_ref(&path)? {
                refs.push((path, meta));
            }
        }
        refs.sort_by_cached_key(|(path, meta)| {
            let is_plain = path.file_stem() != Some(key_of(&meta.reference).as_ref());
            (meta.reference.clone(), is_plain)
        });
        Ok(refs)
    }

    /// Manifests are not stored, and references hold everything that is needed of them.
    fn needed_by_refs(&self) -> Result<Needed, OciError> {
        let mut needed = Needed::default();
        for (_, meta) in self.read_refs()? {
            for digest in meta.layer_digests.iter().chain([&meta.config_digest]) {
                needed.blobs.extend(dir_name(&self.blob_path(digest)?));
            }
            for digest in &meta.layer_digests {
                needed.layers.extend(dir_name(&self.layer_dir(digest)?));
            }
            // Images pulled by earlier versions have directories with other names.
            needed
                .layers
                .extend(meta.lower_dirs.iter().filter_map(|dir| dir_name(dir)));
        }
        Ok(needed)
    }

    pub(crate) fn lock_file(&self, name: &str) -> Result<(File, PathBuf), OciError> {
        let path = self.root().join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| io_err(&path, source))?;
        Ok((file, path))
    }

    /// `None` if the store stays in use.
    fn lock_exclusively(&self) -> Result<Option<StoreHold>, OciError> {
        let (file, path) = self.lock_file("lock")?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Some(StoreHold {
                        _lock: FileLock(file),
                    }))
                }
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => return Ok(None),
                Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(20)),
                Err(TryLockError::Error(source)) => return Err(io_err(&path, source)),
            }
        }
    }
}

/// Call `clean` with the entries of `dir` and their names in lower case. One that fails does not keep
/// the others from being cleaned. A `dir` that is a link is left alone.
fn sweep(
    dir: &Path,
    mut clean: impl FnMut(&DirEntry, &str) -> io::Result<()>,
) -> Result<(), OciError> {
    if !is_real_dir(dir)? {
        return Ok(());
    }
    let mut result = Ok(());
    for entry in fs::read_dir(dir).map_err(|source| io_err(dir, source))? {
        let entry = entry.map_err(|source| io_err(dir, source))?;
        let Some(name) = dir_name(&entry.path()) else {
            continue;
        };
        if let Err(source) = clean(&entry, &name) {
            result = result.and(Err(io_err(&entry.path(), source)));
        }
    }
    result
}

fn is_real_dir(path: &Path) -> Result<bool, OciError> {
    let meta = fs::symlink_metadata(path).map_err(|source| io_err(path, source))?;
    if !meta.is_dir() {
        tracing::warn!(
            "{} is not a directory, so nothing is deleted there",
            path.display()
        );
    }
    Ok(meta.is_dir())
}

fn dir_name(path: &Path) -> Option<String> {
    Some(path.file_name()?.to_str()?.to_ascii_lowercase())
}

/// Whether this is the name of something unfinished. Without a pull, it stays that way.
fn is_temporary(name: &str) -> bool {
    name.strip_prefix(".tmp-")
        .is_some_and(|id| Uuid::parse_str(id).is_ok())
}

fn is_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A digest, with a suffix unless it was extracted by the first version.
fn is_layer(name: &str) -> bool {
    match name.split_once("-v") {
        Some((digest, version)) => is_digest(digest) && version.parse::<u32>().is_ok(),
        None => is_digest(name),
    }
}

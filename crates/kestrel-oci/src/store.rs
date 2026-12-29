use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use tar::Archive;
use uuid::Uuid;

use crate::layer_fs;
use crate::layer_pax::{HeaderLog, PaxRecords};
use crate::reference::{ImageName, ImageRef, Reference};
use crate::removal::FileLock;
use crate::spec::StoredImageMetadata;
use crate::OciError;

/// Local content-addressable OCI image store (`blobs/sha256/`, `layers/`, `refs/`).
#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, OciError> {
        let root = root.into();
        for sub in ["blobs/sha256", "layers", "refs"] {
            let dir = root.join(sub);
            fs::create_dir_all(&dir).map_err(|source| OciError::Io {
                path: dir.display().to_string(),
                source,
            })?;
        }
        // Layers keep setuid files, so other host users must not reach them.
        let layers = root.join("layers");
        layer_fs::make_private(&layers).map_err(|source| io_err(&layers, source))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn parse_sha256_hex(digest: &str) -> Result<&str, OciError> {
        let Some(hex_part) = digest.strip_prefix("sha256:") else {
            return Err(OciError::InvalidDigest(digest.to_string()));
        };
        if hex_part.len() != 64 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(OciError::InvalidDigest(digest.to_string()));
        }
        Ok(hex_part)
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf, OciError> {
        let hex_part = Self::parse_sha256_hex(digest)?;
        Ok(self.root.join("blobs").join("sha256").join(hex_part))
    }

    pub fn layer_dir(&self, digest: &str) -> Result<PathBuf, OciError> {
        let hex_part = Self::parse_sha256_hex(digest)?;
        // The suffix marks the extraction format. Directories without it were unpacked without
        // modes, owners, hardlinks or whiteouts, those with `-v2` without devices, FIFOs and file
        // capabilities, those with `-v3` may be incomplete after a power failure, and those with
        // `-v4` hold only the first of several gzip members. New pulls do not reuse them, and
        // `renew_layers` replaces them.
        Ok(self.root.join("layers").join(format!("{hex_part}-v5")))
    }

    pub(crate) fn ref_path(&self, image_ref: &ImageRef) -> PathBuf {
        self.root
            .join("refs")
            .join(format!("{}.json", image_ref.sanitize_key()))
    }

    /// The file under the name that the first version knows, if this reference has it. A damaged file
    /// may have been that of another reference, but is of no use to that either.
    pub(crate) fn plain_ref_path(&self, image_ref: &ImageRef) -> Result<Option<PathBuf>, OciError> {
        let path = self.plain_path(image_ref);
        match read_ref(&path) {
            Ok(Some(meta)) if meta.reference == image_ref.to_string() => Ok(Some(path)),
            Ok(_) => Ok(None),
            Err(OciError::Json(_)) => Ok(Some(path)),
            Err(err) => Err(err),
        }
    }

    fn plain_path(&self, image_ref: &ImageRef) -> PathBuf {
        let name = format!("{}.json", image_ref.plain_key());
        self.root.join("refs").join(name)
    }

    /// Needed to look for references by name, as their files are renamed, and `exclusive` to change
    /// them. Not held for long. Unlike `StoreHold`, it says nothing about blobs and layers.
    pub(crate) fn lock_refs(&self, exclusive: bool) -> Result<FileLock, OciError> {
        let (file, path) = self.lock_file("refs-lock")?;
        let locked = if exclusive {
            file.lock()
        } else {
            file.lock_shared()
        };
        locked
            .map(|()| FileLock(file))
            .map_err(|source| io_err(&path, source))
    }

    pub fn has_blob(&self, digest: &str) -> Result<bool, OciError> {
        Ok(self.blob_path(digest)?.exists())
    }

    /// Unlike `has_blob`, notices most of what a power failure does to files.
    pub(crate) fn has_blob_of_size(&self, digest: &str, size: u64) -> Result<bool, OciError> {
        let path = self.blob_path(digest)?;
        Ok(fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == size))
    }

    pub fn read_blob_bytes(&self, digest: &str) -> Result<Vec<u8>, OciError> {
        let path = self.blob_path(digest)?;
        fs::read(&path).map_err(|source| OciError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    /// Stream `reader` into a temp file while computing SHA-256; atomically rename only if digest matches.
    /// Replaces a blob that is there already, as that may be damaged.
    pub fn write_verified_blob<R: Read>(
        &self,
        expected_digest: &str,
        mut reader: R,
    ) -> Result<PathBuf, OciError> {
        let final_path = self.blob_path(expected_digest)?;
        let dir = final_path.parent().unwrap_or(&self.root);
        let tmp_path = dir.join(format!(".tmp-{}", Uuid::new_v4()));

        let mut file = File::create(&tmp_path).map_err(|source| OciError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];

        loop {
            let n = reader.read(&mut buf).map_err(|source| OciError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(|source| OciError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        }

        let actual_digest = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual_digest != expected_digest {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(OciError::DigestMismatch {
                expected: expected_digest.to_string(),
                actual: actual_digest,
            });
        }

        // Otherwise a power failure could leave the name with only a part of the contents.
        file.sync_all()
            .map_err(|source| io_err(&tmp_path, source))?;
        drop(file);
        fs::rename(&tmp_path, &final_path)
            .and_then(|()| layer_fs::sync_dir(dir))
            .map_err(|source| io_err(&final_path, source))?;
        Ok(final_path)
    }

    /// Safely extract a tar (or tar.gz) layer blob into `layers/<sha256-hex>/`.
    /// Rejects path traversal (`..`, absolute/root paths, and paths through symlinks), and damaged
    /// blobs with `OciError::DigestMismatch`.
    pub fn extract_layer(&self, digest: &str, gzip: bool) -> Result<PathBuf, OciError> {
        let dest = self.layer_dir(digest)?;
        if dest.exists() {
            return Ok(dest);
        }

        let blob = self.blob_path(digest)?;
        let file = File::open(&blob).map_err(|source| OciError::Io {
            path: blob.display().to_string(),
            source,
        })?;

        let layers = self.root.join("layers");
        let tmp_dir = layers.join(format!(".tmp-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).map_err(|source| OciError::Io {
            path: tmp_dir.display().to_string(),
            source,
        })?;

        let mut reader = HashingReader::new(file);
        let extract_res = if gzip {
            // Several compressed parts in a row count as one, as pigz and eStargz write them.
            let decoder = MultiGzDecoder::new(&mut reader);
            unpack_tar_safely(decoder, &tmp_dir)
        } else {
            unpack_tar_safely(&mut reader, &tmp_dir)
        };
        // Damage to the blob comes first, as it may be the reason for any other error.
        let extract_res = match reader.finish() {
            Ok(actual) if actual == digest => extract_res,
            Ok(actual) => Err(OciError::DigestMismatch {
                expected: digest.to_string(),
                actual,
            }),
            Err(source) => Err(io_err(&blob, source)),
        };
        // Whoever finds the directory under its final name relies on it.
        let extract_res = extract_res.and_then(|skipped| {
            layer_fs::sync_tree(&tmp_dir).map_err(|source| io_err(&tmp_dir, source))?;
            Ok(skipped)
        });

        match extract_res {
            Ok(skipped) => log_skipped(digest, &skipped),
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(e);
            }
        }

        if let Err(source) = fs::rename(&tmp_dir, &dest) {
            let _ = fs::remove_dir_all(&tmp_dir);
            if dest.exists() {
                return Ok(dest);
            }
            return Err(OciError::Io {
                path: dest.display().to_string(),
                source,
            });
        }
        layer_fs::sync_dir(&layers).map_err(|source| io_err(&layers, source))?;

        Ok(dest)
    }

    /// Uses the name that the first version knows, so that a downgrade does not lose the image, unless
    /// another reference has that already.
    pub fn save_image_metadata(
        &self,
        image_ref: &ImageRef,
        meta: &StoredImageMetadata,
    ) -> Result<(), OciError> {
        let _lock = self.lock_refs(true)?;
        self.write_ref(image_ref, meta)
    }

    /// Needs the exclusive `lock_refs`.
    fn write_ref(&self, image_ref: &ImageRef, meta: &StoredImageMetadata) -> Result<(), OciError> {
        let path = self.ref_path(image_ref);
        let plain_path = self.plain_path(image_ref);
        let is_taken = match read_ref(&plain_path) {
            Ok(meta) => meta.is_some_and(|meta| meta.reference != image_ref.to_string()),
            Err(OciError::Json(_)) => false,
            Err(err) => return Err(err),
        };
        let dir = self.root.join("refs");
        let tmp = dir.join(format!(".tmp-{}.json", Uuid::new_v4()));
        let json = serde_json::to_string_pretty(meta)?;
        File::create(&tmp)
            .and_then(|mut file| {
                file.write_all(json.as_bytes())?;
                file.sync_all()
            })
            .map_err(|source| io_err(&tmp, source))?;
        // Of two files, this one counts. So the other can be replaced afterwards, whenever this ends.
        fs::rename(&tmp, &path).map_err(|source| io_err(&path, source))?;
        if !is_taken {
            match fs::rename(&path, &plain_path) {
                // Such a name can be too long.
                Err(err) if err.kind() == io::ErrorKind::InvalidFilename => {}
                renamed => renamed.map_err(|source| io_err(&plain_path, source))?,
            }
        }
        layer_fs::sync_dir(&dir).map_err(|source| io_err(&dir, source))
    }

    pub fn get_image(&self, image_ref: &ImageRef) -> Result<StoredImageMetadata, OciError> {
        let _lock = self.lock_refs(false)?;
        self.read_image(image_ref)
    }

    /// Needs `lock_refs`.
    fn read_image(&self, image_ref: &ImageRef) -> Result<StoredImageMetadata, OciError> {
        if let Some(meta) = read_ref(&self.ref_path(image_ref))? {
            return Ok(meta);
        }
        let plain = match self.plain_ref_path(image_ref)? {
            Some(path) => read_ref(&path)?,
            None => None,
        };
        plain.ok_or_else(|| OciError::ImageNotFound(image_ref.to_string()))
    }

    /// Unpack the layers of an image again that an earlier version unpacked, as they may be incomplete.
    /// Call this before a container is created from it, with a `StoreHold`. Later calls find the new
    /// directories. A layer whose blob is missing or damaged stays as it is.
    pub fn renew_layers(&self, mut meta: StoredImageMetadata) -> StoredImageMetadata {
        if meta.lower_dirs.len() != meta.layer_digests.len() {
            return meta;
        }
        let old = meta.clone();
        // One list starts with the topmost layer and the other one with the base.
        for (dir, digest) in meta.lower_dirs.iter_mut().rev().zip(&old.layer_digests) {
            match self.layer_dir(digest) {
                Ok(current) if current.file_name() != dir.file_name() => {}
                _ => continue,
            }
            let renewed = self
                .is_gzip_blob(digest)
                .and_then(|gzip| self.extract_layer(digest, gzip));
            match renewed {
                Ok(renewed) => *dir = renewed,
                Err(err) => tracing::warn!(
                    image = %old.reference,
                    "using a layer as an earlier version unpacked it, which may lack files; pull the image again to replace it: {err}"
                ),
            }
        }
        if meta.lower_dirs != old.lower_dirs {
            if let Err(err) = self.replace_image_metadata(&old, &meta) {
                tracing::warn!(image = %old.reference, "cannot record the renewed layers: {err}");
            }
        }
        meta
    }

    /// The media type of a layer is not stored.
    fn is_gzip_blob(&self, digest: &str) -> Result<bool, OciError> {
        let path = self.blob_path(digest)?;
        let mut start = Vec::new();
        File::open(&path)
            .and_then(|file| file.take(2).read_to_end(&mut start))
            .map_err(|source| io_err(&path, source))?;
        Ok(start == [0x1f, 0x8b])
    }

    /// Does nothing if the reference has been pulled again or removed meanwhile.
    fn replace_image_metadata(
        &self,
        old: &StoredImageMetadata,
        new: &StoredImageMetadata,
    ) -> Result<(), OciError> {
        let image_ref: ImageRef = old.reference.parse()?;
        let _lock = self.lock_refs(true)?;
        match self.read_image(&image_ref) {
            Ok(current) if current == *old => self.write_ref(&image_ref, new),
            Ok(_) | Err(OciError::ImageNotFound(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Look for an image that may have been pulled under another name. `None` if there is none.
    pub fn find_image(&self, name: &ImageName) -> Result<Option<StoredImageMetadata>, OciError> {
        if let ImageName::Ref(image_ref) = name {
            match self.get_image(image_ref) {
                Err(OciError::ImageNotFound(_)) => {}
                found => return found.map(Some),
            }
            if matches!(image_ref.reference, Reference::Tag(_)) {
                return Ok(None);
            }
        }
        Ok(self
            .list_images()?
            .into_iter()
            .find(|image| name.matches(image)))
    }

    pub fn list_images(&self) -> Result<Vec<StoredImageMetadata>, OciError> {
        let _lock = self.lock_refs(false)?;
        let refs = self.read_refs()?;
        let mut images: Vec<_> = refs.into_iter().map(|(_, meta)| meta).collect();
        images.dedup_by(|outdated, current| outdated.reference == current.reference);
        Ok(images)
    }
}

/// `None` if there is no such file.
pub(crate) fn read_ref(path: &Path) -> Result<Option<StoredImageMetadata>, OciError> {
    use io::ErrorKind::{InvalidFilename, NotFound};
    match fs::read(path) {
        Ok(json) => Ok(Some(serde_json::from_slice(&json)?)),
        // Names that the first version knows can be too long, so there is no such file either.
        Err(err) if matches!(err.kind(), NotFound | InvalidFilename) => Ok(None),
        Err(source) => Err(io_err(path, source)),
    }
}

/// Computes the digest of what is read through it.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    /// The digest of everything, including what has not been read yet.
    fn finish(mut self) -> io::Result<String> {
        io::copy(&mut self, &mut io::sink())?;
        Ok(format!("sha256:{}", hex::encode(self.hasher.finalize())))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Extract a tar stream into `dest` as an OverlayFS layer.
///
/// `dest` must be a directory only this process writes to. No symlink from the archive is ever
/// followed: an entry whose parent path runs through a link is rejected, so link targets
/// (absolute ones included) are stored as plain data to be resolved inside the container.
///
/// Devices and file capabilities need root. What has to be left out is returned, and does not make
/// unpacking fail. The image chooses the device numbers, so whoever makes a layer accessible to
/// others must mount it with `nodev`.
pub fn unpack_tar_safely<R: Read>(reader: R, dest: &Path) -> Result<Vec<SkippedItem>, OciError> {
    let headers = HeaderLog::default();
    let mut archive = Archive::new(headers.wrap(reader));
    let mut entries = archive.entries().map_err(|source| io_err(dest, source))?;
    let mut layer = LayerWriter {
        dest,
        privileged: layer_fs::is_privileged(),
        dir_attrs: BTreeMap::new(),
        whiteouts: BTreeSet::new(),
        missing: BTreeSet::new(),
        skipped: Vec::new(),
    };
    loop {
        headers.restart();
        let Some(item) = entries.next() else {
            break;
        };
        let mut entry = item.map_err(|source| io_err(dest, source))?;
        let pax = headers.take_records(entry.raw_header_position());
        layer.unpack_entry(&mut entry, pax)?;
        // The next headers are logged from here on.
        io::copy(&mut entry, &mut io::sink()).map_err(|source| io_err(dest, source))?;
    }
    layer.finish()
}

/// Something in a layer that could not be unpacked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedItem {
    pub path: PathBuf,
    pub kind: SkippedKind,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkippedKind {
    /// A device or FIFO, or a hard link to one that was skipped.
    SpecialFile,
    /// The capabilities of a file that is there otherwise.
    Capabilities,
}

fn log_skipped(digest: &str, skipped: &[SkippedItem]) {
    const EXAMPLES: usize = 5;
    for (kind, what) in [
        (SkippedKind::SpecialFile, "devices or FIFOs"),
        (SkippedKind::Capabilities, "files' capabilities"),
    ] {
        let items: Vec<_> = skipped.iter().filter(|item| item.kind == kind).collect();
        if items.is_empty() {
            continue;
        }
        let examples: Vec<String> = items
            .iter()
            .take(EXAMPLES)
            .map(|item| format!("{:?} ({})", item.path, item.reason))
            .collect();
        let more = if items.len() > EXAMPLES { ", ..." } else { "" };
        tracing::warn!(layer = %digest, "left out {} {what}: {}{more}", items.len(), examples.join(", "));
    }
}

/// The extended attribute that holds a file's capabilities, the only one taken from images. Others
/// could steer OverlayFS (`trusted.overlay.*`, `user.overlay.*`) or the host's security modules.
const CAPABILITY_RECORD: &[u8] = b"SCHILY.xattr.security.capability";

struct LayerWriter<'a> {
    dest: &'a Path,
    privileged: bool,
    /// Applied last: a read-only directory would block writing its own contents.
    dir_attrs: BTreeMap<PathBuf, FileAttrs>,
    whiteouts: BTreeSet<PathBuf>,
    /// Where a device or FIFO was skipped. Hard links to it are then skipped as well.
    missing: BTreeSet<PathBuf>,
    skipped: Vec<SkippedItem>,
}

impl LayerWriter<'_> {
    fn unpack_entry<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
        pax: io::Result<PaxRecords>,
    ) -> Result<(), OciError> {
        let (dest, privileged) = (self.dest, self.privileged);
        let raw_path = entry
            .path()
            .map_err(|source| io_err(dest, source))?
            .into_owned();
        let rel = sanitize_tar_path(&raw_path)?;
        let entry_type = entry.header().entry_type();
        if let Some(node) = SpecialFile::from_header(entry.header()) {
            return self.unpack_special(&rel, node, entry.header(), &pax);
        }
        if !(entry_type.is_dir()
            || entry_type.is_symlink()
            || entry_type.is_hard_link()
            || entry_type.is_file()
            || entry_type.is_contiguous()
            || entry_type.is_gnu_sparse())
        {
            return Ok(());
        }

        let attrs = FileAttrs::from_headers(entry.header(), &pax)
            .map_err(|source| io_err(&raw_path, source))?;
        let out_path = dest.join(&rel);
        let Some(name) = rel.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            if entry_type.is_dir() {
                self.dir_attrs.insert(rel, attrs);
                return Ok(());
            }
            return Err(OciError::UnsafeTarEntry(format!(
                "entry '{}' would replace the layer root",
                raw_path.display()
            )));
        };
        let parent_rel = rel.parent().unwrap_or(Path::new("")).to_path_buf();
        self.create_parents(&parent_rel)?;

        if name == OPAQUE_WHITEOUT {
            let parent = dest.join(&parent_rel);
            layer_fs::set_opaque(&parent, privileged).map_err(|source| io_err(&parent, source))?;
            return Ok(());
        }
        if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
            if target.starts_with(WHITEOUT_PREFIX) {
                return Ok(()); // AUFS bookkeeping such as `.wh..wh.plnk`.
            }
            if matches!(target, "" | "." | "..") {
                return Err(OciError::UnsafeTarEntry(format!(
                    "invalid whiteout '{}'",
                    raw_path.display()
                )));
            }
            // A whiteout hides lower layers only; content from this layer stays.
            let target_path = dest.join(&parent_rel).join(target);
            match fs::symlink_metadata(&target_path) {
                Ok(meta) if meta.is_dir() => layer_fs::set_opaque(&target_path, privileged)
                    .map_err(|source| io_err(&target_path, source))?,
                Ok(_) => {}
                Err(_) => {
                    layer_fs::create_whiteout(&target_path, privileged)
                        .map_err(|source| io_err(&target_path, source))?;
                    self.whiteouts.insert(parent_rel.join(target));
                }
            }
            return Ok(());
        }

        if entry_type.is_dir() {
            let is_dir = fs::symlink_metadata(&out_path).is_ok_and(|m| m.is_dir());
            if !is_dir {
                remove_existing(&out_path)?;
                fs::create_dir(&out_path).map_err(|source| io_err(&out_path, source))?;
                if self.whiteouts.remove(&rel) {
                    layer_fs::set_opaque(&out_path, privileged)
                        .map_err(|source| io_err(&out_path, source))?;
                }
            }
            self.dir_attrs.insert(rel, attrs);
            return Ok(());
        }

        self.forget(&rel);

        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let target = entry
                .link_name()
                .map_err(|source| io_err(&raw_path, source))?
                .ok_or_else(|| {
                    OciError::UnsafeTarEntry(format!("link '{}' has no target", raw_path.display()))
                })?
                .into_owned();
            if entry_type.is_symlink() {
                remove_existing(&out_path)?;
                layer_fs::symlink(&target, &out_path)
                    .map_err(|source| io_err(&out_path, source))?;
                layer_fs::set_owner(&out_path, attrs, privileged)
                    .map_err(|source| io_err(&out_path, source))?;
                return Ok(());
            }
            let target_rel = sanitize_tar_path(target.strip_prefix("/").unwrap_or(&target))?;
            if self.missing.contains(&target_rel)
                && fs::symlink_metadata(dest.join(&target_rel)).is_err()
            {
                self.skip_special(&rel, format!("{target_rel:?} was left out"));
                return Ok(());
            }
            link_within_layer(dest, &rel, &target, &target_rel)?;
            // The file keeps its attributes. Some archives repeat them for every link.
            if fs::symlink_metadata(&out_path).is_ok_and(|m| m.is_file()) {
                self.apply_capabilities(&rel, &pax)?;
            }
            return Ok(());
        }

        remove_existing(&out_path)?;
        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|source| io_err(&out_path, source))?;
        io::copy(entry, &mut out_file).map_err(|source| io_err(&out_path, source))?;
        drop(out_file);
        // Owner first: chown clears the setuid and setgid bits, and the capabilities.
        layer_fs::set_owner(&out_path, attrs, privileged)
            .and_then(|()| layer_fs::set_mode(&out_path, attrs.mode, privileged))
            .map_err(|source| io_err(&out_path, source))?;
        self.apply_capabilities(&rel, &pax)
    }

    /// Unpack a device or FIFO. Layers are usable without, so only an I/O error is fatal.
    fn unpack_special(
        &mut self,
        rel: &Path,
        node: Result<SpecialFile, OciError>,
        header: &tar::Header,
        pax: &io::Result<PaxRecords>,
    ) -> Result<(), OciError> {
        let made = node.and_then(|node| self.make_special(rel, node, header, pax));
        let reason = match made {
            Ok(()) => return Ok(()),
            Err(OciError::Io { source, .. }) if is_refusal(&source) => {
                format!("needs root: {source}")
            }
            Err(err @ OciError::Io { .. }) if self.privileged => return Err(err),
            Err(err) => err.to_string(),
        };
        self.skip_special(rel, reason);
        Ok(())
    }

    fn make_special(
        &mut self,
        rel: &Path,
        node: SpecialFile,
        header: &tar::Header,
        pax: &io::Result<PaxRecords>,
    ) -> Result<(), OciError> {
        let path = self.dest.join(rel);
        let is_whiteout = node == SpecialFile::Char(0, 0);
        if !self.privileged && !is_whiteout && node != SpecialFile::Fifo {
            return Err(io_err(&path, io::ErrorKind::PermissionDenied.into()));
        }
        let attrs = FileAttrs::from_headers(header, pax)
            .map_err(|source| OciError::UnsafeTarEntry(source.to_string()))?;
        let name = rel.file_name().map(|n| n.to_string_lossy());
        if name.is_none_or(|n| n.starts_with(WHITEOUT_PREFIX)) {
            return Err(OciError::UnsafeTarEntry(
                "invalid name for a device or FIFO".to_string(),
            ));
        }
        self.create_parents(rel.parent().unwrap_or(Path::new("")))?;
        let was_whiteout = self.whiteouts.contains(rel);
        self.forget(rel);
        remove_existing(&path)?;

        // OverlayFS takes this device for a whiteout, whatever the archive meant by it. No driver
        // has the number, so nothing is lost, and archives of overlay directories do mean that.
        let made = if is_whiteout {
            Ok(())
        } else {
            layer_fs::make_node(&path, node)
        };
        if is_whiteout || (made.is_err() && was_whiteout) {
            layer_fs::create_whiteout(&path, self.privileged)
                .map_err(|source| io_err(&path, source))?;
            self.whiteouts.insert(rel.to_path_buf());
        }
        made.map_err(|source| io_err(&path, source))?;
        if is_whiteout {
            return Ok(());
        }
        layer_fs::set_owner(&path, attrs, self.privileged)
            .and_then(|()| layer_fs::set_mode(&path, attrs.mode, self.privileged))
            .map_err(|source| io_err(&path, source))
    }

    /// Give the file at `rel` the capabilities the archive lists for it, if any.
    fn apply_capabilities(
        &mut self,
        rel: &Path,
        pax: &io::Result<PaxRecords>,
    ) -> Result<(), OciError> {
        let reason = match pax {
            Err(err) => err.to_string(),
            Ok(records) => {
                for (key, _) in records.iter().filter(|(key, _)| key != CAPABILITY_RECORD) {
                    if let Some(name) = key.strip_prefix(b"SCHILY.xattr.") {
                        tracing::debug!("left out {:?} of {rel:?}", String::from_utf8_lossy(name));
                    }
                }
                // The last record counts, and an empty one means none.
                let record = records.iter().rfind(|(key, _)| key == CAPABILITY_RECORD);
                let Some((_, raw)) = record.filter(|(_, value)| !value.is_empty()) else {
                    return Ok(());
                };
                let path = self.dest.join(rel);
                match portable_capabilities(raw) {
                    None => "invalid value".to_string(),
                    Some(_) if !self.privileged => "needs root".to_string(),
                    Some(value) => match layer_fs::set_capability(&path, &value) {
                        Ok(()) => return Ok(()),
                        Err(source) if is_refusal(&source) => {
                            format!("not possible here: {source}")
                        }
                        Err(source) => return Err(io_err(&path, source)),
                    },
                }
            }
        };
        self.skipped.push(SkippedItem {
            path: rel.to_path_buf(),
            kind: SkippedKind::Capabilities,
            reason,
        });
        Ok(())
    }

    fn skip_special(&mut self, rel: &Path, reason: String) {
        self.missing.insert(rel.to_path_buf());
        self.skipped.push(SkippedItem {
            path: rel.to_path_buf(),
            kind: SkippedKind::SpecialFile,
            reason,
        });
    }

    fn create_parents(&mut self, rel: &Path) -> Result<(), OciError> {
        for dir in create_parent_dirs(self.dest, rel, &self.whiteouts)? {
            self.whiteouts.remove(&dir);
            let path = self.dest.join(&dir);
            layer_fs::set_opaque(&path, self.privileged).map_err(|source| io_err(&path, source))?;
        }
        Ok(())
    }

    /// Called when an entry replaces whatever is at `rel`. Forget directories recorded there: their
    /// attributes would otherwise be applied through a link that took their place.
    fn forget(&mut self, rel: &Path) {
        self.dir_attrs.retain(|dir, _| !dir.starts_with(rel));
        self.whiteouts.retain(|path| !path.starts_with(rel));
        self.missing.retain(|path| !path.starts_with(rel));
    }

    fn finish(self) -> Result<Vec<SkippedItem>, OciError> {
        // Children sort after their parents, so apply in reverse.
        for (rel, attrs) in self.dir_attrs.iter().rev() {
            let path = self.dest.join(rel);
            // A later entry may have replaced the directory with something else.
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            layer_fs::set_owner(&path, *attrs, self.privileged)
                .and_then(|()| layer_fs::set_mode(&path, attrs.mode, self.privileged))
                .map_err(|source| io_err(&path, source))?;
        }
        Ok(self.skipped)
    }
}

/// Whether the kernel or file system does not let this process do something at all.
fn is_refusal(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    )
}

/// The value of `security.capability` in version 2, which holds for every root user. Version 3 adds
/// the ID of the user namespace root it is limited to, which means nothing on another machine than
/// the one that built the image. The kernel itself adds that of a namespace this runs in.
fn portable_capabilities(raw: &[u8]) -> Option<[u8; 20]> {
    const VERSION_2: u32 = 0x0200_0000;
    const VERSION_3: u32 = 0x0300_0000;
    const EFFECTIVE: u32 = 1;
    let magic = u32::from_le_bytes(raw.get(..4)?.try_into().ok()?);
    if !matches!(
        (magic & !EFFECTIVE, raw.len()),
        (VERSION_2, 20) | (VERSION_3, 24)
    ) {
        return None;
    }
    let mut value: [u8; 20] = raw[..20].try_into().ok()?;
    value[..4].copy_from_slice(&(VERSION_2 | (magic & EFFECTIVE)).to_le_bytes());
    Some(value)
}

/// A device, by its major and minor number, or a FIFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum SpecialFile {
    Char(u32, u32),
    Block(u32, u32),
    Fifo,
}

impl SpecialFile {
    /// `None` for all other entries.
    fn from_header(header: &tar::Header) -> Option<Result<Self, OciError>> {
        let entry_type = header.entry_type();
        if entry_type.is_fifo() {
            return Some(Ok(Self::Fifo));
        }
        let kind = match (
            entry_type.is_character_special(),
            entry_type.is_block_special(),
        ) {
            (true, _) => Self::Char,
            (_, true) => Self::Block,
            _ => return None,
        };
        // The kernel would cut off larger numbers, and so make another device.
        let numbers = match (header.device_major(), header.device_minor()) {
            (Ok(Some(major)), Ok(Some(minor))) if major < 1 << 12 && minor < 1 << 20 => {
                Some((major, minor))
            }
            _ => None,
        };
        Some(
            numbers
                .map(|(major, minor)| kind(major, minor))
                .ok_or_else(|| OciError::UnsafeTarEntry("invalid device number".to_string())),
        )
    }
}

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";

#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct FileAttrs {
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
}

impl FileAttrs {
    fn from_headers(header: &tar::Header, pax: &io::Result<PaxRecords>) -> io::Result<Self> {
        // Writers may leave numeric fields blank, which means "unspecified", not corrupt.
        let blank = |field: &[u8]| field.iter().all(|b| matches!(b, 0 | b' '));
        let raw = header.as_old();
        // The `tar` crate applies these to `header`, but not if a capability holds a newline.
        let id = |key: &[u8]| {
            let (_, value) = pax.as_ref().ok()?.iter().rfind(|(k, _)| k == key)?;
            std::str::from_utf8(value).ok()?.parse::<u64>().ok()
        };
        let (uid, gid) = (id(b"uid"), id(b"gid"));
        Ok(Self {
            mode: match (blank(&raw.mode), header.entry_type().is_dir()) {
                (false, _) => header.mode()? & 0o7777,
                (true, true) => 0o755,
                (true, false) => 0o644,
            },
            uid: match uid {
                Some(uid) => uid,
                None if blank(&raw.uid) => 0,
                None => header.uid()?,
            },
            gid: match gid {
                Some(gid) => gid,
                None if blank(&raw.gid) => 0,
                None => header.gid()?,
            },
        })
    }
}

pub(crate) fn io_err(path: &Path, source: io::Error) -> OciError {
    OciError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Create the missing directories of `rel` under `dest`, refusing to pass through anything that
/// is not a real directory. Returns those that replaced a whiteout of this layer.
fn create_parent_dirs(
    dest: &Path,
    rel: &Path,
    whiteouts: &BTreeSet<PathBuf>,
) -> Result<Vec<PathBuf>, OciError> {
    let mut current = dest.to_path_buf();
    let mut current_rel = PathBuf::new();
    let mut replaced = Vec::new();
    for comp in rel.components() {
        current.push(comp);
        current_rel.push(comp);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() => {}
            Ok(meta) if !meta.is_symlink() && whiteouts.contains(&current_rel) => {
                remove_existing(&current)?;
                create_implied_dir(&current)?;
                replaced.push(current_rel.clone());
            }
            Ok(_) => {
                return Err(OciError::UnsafeTarEntry(format!(
                    "path '{}' passes through '{}', which is not a directory",
                    rel.display(),
                    current.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => create_implied_dir(&current)?,
            Err(source) => return Err(io_err(&current, source)),
        }
    }
    Ok(replaced)
}

/// Create a directory that the archive has no entry for. All users of a container can enter it,
/// whatever the umask of this process is.
fn create_implied_dir(path: &Path) -> Result<(), OciError> {
    fs::create_dir(path)
        .and_then(|()| layer_fs::set_mode(path, 0o755, true))
        .map_err(|source| io_err(path, source))
}

/// Remove whatever a previous entry left at `path`, without following it if it is a link.
fn remove_existing(path: &Path) -> Result<(), OciError> {
    let res = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    res.map_err(|source| io_err(path, source))
}

/// Hard link targets name another entry of the same layer, relative to the layer root:
/// `target_rel` is `target` without what does not matter.
fn link_within_layer(
    dest: &Path,
    rel: &Path,
    target: &Path,
    target_rel: &Path,
) -> Result<(), OciError> {
    let mut target_path = dest.to_path_buf();
    let mut comps = target_rel.components().peekable();
    while let Some(comp) = comps.next() {
        target_path.push(comp);
        let meta = fs::symlink_metadata(&target_path);
        let usable = match &meta {
            Ok(m) if comps.peek().is_some() => m.is_dir(),
            Ok(m) => !m.is_dir(),
            Err(_) => false,
        };
        if !usable {
            // Symlinks are not materialized on non-Unix hosts, so links to them cannot be either.
            if cfg!(not(unix)) && meta.is_err() {
                return Ok(());
            }
            return Err(OciError::UnsafeTarEntry(format!(
                "hardlink '{}' targets '{}', which is not a file in this layer",
                rel.display(),
                target.display()
            )));
        }
    }
    let out_path = dest.join(rel);
    if out_path == target_path {
        return Ok(());
    }
    remove_existing(&out_path)?;
    fs::hard_link(&target_path, &out_path).map_err(|source| io_err(&out_path, source))
}

fn sanitize_tar_path(raw: &Path) -> Result<PathBuf, OciError> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OciError::UnsafeTarEntry(format!(
                    "disallowed path component in tar entry '{}'",
                    raw.display()
                )));
            }
        }
    }
    Ok(clean)
}

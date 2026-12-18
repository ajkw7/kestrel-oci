use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use tar::Archive;
use uuid::Uuid;

use crate::reference::ImageRef;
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
        Ok(self.root.join("layers").join(hex_part))
    }

    fn ref_path(&self, image_ref: &ImageRef) -> PathBuf {
        self.root
            .join("refs")
            .join(format!("{}.json", image_ref.sanitize_key()))
    }

    pub fn has_blob(&self, digest: &str) -> Result<bool, OciError> {
        Ok(self.blob_path(digest)?.exists())
    }

    pub fn read_blob_bytes(&self, digest: &str) -> Result<Vec<u8>, OciError> {
        let path = self.blob_path(digest)?;
        fs::read(&path).map_err(|source| OciError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    /// Stream `reader` into a temp file while computing SHA-256; atomically rename only if digest matches.
    pub fn write_verified_blob<R: Read>(
        &self,
        expected_digest: &str,
        mut reader: R,
    ) -> Result<PathBuf, OciError> {
        let final_path = self.blob_path(expected_digest)?;
        if final_path.exists() {
            return Ok(final_path);
        }

        let tmp_path = final_path
            .parent()
            .unwrap_or(&self.root)
            .join(format!(".tmp-{}", Uuid::new_v4()));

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

        file.flush().map_err(|source| OciError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        drop(file);

        let actual_digest = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual_digest != expected_digest {
            let _ = fs::remove_file(&tmp_path);
            return Err(OciError::DigestMismatch {
                expected: expected_digest.to_string(),
                actual: actual_digest,
            });
        }

        fs::rename(&tmp_path, &final_path).map_err(|source| OciError::Io {
            path: final_path.display().to_string(),
            source,
        })?;
        Ok(final_path)
    }

    /// Safely extract a tar (or tar.gz) layer blob into `layers/<sha256-hex>/`.
    /// Rejects path traversal (`..`, absolute/root paths, and escaping symlinks).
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

        let tmp_dir = self
            .root
            .join("layers")
            .join(format!(".tmp-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).map_err(|source| OciError::Io {
            path: tmp_dir.display().to_string(),
            source,
        })?;

        let extract_res = if gzip {
            let decoder = GzDecoder::new(file);
            unpack_tar_safely(decoder, &tmp_dir)
        } else {
            unpack_tar_safely(file, &tmp_dir)
        };

        if let Err(e) = extract_res {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(e);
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

        Ok(dest)
    }

    pub fn save_image_metadata(
        &self,
        image_ref: &ImageRef,
        meta: &StoredImageMetadata,
    ) -> Result<(), OciError> {
        let path = self.ref_path(image_ref);
        let tmp = path
            .parent()
            .unwrap_or(&self.root)
            .join(format!(".tmp-{}.json", Uuid::new_v4()));
        let json = serde_json::to_string_pretty(meta)?;
        fs::write(&tmp, json).map_err(|source| OciError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        fs::rename(&tmp, &path).map_err(|source| OciError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(())
    }

    pub fn get_image(&self, image_ref: &ImageRef) -> Result<StoredImageMetadata, OciError> {
        let path = self.ref_path(image_ref);
        if !path.exists() {
            return Err(OciError::ImageNotFound(image_ref.to_string()));
        }
        let content = fs::read_to_string(&path).map_err(|source| OciError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(serde_json::from_str(&content)?)
    }

    pub fn list_images(&self) -> Result<Vec<StoredImageMetadata>, OciError> {
        let refs_dir = self.root.join("refs");
        let mut images = Vec::new();
        for item in fs::read_dir(&refs_dir).map_err(|source| OciError::Io {
            path: refs_dir.display().to_string(),
            source,
        })? {
            let entry = item.map_err(|source| OciError::Io {
                path: refs_dir.display().to_string(),
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let content = fs::read_to_string(&path).map_err(|source| OciError::Io {
                path: path.display().to_string(),
                source,
            })?;
            let meta: StoredImageMetadata = serde_json::from_str(&content)?;
            images.push(meta);
        }
        images.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(images)
    }

    pub fn remove_image(&self, image_ref: &ImageRef) -> Result<(), OciError> {
        let path = self.ref_path(image_ref);
        if !path.exists() {
            return Err(OciError::ImageNotFound(image_ref.to_string()));
        }
        fs::remove_file(&path).map_err(|source| OciError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(())
    }
}

/// Public helper for extracting a tar stream into `dest` with strict path traversal protection.
pub fn unpack_tar_safely<R: Read>(reader: R, dest: &Path) -> Result<(), OciError> {
    let mut archive = Archive::new(reader);
    let entries = archive.entries().map_err(|source| OciError::Io {
        path: dest.display().to_string(),
        source,
    })?;

    for item in entries {
        let mut entry = item.map_err(|source| OciError::Io {
            path: dest.display().to_string(),
            source,
        })?;

        let raw_path = entry
            .path()
            .map_err(|source| OciError::Io {
                path: dest.display().to_string(),
                source,
            })?
            .into_owned();

        let sanitized = sanitize_tar_path(&raw_path)?;
        let out_path = dest.join(&sanitized);
        let entry_type = entry.header().entry_type();

        if entry_type.is_symlink() || entry_type.is_hard_link() {
            if let Ok(Some(link_target)) = entry.link_name() {
                validate_link_target(&sanitized, &link_target)?;
            }
            // Skip creating OS symlinks on non-Unix platforms to keep extraction portable and safe.
            #[cfg(unix)]
            {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent).map_err(|source| OciError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
                if let Ok(Some(target)) = entry.link_name() {
                    if entry_type.is_symlink() {
                        let _ = std::os::unix::fs::symlink(target, &out_path);
                    }
                }
            }
            continue;
        }

        if entry_type.is_dir() {
            fs::create_dir_all(&out_path).map_err(|source| OciError::Io {
                path: out_path.display().to_string(),
                source,
            })?;
            continue;
        }

        if entry_type.is_file() {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(|source| OciError::Io {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
            let mut out_file = File::create(&out_path).map_err(|source| OciError::Io {
                path: out_path.display().to_string(),
                source,
            })?;
            io::copy(&mut entry, &mut out_file).map_err(|source| OciError::Io {
                path: out_path.display().to_string(),
                source,
            })?;
        }
    }

    Ok(())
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

fn validate_link_target(entry_rel: &Path, target: &Path) -> Result<(), OciError> {
    if target.is_absolute() {
        return Err(OciError::UnsafeTarEntry(format!(
            "absolute symlink/hardlink target '{}' in '{}'",
            target.display(),
            entry_rel.display()
        )));
    }
    let mut depth: isize = entry_rel
        .parent()
        .map(|p| p.components().count() as isize)
        .unwrap_or(0);
    for comp in target.components() {
        match comp {
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(OciError::UnsafeTarEntry(format!(
                        "symlink/hardlink target '{}' escapes layer root from '{}'",
                        target.display(),
                        entry_rel.display()
                    )));
                }
            }
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {
                return Err(OciError::UnsafeTarEntry(format!(
                    "disallowed link target '{}'",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

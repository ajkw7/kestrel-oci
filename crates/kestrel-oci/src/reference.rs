use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

use crate::spec::StoredImageMetadata;
use crate::OciError;

pub const DEFAULT_REGISTRY: &str = "registry-1.docker.io";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reference {
    Tag(String),
    Digest(String),
}

impl Reference {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tag(t) => t,
            Self::Digest(d) => d,
        }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag(t) => write!(f, ":{t}"),
            Self::Digest(d) => write!(f, "@{d}"),
        }
    }
}

/// `ImageRef::sanitize_key` of the reference that is written as `reference`.
pub(crate) fn key_of(reference: &str) -> String {
    hex::encode(Sha256::digest(reference))
}

/// Canonicalized OCI image reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: Reference,
}

impl ImageRef {
    /// Filesystem-safe key for storing image metadata in `refs/`. No two references share one, also
    /// where names are not case-sensitive, and it is never too long for a name.
    pub fn sanitize_key(&self) -> String {
        key_of(&self.to_string())
    }

    /// The key that the first version used, and the only one it finds. Others may have the same, such
    /// as `a/b:v1` and `a_b:v1`.
    pub(crate) fn plain_key(&self) -> String {
        let raw = self.to_string();
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    /// The name without tag or digest, as other tools write it.
    pub fn name(&self) -> String {
        let registry = match self.registry.as_str() {
            DEFAULT_REGISTRY => "docker.io",
            other => other,
        };
        format!("{registry}/{}", self.repository)
    }

    pub fn is_localhost(&self) -> bool {
        let host = self.registry.split(':').next().unwrap_or(&self.registry);
        matches!(host, "localhost" | "127.0.0.1" | "::1")
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}{}", self.registry, self.repository, self.reference)
    }
}

impl FromStr for ImageRef {
    type Err = OciError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(OciError::InvalidImageRef(
                raw.to_string(),
                "reference is empty".to_string(),
            ));
        }

        // Split optional @digest first.
        let (name_and_tag, digest_opt) = match s.split_once('@') {
            Some((left, d)) => {
                if !d.contains(':') || d.len() < 10 {
                    return Err(OciError::InvalidImageRef(
                        raw.to_string(),
                        format!("invalid digest '{d}'"),
                    ));
                }
                (left, Some(d.to_string()))
            }
            None => (s, None),
        };

        // Split optional :tag only on the final path segment so registry ports like localhost:5000 work.
        // Next to a digest, the tag only informs the reader.
        let (name_part, tag_opt) = {
            let last_slash = name_and_tag.rfind('/');
            let last_colon = name_and_tag.rfind(':');
            match (last_colon, last_slash) {
                (Some(c), Some(sl)) if c > sl => {
                    let (n, t) = name_and_tag.split_at(c);
                    let tag = &t[1..];
                    if tag.is_empty() {
                        return Err(OciError::InvalidImageRef(
                            raw.to_string(),
                            "empty tag".to_string(),
                        ));
                    }
                    (n, Some(tag.to_string()))
                }
                (Some(c), None) => {
                    let (n, t) = name_and_tag.split_at(c);
                    let tag = &t[1..];
                    if tag.is_empty() {
                        return Err(OciError::InvalidImageRef(
                            raw.to_string(),
                            "empty tag".to_string(),
                        ));
                    }
                    (n, Some(tag.to_string()))
                }
                _ => (name_and_tag, None),
            }
        };

        if name_part.is_empty() {
            return Err(OciError::InvalidImageRef(
                raw.to_string(),
                "missing repository name".to_string(),
            ));
        }

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest)) => {
                if first.contains('.') || first.contains(':') || first == "localhost" {
                    let reg = if first == "docker.io" {
                        DEFAULT_REGISTRY.to_string()
                    } else {
                        first.to_string()
                    };
                    if rest.is_empty() {
                        return Err(OciError::InvalidImageRef(
                            raw.to_string(),
                            "missing repository path after registry".to_string(),
                        ));
                    }
                    let repo = if reg == DEFAULT_REGISTRY && !rest.contains('/') {
                        format!("library/{rest}")
                    } else {
                        rest.to_string()
                    };
                    (reg, repo)
                } else {
                    (DEFAULT_REGISTRY.to_string(), name_part.to_string())
                }
            }
            None => (DEFAULT_REGISTRY.to_string(), format!("library/{name_part}")),
        };

        let reference = if let Some(d) = digest_opt {
            Reference::Digest(d)
        } else {
            Reference::Tag(tag_opt.unwrap_or_else(|| "latest".to_string()))
        };

        Ok(Self {
            registry,
            repository,
            reference,
        })
    }
}

/// What a client calls an image that may be in the store: a reference or an ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageName {
    /// The manifest digest.
    Id(String),
    Ref(ImageRef),
}

impl ImageName {
    pub fn matches(&self, image: &StoredImageMetadata) -> bool {
        let wanted = match self {
            Self::Id(id) => return image.manifest_digest.eq_ignore_ascii_case(id),
            Self::Ref(wanted) => wanted,
        };
        let Ok(stored) = image.reference.parse::<ImageRef>() else {
            return false;
        };
        // An image pulled by its tag can be asked for by its digest.
        let has_digest =
            matches!(&wanted.reference, Reference::Digest(d) if *d == image.manifest_digest);
        stored == *wanted
            || (has_digest
                && stored.registry == wanted.registry
                && stored.repository == wanted.repository)
    }
}

impl fmt::Display for ImageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => f.write_str(id),
            Self::Ref(image_ref) => image_ref.fmt(f),
        }
    }
}

impl FromStr for ImageName {
    type Err = OciError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        // No repository has a name like an ID without `sha256:`.
        let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Self::Id(format!("sha256:{}", hex.to_ascii_lowercase())));
        }
        raw.parse().map(Self::Ref)
    }
}

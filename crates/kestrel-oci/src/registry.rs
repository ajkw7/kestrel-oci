use chrono::Utc;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::io::Cursor;

use crate::auth::{BearerChallenge, RegistryCredentials};
use crate::reference::{ImageRef, Reference};
use crate::spec::{
    is_gzip_layer, Descriptor, ImageConfigFile, ImageIndex, ImageManifest, Platform,
    StoredImageMetadata, MANIFEST_ACCEPT_HEADER, MEDIA_TYPE_DOCKER_LIST, MEDIA_TYPE_OCI_INDEX,
};
use crate::store::ImageStore;
use crate::OciError;

/// OCI Distribution v2 registry client with Bearer challenge auth and SHA-256 verification.
#[derive(Debug, Clone)]
pub struct RegistryClient {
    http: reqwest::Client,
    credentials: RegistryCredentials,
    platform: Platform,
    insecure_http: bool,
}

impl Default for RegistryClient {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryClient {
    pub fn new() -> Self {
        Self {
            http: reqwest::Client::new(),
            credentials: RegistryCredentials::Anonymous,
            platform: Platform::default(),
            insecure_http: false,
        }
    }

    pub fn with_credentials(mut self, creds: RegistryCredentials) -> Self {
        self.credentials = creds;
        self
    }

    pub fn with_platform(mut self, platform: Platform) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_insecure_http(mut self, insecure: bool) -> Self {
        self.insecure_http = insecure;
        self
    }

    fn scheme_for(&self, image_ref: &ImageRef) -> &'static str {
        if self.insecure_http || image_ref.is_localhost() {
            "http"
        } else {
            "https"
        }
    }

    async fn get_with_auth(
        &self,
        url: &str,
        accept: Option<&str>,
        cached_token: &mut Option<String>,
    ) -> Result<reqwest::Response, OciError> {
        let mut req = self.http.get(url);
        if let Some(a) = accept {
            req = req.header(reqwest::header::ACCEPT, a);
        }
        if let Some(token) = cached_token.as_deref() {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        } else if let Some(auth) = self.credentials.authorization_header() {
            req = req.header(reqwest::header::AUTHORIZATION, auth);
        }

        let resp = req.send().await.map_err(|source| OciError::Http {
            url: url.to_string(),
            source,
        })?;

        if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        let www_auth = resp
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let Some(challenge_hdr) = www_auth else {
            return Ok(resp);
        };
        let Some(challenge) = BearerChallenge::parse(&challenge_hdr) else {
            return Ok(resp);
        };

        let token = challenge
            .exchange_token(&self.http, &self.credentials)
            .await?;
        *cached_token = Some(token.clone());

        let mut retry = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(a) = accept {
            retry = retry.header(reqwest::header::ACCEPT, a);
        }
        retry.send().await.map_err(|source| OciError::Http {
            url: url.to_string(),
            source,
        })
    }

    /// Pull an OCI image (manifest, config blob, and layers) into `store` with SHA-256 verification.
    pub async fn pull_image(
        &self,
        image_ref: &ImageRef,
        store: &ImageStore,
    ) -> Result<StoredImageMetadata, OciError> {
        // Until the reference is saved, nothing shows that the files are needed.
        let _hold = store.hold().await?;
        let scheme = self.scheme_for(image_ref);
        let base_url = format!(
            "{scheme}://{}/v2/{}",
            image_ref.registry, image_ref.repository
        );
        let manifest_url = format!("{base_url}/manifests/{}", image_ref.reference.as_str());

        let mut bearer_token: Option<String> = None;

        // 1. Fetch manifest (or multi-arch index).
        let (manifest_bytes, manifest_content_type) = self
            .fetch_manifest_bytes(&manifest_url, &mut bearer_token)
            .await?;
        let computed_digest = sha256_digest(&manifest_bytes);
        if let Reference::Digest(pinned) = &image_ref.reference {
            if *pinned != computed_digest {
                return Err(OciError::DigestMismatch {
                    expected: pinned.clone(),
                    actual: computed_digest,
                });
            }
        }

        let (manifest, resolved_digest) =
            if is_index_media_type(manifest_content_type.as_deref(), &manifest_bytes) {
                let index: ImageIndex = serde_json::from_slice(&manifest_bytes)?;
                let selected = index
                    .manifests
                    .iter()
                    .find(|d| {
                        d.platform
                            .as_ref()
                            .map(|p| p.matches(&self.platform))
                            .unwrap_or(false)
                    })
                    .ok_or_else(|| OciError::PlatformNotFound {
                        os: self.platform.os.clone(),
                        arch: self.platform.architecture.clone(),
                    })?;

                let platform_url = format!("{base_url}/manifests/{}", selected.digest);
                let (pbytes, _) = self
                    .fetch_manifest_bytes(&platform_url, &mut bearer_token)
                    .await?;
                let actual_digest = sha256_digest(&pbytes);
                if actual_digest != selected.digest {
                    return Err(OciError::DigestMismatch {
                        expected: selected.digest.clone(),
                        actual: actual_digest,
                    });
                }
                let m: ImageManifest = serde_json::from_slice(&pbytes)?;
                (m, selected.digest.clone())
            } else {
                let m: ImageManifest = serde_json::from_slice(&manifest_bytes)?;
                (m, computed_digest)
            };

        // 2. Fetch config blob (with cache reuse & SHA-256 verification).
        let config_bytes = self
            .fetch_blob_bytes(&base_url, &manifest.config, store, &mut bearer_token)
            .await?;
        let config_file: ImageConfigFile = serde_json::from_slice(&config_bytes)?;

        // 3. Fetch & extract each layer blob.
        let mut layer_digests = Vec::with_capacity(manifest.layers.len());
        let mut extracted_layers_bottom_up = Vec::with_capacity(manifest.layers.len());
        let mut total_size_bytes = manifest.config.size;

        for layer in &manifest.layers {
            total_size_bytes = total_size_bytes.saturating_add(layer.size);
            self.ensure_blob(&base_url, layer, store, &mut bearer_token)
                .await?;
            let gzip = is_gzip_layer(&layer.media_type);
            let layer_dir = match store.extract_layer(&layer.digest, gzip) {
                Err(err @ OciError::DigestMismatch { .. }) => {
                    tracing::warn!("fetching a damaged layer again: {err}");
                    self.fetch_blob(&base_url, &layer.digest, store, &mut bearer_token)
                        .await?;
                    store.extract_layer(&layer.digest, gzip)?
                }
                extracted => extracted?,
            };
            layer_digests.push(layer.digest.clone());
            extracted_layers_bottom_up.push(layer_dir);
        }

        // OverlayFS expects lowerdir ordered topmost layer first.
        extracted_layers_bottom_up.reverse();

        let metadata = StoredImageMetadata {
            reference: image_ref.to_string(),
            manifest_digest: resolved_digest,
            config_digest: manifest.config.digest,
            layer_digests,
            lower_dirs: extracted_layers_bottom_up,
            total_size_bytes,
            config: config_file.config.unwrap_or_default(),
            platform: self.platform.clone(),
            pulled_at: Utc::now().to_rfc3339(),
        };

        store.save_image_metadata(image_ref, &metadata)?;
        Ok(metadata)
    }

    async fn fetch_manifest_bytes(
        &self,
        url: &str,
        bearer_token: &mut Option<String>,
    ) -> Result<(Vec<u8>, Option<String>), OciError> {
        let resp = self
            .get_with_auth(url, Some(MANIFEST_ACCEPT_HEADER), bearer_token)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OciError::RegistryStatus {
                url: url.to_string(),
                status: status.as_u16(),
                body,
            });
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let body = resp.bytes().await.map_err(|source| OciError::Http {
            url: url.to_string(),
            source,
        })?;
        Ok((body.to_vec(), content_type))
    }

    async fn fetch_blob_bytes(
        &self,
        base_url: &str,
        blob: &Descriptor,
        store: &ImageStore,
        bearer_token: &mut Option<String>,
    ) -> Result<Vec<u8>, OciError> {
        self.ensure_blob(base_url, blob, store, bearer_token)
            .await?;
        let bytes = store.read_blob_bytes(&blob.digest)?;
        if sha256_digest(&bytes) == blob.digest {
            return Ok(bytes);
        }
        tracing::warn!("fetching the damaged blob {} again", blob.digest);
        self.fetch_blob(base_url, &blob.digest, store, bearer_token)
            .await?;
        store.read_blob_bytes(&blob.digest)
    }

    async fn ensure_blob(
        &self,
        base_url: &str,
        blob: &Descriptor,
        store: &ImageStore,
        bearer_token: &mut Option<String>,
    ) -> Result<(), OciError> {
        if store.has_blob_of_size(&blob.digest, blob.size)? {
            return Ok(());
        }
        self.fetch_blob(base_url, &blob.digest, store, bearer_token)
            .await
    }

    async fn fetch_blob(
        &self,
        base_url: &str,
        digest: &str,
        store: &ImageStore,
        bearer_token: &mut Option<String>,
    ) -> Result<(), OciError> {
        let url = format!("{base_url}/blobs/{digest}");
        let resp = self.get_with_auth(&url, None, bearer_token).await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OciError::RegistryStatus {
                url,
                status: status.as_u16(),
                body,
            });
        }

        // Stream response bytes into a buffer then verify and commit atomically.
        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|source| OciError::Http {
                url: url.clone(),
                source,
            })?;
            buf.extend_from_slice(&bytes);
        }

        store.write_verified_blob(digest, Cursor::new(buf))?;
        Ok(())
    }
}

fn is_index_media_type(content_type: Option<&str>, body: &[u8]) -> bool {
    if let Some(ct) = content_type {
        if ct.contains(MEDIA_TYPE_OCI_INDEX) || ct.contains(MEDIA_TYPE_DOCKER_LIST) {
            return true;
        }
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        if val.get("manifests").is_some() {
            return true;
        }
    }
    false
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

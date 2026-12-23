use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tar::{Builder, Header};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

use crate::auth::RegistryCredentials;
use crate::registry::sha256_digest;
use crate::spec::{
    ContainerConfig, Descriptor, ImageConfigFile, ImageIndex, ImageManifest, Platform, RootFs,
    MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_LAYER_GZIP, MEDIA_TYPE_OCI_MANIFEST,
};

#[derive(Debug, Clone)]
pub struct MockImageFile {
    pub path: String,
    pub content: Vec<u8>,
}

impl MockImageFile {
    pub fn text(path: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            content: content.into().into_bytes(),
        }
    }
}

#[derive(Default)]
struct RegistryState {
    manifests: HashMap<String, (String, Vec<u8>)>, // key: "repo:ref" -> (media_type, bytes)
    blobs: HashMap<String, Vec<u8>>,               // key: "sha256:..." -> bytes
    require_bearer: bool,
    valid_token: String,
    required_login: Option<String>, // Authorization header the token endpoint insists on
    base_url: String,
}

/// In-memory OCI Distribution v2 registry server for tests and `kestrel operator demo`.
#[derive(Clone)]
pub struct MockRegistry {
    addr: SocketAddr,
    state: Arc<RwLock<RegistryState>>,
}

impl MockRegistry {
    pub async fn start(require_bearer: bool) -> Result<(Self, JoinHandle<()>), std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(RwLock::new(RegistryState {
            require_bearer,
            valid_token: "kestrel-mock-token".to_string(),
            base_url: format!("http://{addr}"),
            ..RegistryState::default()
        }));

        let app = Router::new()
            .route("/token", get(handle_token))
            .route("/v2/{*path}", get(handle_v2))
            .with_state(Arc::clone(&state));

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok((Self { addr, state }, handle))
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn registry_host(&self) -> String {
        self.addr.to_string()
    }

    /// Build a genuine OCI image (config blob + gzipped tar layers + manifest + multi-arch index)
    /// and publish it under `<repo>:<tag>`.
    pub async fn publish_image(
        &self,
        repo: &str,
        tag: &str,
        config: ContainerConfig,
        layers: Vec<Vec<MockImageFile>>,
    ) -> Result<String, std::io::Error> {
        let mut st = self.state.write().await;
        let mut layer_descriptors = Vec::with_capacity(layers.len());
        let mut diff_ids = Vec::with_capacity(layers.len());

        for files in layers {
            let (tar_bytes, gz_bytes) = build_layer_tar_gz(&files)?;
            let diff_id = sha256_digest(&tar_bytes);
            let gz_digest = sha256_digest(&gz_bytes);
            layer_descriptors.push(Descriptor {
                media_type: MEDIA_TYPE_OCI_LAYER_GZIP.to_string(),
                digest: gz_digest.clone(),
                size: gz_bytes.len() as u64,
                platform: None,
            });
            diff_ids.push(diff_id);
            st.blobs.insert(gz_digest, gz_bytes);
        }

        let cfg_file = ImageConfigFile {
            architecture: Platform::default().architecture,
            os: "linux".to_string(),
            config: Some(config),
            rootfs: RootFs {
                fs_type: "layers".to_string(),
                diff_ids,
            },
        };
        let cfg_bytes = serde_json::to_vec(&cfg_file).map_err(std::io::Error::other)?;
        let cfg_digest = sha256_digest(&cfg_bytes);
        let cfg_size = cfg_bytes.len() as u64;
        st.blobs.insert(cfg_digest.clone(), cfg_bytes);

        let manifest = ImageManifest {
            schema_version: 2,
            media_type: Some(MEDIA_TYPE_OCI_MANIFEST.to_string()),
            config: Descriptor {
                media_type: "application/vnd.oci.image.config.v1+json".to_string(),
                digest: cfg_digest,
                size: cfg_size,
                platform: None,
            },
            layers: layer_descriptors,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).map_err(std::io::Error::other)?;
        let manifest_digest = sha256_digest(&manifest_bytes);
        let manifest_size = manifest_bytes.len() as u64;

        st.manifests.insert(
            format!("{repo}:{manifest_digest}"),
            (MEDIA_TYPE_OCI_MANIFEST.to_string(), manifest_bytes),
        );

        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(MEDIA_TYPE_OCI_INDEX.to_string()),
            manifests: vec![Descriptor {
                media_type: MEDIA_TYPE_OCI_MANIFEST.to_string(),
                digest: manifest_digest.clone(),
                size: manifest_size,
                platform: Some(Platform::default()),
            }],
        };
        let index_bytes = serde_json::to_vec(&index).map_err(std::io::Error::other)?;
        st.manifests.insert(
            format!("{repo}:{tag}"),
            (MEDIA_TYPE_OCI_INDEX.to_string(), index_bytes),
        );

        Ok(manifest_digest)
    }

    /// Hand out tokens only to clients that log in as `username`.
    pub async fn require_login(&self, username: &str, password: &str) {
        let creds = RegistryCredentials::Basic {
            username: username.to_string(),
            password: password.to_string(),
        };
        self.state.write().await.required_login = creds.authorization_header();
    }

    /// Serve other manifest bytes for `<repo>` at `reference` (a tag or digest).
    pub async fn tamper_manifest(&self, repo: &str, reference: &str, bad_bytes: Vec<u8>) {
        let mut st = self.state.write().await;
        st.manifests.insert(
            format!("{repo}:{reference}"),
            (MEDIA_TYPE_OCI_MANIFEST.to_string(), bad_bytes),
        );
    }

    /// Overwrite a stored blob with tampered bytes (for testing SHA-256 verification).
    pub async fn tamper_blob(&self, digest: &str, bad_bytes: Vec<u8>) {
        let mut st = self.state.write().await;
        st.blobs.insert(digest.to_string(), bad_bytes);
    }
}

#[derive(Deserialize)]
struct TokenQuery {
    #[allow(dead_code)]
    service: Option<String>,
    #[allow(dead_code)]
    scope: Option<String>,
}

async fn handle_token(
    State(state): State<Arc<RwLock<RegistryState>>>,
    Query(_q): Query<TokenQuery>,
    headers: HeaderMap,
) -> Response {
    let st = state.read().await;
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if st.required_login.is_some() && st.required_login.as_deref() != supplied {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(serde_json::json!({ "token": st.valid_token })).into_response()
}

async fn handle_v2(
    State(state): State<Arc<RwLock<RegistryState>>>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    let st = state.read().await;

    if st.require_bearer {
        let expected = format!("Bearer {}", st.valid_token);
        let supplied = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if supplied != Some(expected.as_str()) {
            let realm = format!("{}/token", st.base_url);
            let challenge = format!(
                "Bearer realm=\"{realm}\",service=\"kestrel-mock\",scope=\"repository:pull\""
            );
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(header::WWW_AUTHENTICATE, challenge)
                .body(Body::from("unauthorized"))
                .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response());
        }
    }

    if let Some((repo, reference)) = path.split_once("/manifests/") {
        let key = format!("{repo}:{reference}");
        if let Some((media_type, bytes)) = st.manifests.get(&key) {
            let digest = sha256_digest(bytes);
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, media_type.as_str())
                .header("docker-content-digest", digest)
                .body(Body::from(bytes.clone()))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    if let Some((_repo, digest)) = path.split_once("/blobs/") {
        if let Some(bytes) = st.blobs.get(digest) {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("docker-content-digest", digest)
                .body(Body::from(bytes.clone()))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    StatusCode::NOT_FOUND.into_response()
}

fn build_layer_tar_gz(files: &[MockImageFile]) -> Result<(Vec<u8>, Vec<u8>), std::io::Error> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        for f in files {
            let mut header = Header::new_gnu();
            header.set_size(f.content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, &f.path, f.content.as_slice())?;
        }
        builder.finish()?;
    }

    let mut gz_buf = Vec::new();
    {
        let mut encoder = GzEncoder::new(&mut gz_buf, Compression::default());
        std::io::Write::write_all(&mut encoder, &tar_buf)?;
        encoder.finish()?;
    }

    Ok((tar_buf, gz_buf))
}

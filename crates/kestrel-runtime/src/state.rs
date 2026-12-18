use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::spec::OCI_RUNTIME_VERSION;
use crate::RuntimeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerStatus {
    Creating,
    Created,
    Running,
    Stopped,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Persisted OCI Runtime State (`state.json`) plus Kestrel metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciState {
    pub oci_version: String,
    pub id: String,
    pub status: ContainerStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub bundle: PathBuf,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    pub image: String,
    pub image_digest: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_merged: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub external_rootfs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

impl OciState {
    pub fn new(
        id: String,
        bundle: PathBuf,
        image: String,
        image_digest: String,
        annotations: BTreeMap<String, String>,
        created_at: String,
    ) -> Self {
        Self {
            oci_version: OCI_RUNTIME_VERSION.to_string(),
            id,
            status: ContainerStatus::Creating,
            pid: None,
            bundle,
            annotations,
            image,
            image_digest,
            created_at,
            exit_code: None,
            cgroup_path: None,
            overlay_merged: None,
            external_rootfs: false,
            sandbox_id: None,
            started_at: None,
            finished_at: None,
        }
    }

    /// Emit strict OCI Runtime State JSON expected by `runc state` / `containerd`.
    pub fn to_oci_state_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "ociVersion".to_string(),
            serde_json::Value::String(self.oci_version.clone()),
        );
        map.insert("id".to_string(), serde_json::Value::String(self.id.clone()));
        let status_str = match self.status {
            ContainerStatus::Creating => "creating",
            ContainerStatus::Created => "created",
            ContainerStatus::Running => "running",
            ContainerStatus::Stopped => "stopped",
        };
        map.insert(
            "status".to_string(),
            serde_json::Value::String(status_str.to_string()),
        );
        if let Some(pid) = self.pid {
            map.insert("pid".to_string(), serde_json::Value::from(pid));
        }
        map.insert(
            "bundle".to_string(),
            serde_json::Value::String(self.bundle.display().to_string()),
        );
        let ann = serde_json::to_value(&self.annotations).unwrap_or_else(|_| serde_json::json!({}));
        map.insert("annotations".to_string(), ann);
        serde_json::Value::Object(map)
    }
}

/// Atomic filesystem-backed store for container runtime state and logs.
#[derive(Debug, Clone)]
pub struct StateStore {
    root: PathBuf,
}

impl StateStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, RuntimeError> {
        let root = root.into();
        let containers_dir = root.join("containers");
        fs::create_dir_all(&containers_dir).map_err(|source| RuntimeError::Io {
            path: containers_dir.display().to_string(),
            source,
        })?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn validate_id(id: &str) -> Result<(), RuntimeError> {
        if id.is_empty()
            || id == "."
            || id == ".."
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(RuntimeError::InvalidContainerId(id.to_string()));
        }
        Ok(())
    }

    pub fn container_dir(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Self::validate_id(id)?;
        Ok(self.root.join("containers").join(id))
    }

    pub fn state_path(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.container_dir(id)?.join("state.json"))
    }

    pub fn stdout_log_path(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.container_dir(id)?.join("stdout.log"))
    }

    pub fn stderr_log_path(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.container_dir(id)?.join("stderr.log"))
    }

    pub fn start_socket_path(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.container_dir(id)?.join("start.sock"))
    }

    pub fn save(&self, state: &OciState) -> Result<(), RuntimeError> {
        let dir = self.container_dir(&state.id)?;
        fs::create_dir_all(&dir).map_err(|source| RuntimeError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let final_path = dir.join("state.json");
        let tmp_path = dir.join(format!(".state-{}.tmp", Uuid::new_v4()));
        let json = serde_json::to_string_pretty(state)?;
        fs::write(&tmp_path, json).map_err(|source| RuntimeError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        fs::rename(&tmp_path, &final_path).map_err(|source| RuntimeError::Io {
            path: final_path.display().to_string(),
            source,
        })?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<OciState, RuntimeError> {
        let path = self.state_path(id)?;
        if !path.exists() {
            return Err(RuntimeError::NotFound(id.to_string()));
        }
        let content = fs::read_to_string(&path).map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(serde_json::from_str(&content)?)
    }

    pub fn list(&self) -> Result<Vec<OciState>, RuntimeError> {
        let containers_dir = self.root.join("containers");
        if !containers_dir.exists() {
            return Ok(Vec::new());
        }
        let mut states = Vec::new();
        for item in fs::read_dir(&containers_dir).map_err(|source| RuntimeError::Io {
            path: containers_dir.display().to_string(),
            source,
        })? {
            let entry = item.map_err(|source| RuntimeError::Io {
                path: containers_dir.display().to_string(),
                source,
            })?;
            let state_file = entry.path().join("state.json");
            if !state_file.exists() {
                continue;
            }
            let content = fs::read_to_string(&state_file).map_err(|source| RuntimeError::Io {
                path: state_file.display().to_string(),
                source,
            })?;
            let state: OciState = serde_json::from_str(&content)?;
            states.push(state);
        }
        states.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(states)
    }

    pub fn list_by_annotation(&self, key: &str, value: &str) -> Result<Vec<OciState>, RuntimeError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|s| s.annotations.get(key).map(String::as_str) == Some(value))
            .collect())
    }

    pub fn delete(&self, id: &str) -> Result<(), RuntimeError> {
        let dir = self.container_dir(id)?;
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|source| RuntimeError::Io {
                path: dir.display().to_string(),
                source,
            })?;
        }
        Ok(())
    }
}

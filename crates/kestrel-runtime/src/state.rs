use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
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
    /// Start time of `pid` in clock ticks since boot, to notice when the PID has been reused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_start_time: Option<u64>,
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
    /// Whether a bundle that says nothing about it lets programs gain privileges.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_privilege_escalation: bool,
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
            pid_start_time: None,
            bundle,
            annotations,
            image,
            image_digest,
            created_at,
            exit_code: None,
            cgroup_path: None,
            overlay_merged: None,
            external_rootfs: false,
            allow_privilege_escalation: false,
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

const LOWER_DIRS_FILE: &str = "lower_dirs.json";

/// Container IDs share this many lock files, so that none has to be deleted.
const CREATION_LOCKS: u32 = 64;

/// While this exists, no other container with the same ID is created, in this process or another.
#[must_use]
#[derive(Debug)]
pub(crate) struct CreationLock(File);

impl Drop for CreationLock {
    fn drop(&mut self) {
        // Closing the file is not enough: the container's processes may have a copy.
        let _ = self.0.unlock();
    }
}

/// Write a file so that it is whole and stays, also after a power failure.
fn write_durably(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".state-{}.tmp", Uuid::new_v4()));
    let write = || {
        let mut file = File::create(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        // Other systems than Unix do not need or offer this.
        if cfg!(unix) {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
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
        // Container root filesystems hold setuid files, so other host users must not reach them.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&containers_dir, fs::Permissions::from_mode(0o700)).map_err(
                |source| RuntimeError::Io {
                    path: containers_dir.display().to_string(),
                    source,
                },
            )?;
        }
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

    /// Where a container's monitor process hands out the container's stdin or terminal.
    pub fn attach_socket_path(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.container_dir(id)?.join("attach.sock"))
    }

    /// Where a container's monitor process writes the exit code of its init process.
    pub fn exit_code_path(&self, id: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.container_dir(id)?.join("exit_code"))
    }

    /// Waits until nobody else creates or deletes a container with this ID. Needed from before looking
    /// whether the container exists until it is saved, or until what is left of it is deleted.
    pub(crate) fn lock_creation(&self, id: &str) -> Result<CreationLock, RuntimeError> {
        let (file, path) = self.creation_lock_file(id)?;
        file.lock()
            .map(|()| CreationLock(file))
            .map_err(|source| RuntimeError::Io {
                path: path.display().to_string(),
                source,
            })
    }

    /// Like `lock_creation`, but `None` instead of waiting.
    pub(crate) fn try_lock_creation(&self, id: &str) -> Result<Option<CreationLock>, RuntimeError> {
        let (file, path) = self.creation_lock_file(id)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(CreationLock(file))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(source)) => Err(RuntimeError::Io {
                path: path.display().to_string(),
                source,
            }),
        }
    }

    /// The IDs of containers without a state: being created, or left by a creation that was
    /// interrupted, for example with the daemon.
    pub(crate) fn unfinished(&self) -> Result<Vec<String>, RuntimeError> {
        let containers_dir = self.root.join("containers");
        let entries = fs::read_dir(&containers_dir).map_err(|source| RuntimeError::Io {
            path: containers_dir.display().to_string(),
            source,
        })?;
        Ok(entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|id| Self::validate_id(id).is_ok() && self.is_unfinished(id))
            .collect())
    }

    pub(crate) fn is_unfinished(&self, id: &str) -> bool {
        self.container_dir(id)
            .is_ok_and(|dir| dir.is_dir() && !dir.join("state.json").exists())
    }

    fn creation_lock_file(&self, id: &str) -> Result<(File, PathBuf), RuntimeError> {
        Self::validate_id(id)?;
        let sum: u32 = id.bytes().map(u32::from).sum();
        let dir = self.root.join("locks");
        let path = dir.join(format!("create-{}", sum % CREATION_LOCKS));
        fs::create_dir_all(&dir)
            .and_then(|()| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&path)
            })
            .map(|file| (file, path.clone()))
            .map_err(|source| RuntimeError::Io {
                path: path.display().to_string(),
                source,
            })
    }

    /// Record the image layers a container is made of. Must happen before they are mounted.
    pub fn save_lower_dirs(&self, id: &str, lower_dirs: &[PathBuf]) -> Result<(), RuntimeError> {
        let dir = self.container_dir(id)?;
        let path = dir.join(LOWER_DIRS_FILE);
        let json = serde_json::to_vec(lower_dirs)?;
        fs::create_dir_all(&dir)
            .and_then(|()| write_durably(&path, &json))
            .map_err(|source| RuntimeError::Io {
                path: path.display().to_string(),
                source,
            })
    }

    /// The image layers of all containers, whatever their status. Fails if those of any container
    /// are unknown, as with containers from before they were recorded. With the Linux runtime, use
    /// `LinuxContainerRuntime::lower_dirs_in_use`, which can find out about those.
    pub fn lower_dirs_in_use(&self) -> Result<Vec<PathBuf>, RuntimeError> {
        self.lower_dirs_in_use_or(|_| None)
    }

    /// `find` gets the `overlay` directory of each container without a record, and returns its layers
    /// if it can tell.
    pub(crate) fn lower_dirs_in_use_or(
        &self,
        mut find: impl FnMut(&Path) -> Option<Vec<PathBuf>>,
    ) -> Result<Vec<PathBuf>, RuntimeError> {
        let io_err = |path: &Path, source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        };
        let containers_dir = self.root.join("containers");
        let mut in_use = Vec::new();
        for entry in fs::read_dir(&containers_dir).map_err(|e| io_err(&containers_dir, e))? {
            let entry = entry.map_err(|e| io_err(&containers_dir, e))?;
            let dir = entry.path();
            if entry.file_type().map_err(|e| io_err(&dir, e))?.is_file() {
                continue;
            }
            // Containers from an OCI bundle have none, and those being deleted no longer need any.
            let overlay = dir.join("overlay");
            let has_overlay = || overlay.try_exists().map_err(|e| io_err(&overlay, e));
            if !has_overlay()? {
                continue;
            }
            let path = dir.join(LOWER_DIRS_FILE);
            match fs::read(&path) {
                Ok(json) => in_use.extend(serde_json::from_slice::<Vec<PathBuf>>(&json)?),
                Err(_) if !has_overlay()? => {}
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                    in_use.extend(find(&overlay).ok_or_else(|| io_err(&path, source))?);
                }
                Err(source) => return Err(io_err(&path, source)),
            }
        }
        Ok(in_use)
    }

    pub fn save(&self, state: &OciState) -> Result<(), RuntimeError> {
        let dir = self.container_dir(&state.id)?;
        fs::create_dir_all(&dir).map_err(|source| RuntimeError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let final_path = dir.join("state.json");
        let json = serde_json::to_string_pretty(state)?;
        write_durably(&final_path, json.as_bytes()).map_err(|source| RuntimeError::Io {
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

    pub fn list_by_annotation(
        &self,
        key: &str,
        value: &str,
    ) -> Result<Vec<OciState>, RuntimeError> {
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

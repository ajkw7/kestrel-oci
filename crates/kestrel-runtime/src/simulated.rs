use chrono::Utc;
use kestrel_cgroups::{CgroupManager, CgroupStats};
use kestrel_overlayfs::{OverlayLayout, OverlayManager, SimulatedOverlayBackend};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::spec::{ContainerCreateConfig, OciSpec};
use crate::state::{ContainerStatus, OciState, StateStore};
use crate::{ContainerRuntime, RuntimeError};

static NEXT_SIM_PID: AtomicU32 = AtomicU32::new(10_000);

/// Cross-platform container runtime using real `OverlayManager<SimulatedOverlayBackend>`,
/// real `CgroupManager` (rooted at `<state_root>/cgroups`), and atomic `StateStore`.
#[derive(Debug, Clone)]
pub struct SimulatedContainerRuntime {
    state_store: StateStore,
    cgroup_manager: CgroupManager,
    overlay_manager: OverlayManager<SimulatedOverlayBackend>,
}

impl SimulatedContainerRuntime {
    pub fn open(state_root: impl Into<PathBuf>) -> Result<Self, RuntimeError> {
        let root: PathBuf = state_root.into();
        let state_store = StateStore::open(&root)?;
        let cgroup_manager = CgroupManager::with_root(root.join("cgroups"), "kestrel.slice");
        let overlay_manager = OverlayManager::new(SimulatedOverlayBackend);
        Ok(Self {
            state_store,
            cgroup_manager,
            overlay_manager,
        })
    }

    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    pub fn cgroup_manager(&self) -> &CgroupManager {
        &self.cgroup_manager
    }

    /// Test hook: mark a running container as crashed with the given exit code.
    pub fn simulate_crash(&self, id: &str, exit_code: i32) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        state.status = ContainerStatus::Stopped;
        state.exit_code = Some(exit_code);
        state.pid = None;
        self.state_store.save(&state)?;
        let log_path = self.state_store.stdout_log_path(id)?;
        let prev = fs::read_to_string(&log_path).unwrap_or_default();
        let _ = fs::write(
            &log_path,
            format!("{prev}[simulated] container exited with code {exit_code}\n"),
        );
        Ok(state)
    }
}

impl ContainerRuntime for SimulatedContainerRuntime {
    fn run_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&cfg.id)?;
        let container_dir = self.state_store.container_dir(&cfg.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(cfg.id));
        }

        // 1. Mount OverlayFS from image layers.
        let overlay_base = container_dir.join("overlay");
        let layout = self
            .overlay_manager
            .prepare_and_mount(overlay_base, cfg.image.lower_dirs.clone())?;

        // 2. Build & persist OCI runtime config.json.
        let spec = OciSpec::from_image_and_config(&cfg, layout.merged_dir.clone());
        if spec.process.args.is_empty() {
            let _ = self.overlay_manager.unmount_and_cleanup(&layout);
            return Err(RuntimeError::EmptyCommand);
        }
        fs::create_dir_all(&container_dir).map_err(|source| RuntimeError::Io {
            path: container_dir.display().to_string(),
            source,
        })?;
        let config_json = serde_json::to_string_pretty(&spec)?;
        fs::write(container_dir.join("config.json"), config_json).map_err(|source| {
            RuntimeError::Io {
                path: container_dir.join("config.json").display().to_string(),
                source,
            }
        })?;

        // 3. Create cgroup v2 directory and apply real resource limits.
        let cgroup_dir = self.cgroup_manager.create(&cfg.id, &cfg.resources)?;
        let pid = NEXT_SIM_PID.fetch_add(1, Ordering::Relaxed);
        self.cgroup_manager.add_pid(&cfg.id, pid)?;
        let _ = fs::write(cgroup_dir.join("pids.current"), "1\n");
        let _ = fs::write(cgroup_dir.join("memory.current"), "1048576\n");
        let _ = fs::write(
            cgroup_dir.join("cpu.stat"),
            "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\n",
        );

        // 4. Write realistic startup logs.
        let stdout_log = format!(
            "[kestrel-sim] started container={} pid={} image={} cmd={:?} hostname={} rootfs={}\n",
            cfg.id,
            pid,
            cfg.image.reference,
            spec.process.args,
            spec.hostname,
            layout.merged_dir.display()
        );
        fs::write(self.state_store.stdout_log_path(&cfg.id)?, stdout_log).map_err(|source| {
            RuntimeError::Io {
                path: container_dir.display().to_string(),
                source,
            }
        })?;

        // 5. Persist Running state.
        let mut state = OciState::new(
            cfg.id,
            container_dir,
            cfg.image.reference,
            cfg.image.manifest_digest,
            cfg.annotations,
            Utc::now().to_rfc3339(),
        );
        state.status = ContainerStatus::Running;
        state.pid = Some(pid);
        state.cgroup_path = Some(cgroup_dir);
        state.overlay_merged = Some(layout.merged_dir);
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn stop_container(&self, id: &str, _timeout_secs: u64) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        if state.status == ContainerStatus::Stopped {
            return Ok(state);
        }
        let _ = self.cgroup_manager.kill_all(id);
        state.status = ContainerStatus::Stopped;
        state.pid = None;
        state.exit_code = Some(0);
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError> {
        let state = self.state_store.get(id)?;
        if state.status == ContainerStatus::Running {
            if !force {
                return Err(RuntimeError::Io {
                    path: id.to_string(),
                    source: std::io::Error::other("container is still running; pass force=true"),
                });
            }
            let _ = self.stop_container(id, 5)?;
        }

        let _ = self.cgroup_manager.destroy(id);
        let overlay_base = state.bundle.join("overlay");
        let layout = OverlayLayout::new(overlay_base, Vec::new());
        let _ = self.overlay_manager.unmount_and_cleanup(&layout);
        self.state_store.delete(id)?;
        Ok(())
    }

    fn list_containers(&self, include_stopped: bool) -> Result<Vec<OciState>, RuntimeError> {
        let all = self.state_store.list()?;
        if include_stopped {
            Ok(all)
        } else {
            Ok(all
                .into_iter()
                .filter(|s| s.status == ContainerStatus::Running)
                .collect())
        }
    }

    fn inspect_container(&self, id: &str) -> Result<OciState, RuntimeError> {
        self.state_store.get(id)
    }

    fn container_logs(&self, id: &str) -> Result<String, RuntimeError> {
        let _ = self.state_store.get(id)?;
        let path = self.state_store.stdout_log_path(id)?;
        if !path.exists() {
            return Ok(String::new());
        }
        fs::read_to_string(&path).map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    fn container_stats(&self, id: &str) -> Result<CgroupStats, RuntimeError> {
        let _ = self.state_store.get(id)?;
        Ok(self.cgroup_manager.read_stats(id)?)
    }
}

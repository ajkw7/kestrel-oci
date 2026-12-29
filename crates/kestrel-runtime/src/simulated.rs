use chrono::Utc;
use kestrel_cgroups::{CgroupManager, CgroupStats, ResourceLimits};
use kestrel_overlayfs::{OverlayLayout, OverlayManager, SimulatedOverlayBackend};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::spec::{ContainerCreateConfig, OciSpec};
use crate::state::{ContainerStatus, OciState, StateStore};
use crate::{
    write_pid_file, ContainerRuntime, CreateFromBundleOpts, ExecAttachOpts, ExecOutput, ExecSpec,
    RuntimeError,
};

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
        state.finished_at = Some(Utc::now().to_rfc3339());
        self.state_store.save(&state)?;
        let log_path = self.state_store.stdout_log_path(id)?;
        let prev = fs::read_to_string(&log_path).unwrap_or_default();
        let _ = fs::write(
            &log_path,
            format!("{prev}[simulated] container exited with code {exit_code}\n"),
        );
        Ok(state)
    }

    fn seed_sim_cgroup_stats(
        &self,
        cgroup_dir: &std::path::Path,
        pid: u32,
    ) -> Result<(), RuntimeError> {
        self.cgroup_manager.add_pid_at(cgroup_dir, pid)?;
        let _ = fs::write(cgroup_dir.join("pids.current"), "1\n");
        let _ = fs::write(cgroup_dir.join("memory.current"), "1048576\n");
        let _ = fs::write(
            cgroup_dir.join("cpu.stat"),
            "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\n",
        );
        Ok(())
    }

    /// Remove what a failed creation left, and which would keep the image's layers in use.
    fn discard_container(&self, id: &str) {
        let _ = self.cgroup_manager.destroy(id);
        if let Err(err) = self.state_store.delete(id) {
            tracing::warn!(container = %id, "cannot remove what is left of the failed container: {err}");
        }
    }

    fn mount_and_save(
        &self,
        cfg: ContainerCreateConfig,
        container_dir: PathBuf,
        shared_pid: Option<u32>,
    ) -> Result<OciState, RuntimeError> {
        // 1. Mount OverlayFS from image layers.
        self.state_store
            .save_lower_dirs(&cfg.id, &cfg.image.lower_dirs)?;
        let overlay_base = container_dir.join("overlay");
        let layout = self
            .overlay_manager
            .prepare_and_mount(overlay_base, cfg.image.lower_dirs.clone())?;

        // 2. Build & persist OCI runtime config.json.
        let mut spec = OciSpec::from_image_and_config(&cfg, layout.merged_dir.clone())?;
        if let Some(pid) = shared_pid {
            spec.join_pid_namespace(pid);
        }
        if spec.process.args.is_empty() {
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
        let cgroup_dir = match cfg
            .annotations
            .get("io.kubernetes.cri.cgroup-parent")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            Some(parent) => {
                let target = self.cgroup_manager.container_path_in(parent, &cfg.id)?;
                self.cgroup_manager.create_at(&target, &cfg.resources)?
            }
            None => self.cgroup_manager.create(&cfg.id, &cfg.resources)?,
        };
        let pid = NEXT_SIM_PID.fetch_add(1, Ordering::Relaxed);
        self.seed_sim_cgroup_stats(&cgroup_dir, pid)?;

        // 4. Persist Created state.
        let sandbox_id = cfg.annotations.get("io.kubernetes.cri.sandbox-id").cloned();
        let mut state = OciState::new(
            cfg.id,
            container_dir,
            cfg.image.reference,
            cfg.image.manifest_digest,
            cfg.annotations,
            Utc::now().to_rfc3339(),
        );
        state.status = ContainerStatus::Created;
        state.pid = Some(pid);
        state.cgroup_path = Some(cgroup_dir);
        state.overlay_merged = Some(layout.merged_dir);
        state.sandbox_id = sandbox_id;
        self.state_store.save(&state)?;
        Ok(state)
    }
}

impl ContainerRuntime for SimulatedContainerRuntime {
    fn create_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&cfg.id)?;
        let _lock = self.state_store.lock_creation(&cfg.id)?;
        let container_dir = self.state_store.container_dir(&cfg.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(cfg.id));
        }

        let shared_pid = match cfg.pid_namespace_of {
            Some(ref other) => {
                let state = self.state_store.get(other)?;
                let running = state
                    .pid
                    .filter(|_| state.status == ContainerStatus::Running);
                Some(running.ok_or_else(|| {
                    RuntimeError::InvalidState(format!("container '{other}' is not running"))
                })?)
            }
            None => None,
        };

        let id = cfg.id.clone();
        self.mount_and_save(cfg, container_dir, shared_pid)
            .inspect_err(|_| self.discard_container(&id))
    }

    fn create_from_bundle(&self, opts: CreateFromBundleOpts) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&opts.id)?;
        let _lock = self.state_store.lock_creation(&opts.id)?;
        let container_dir = self.state_store.container_dir(&opts.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(opts.id));
        }

        let spec = OciSpec::load_from_bundle(&opts.bundle)?;
        spec.check_security_settings(&opts.id)?;
        if spec.process.args.is_empty() {
            return Err(RuntimeError::EmptyCommand);
        }

        fs::create_dir_all(&container_dir).map_err(|source| RuntimeError::Io {
            path: container_dir.display().to_string(),
            source,
        })?;

        let cgroup_target = self.cgroup_manager.resolve_oci_cgroup_path(
            spec.linux.cgroups_path.as_deref().unwrap_or(""),
            opts.systemd_cgroup,
            &opts.id,
        )?;
        let cgroup_dir = self
            .cgroup_manager
            .create_at(&cgroup_target, &spec.linux.resources)?;
        let pid = NEXT_SIM_PID.fetch_add(1, Ordering::Relaxed);
        self.seed_sim_cgroup_stats(&cgroup_dir, pid)?;

        if let Some(pid_file) = opts.pid_file {
            write_pid_file(&pid_file, pid)?;
        }

        let image = spec
            .annotations
            .get("io.kubernetes.cri.image-name")
            .cloned()
            .unwrap_or_else(|| "oci-bundle".to_string());
        let sandbox_id = spec
            .annotations
            .get("io.kubernetes.cri.sandbox-id")
            .cloned();

        let mut state = OciState::new(
            opts.id,
            opts.bundle,
            image,
            String::new(),
            spec.annotations,
            Utc::now().to_rfc3339(),
        );
        state.status = ContainerStatus::Created;
        state.pid = Some(pid);
        state.cgroup_path = Some(cgroup_dir);
        state.overlay_merged = Some(spec.root.path);
        state.external_rootfs = true;
        state.allow_privilege_escalation = opts.allow_privilege_escalation;
        state.sandbox_id = sandbox_id;
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn start_container(&self, id: &str) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        if state.status != ContainerStatus::Created {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Created",
                state.status
            )));
        }

        let (args, hostname) = {
            let config_path = state.bundle.join("config.json");
            if let Ok(spec) = OciSpec::load_from_bundle(&state.bundle) {
                (spec.process.args, spec.hostname)
            } else {
                let _ = config_path;
                (Vec::new(), String::new())
            }
        };

        let pid = state.pid.unwrap_or(0);
        let rootfs = state
            .overlay_merged
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let stdout_log = format!(
            "[kestrel-sim] started container={} pid={} image={} cmd={:?} hostname={} rootfs={}\n",
            state.id, pid, state.image, args, hostname, rootfs
        );
        fs::write(self.state_store.stdout_log_path(&state.id)?, stdout_log).map_err(|source| {
            RuntimeError::Io {
                path: state.id.clone(),
                source,
            }
        })?;

        state.status = ContainerStatus::Running;
        state.started_at = Some(Utc::now().to_rfc3339());
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn run_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError> {
        let created = self.create_container(cfg)?;
        self.start_container(&created.id)
    }

    fn stop_container(&self, id: &str, _timeout_secs: u64) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        if state.status == ContainerStatus::Stopped {
            return Ok(state);
        }
        if let Some(ref cg) = state.cgroup_path {
            let _ = self.cgroup_manager.kill_all_at(cg);
        } else {
            let _ = self.cgroup_manager.kill_all(id);
        }
        state.status = ContainerStatus::Stopped;
        state.pid = None;
        state.exit_code = Some(0);
        state.finished_at = Some(Utc::now().to_rfc3339());
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn kill_container(&self, id: &str, signal: i32, _all: bool) -> Result<(), RuntimeError> {
        let mut state = self.state_store.get(id)?;
        if state.status == ContainerStatus::Stopped {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is already stopped"
            )));
        }
        if signal == 0 {
            return Ok(());
        }
        if matches!(signal, 2 | 3 | 9 | 15) {
            if let Some(ref cg) = state.cgroup_path {
                let _ = self.cgroup_manager.kill_all_at(cg);
            }
            state.status = ContainerStatus::Stopped;
            state.pid = None;
            state.exit_code = Some(if signal == 15 { 0 } else { 128 + signal });
            state.finished_at = Some(Utc::now().to_rfc3339());
            self.state_store.save(&state)?;
        }
        Ok(())
    }

    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError> {
        StateStore::validate_id(id)?;
        let _lock = self.state_store.lock_creation(id)?;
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

        if let Some(ref cg) = state.cgroup_path {
            let _ = self.cgroup_manager.destroy_at(cg);
        } else {
            let _ = self.cgroup_manager.destroy(id);
        }

        if !state.external_rootfs {
            let overlay_base = state.bundle.join("overlay");
            let layout = OverlayLayout::new(overlay_base, Vec::new());
            let _ = self.overlay_manager.unmount_and_cleanup(&layout);
        }

        if let Ok(sock) = self.state_store.start_socket_path(id) {
            let _ = fs::remove_file(sock);
        }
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

    fn container_log_paths(&self, id: &str) -> Result<(PathBuf, PathBuf), RuntimeError> {
        Ok((
            self.state_store.stdout_log_path(id)?,
            self.state_store.stderr_log_path(id)?,
        ))
    }

    fn container_stats(&self, id: &str) -> Result<CgroupStats, RuntimeError> {
        let state = self.state_store.get(id)?;
        if let Some(ref cg) = state.cgroup_path {
            Ok(self.cgroup_manager.read_stats_at(cg)?)
        } else {
            Ok(self.cgroup_manager.read_stats(id)?)
        }
    }

    fn update_resources(&self, id: &str, limits: &ResourceLimits) -> Result<(), RuntimeError> {
        let state = self.state_store.get(id)?;
        let cg_dir = match state.cgroup_path {
            Some(p) => p,
            None => self.cgroup_manager.container_path(id)?,
        };
        Ok(self.cgroup_manager.apply_limits(&cg_dir, limits)?)
    }

    fn exec_in_container(&self, id: &str, spec: ExecSpec) -> Result<ExecOutput, RuntimeError> {
        let state = self.state_store.get(id)?;
        if state.status != ContainerStatus::Running {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Running",
                state.status
            )));
        }
        if spec.args.is_empty() {
            return Err(RuntimeError::EmptyCommand);
        }

        let cmd = spec.args[0].as_str();
        // Time is simulated as well: nothing waits here.
        if let (true, Some(timeout)) = (cmd == "sleep" || cmd == "/bin/sleep", spec.timeout) {
            let secs = spec.args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            if Duration::from_secs(secs) > timeout {
                return Err(RuntimeError::ExecTimeout(timeout));
            }
        }
        let output = if cmd == "echo" || cmd == "/bin/echo" {
            let line = format!("{}\n", spec.args[1..].join(" "));
            ExecOutput {
                stdout: line.into_bytes(),
                stderr: Vec::new(),
                exit_code: 0,
            }
        } else if cmd == "true" || cmd == "/bin/true" {
            ExecOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 0,
            }
        } else if cmd == "false" || cmd == "/bin/false" {
            ExecOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 1,
            }
        } else if (cmd == "sh" || cmd == "/bin/sh")
            && spec.args.get(1).map(String::as_str) == Some("-c")
        {
            let script = spec.args.get(2).map(String::as_str).unwrap_or("");
            if let Some(rest) = script.strip_prefix("echo ") {
                let cleaned = rest.trim_matches('"').trim_matches('\'');
                ExecOutput {
                    stdout: format!("{cleaned}\n").into_bytes(),
                    stderr: Vec::new(),
                    exit_code: 0,
                }
            } else {
                ExecOutput {
                    stdout: format!("[kestrel-sim] exec {script}\n").into_bytes(),
                    stderr: Vec::new(),
                    exit_code: 0,
                }
            }
        } else {
            ExecOutput {
                stdout: format!("[kestrel-sim] exec {}\n", spec.args.join(" ")).into_bytes(),
                stderr: Vec::new(),
                exit_code: 0,
            }
        };
        Ok(output)
    }

    fn clean_up_unfinished(&self) -> Result<(), RuntimeError> {
        for id in self.state_store.unfinished()? {
            if let Some(_lock) = self.state_store.try_lock_creation(&id)? {
                if self.state_store.is_unfinished(&id) {
                    self.discard_container(&id);
                }
            }
        }
        Ok(())
    }

    fn run_pause_container(&self, id: &str) -> Result<OciState, RuntimeError> {
        self.run_container(crate::pause_container(
            id,
            self.state_store.root(),
            b"simulated",
        )?)
    }

    // A plain file stands for the namespace.
    fn create_network_namespace(&self, path: &Path) -> Result<(), RuntimeError> {
        let create = || {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::File::create_new(path)
        };
        create().map(drop).map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    fn has_network_namespace(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn delete_network_namespace(&self, path: &Path) -> Result<(), RuntimeError> {
        match fs::remove_file(path) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => Err(RuntimeError::Io {
                path: path.display().to_string(),
                source,
            }),
            _ => Ok(()),
        }
    }

    fn create_ipc_namespace(&self, path: &Path, shm: &Path) -> Result<(), RuntimeError> {
        self.create_network_namespace(path)?;
        fs::create_dir(shm).map_err(|source| RuntimeError::Io {
            path: shm.display().to_string(),
            source,
        })
    }

    fn has_ipc_namespace(&self, path: &Path) -> bool {
        self.has_network_namespace(path)
    }

    fn delete_ipc_namespace(&self, path: &Path, shm: &Path) -> Result<(), RuntimeError> {
        match fs::remove_dir_all(shm) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                return Err(RuntimeError::Io {
                    path: shm.display().to_string(),
                    source,
                });
            }
            _ => {}
        }
        self.delete_network_namespace(path)
    }

    /// Runs to the end even if detached, as nothing here takes time.
    fn exec_attached(
        &self,
        id: &str,
        spec: ExecSpec,
        opts: ExecAttachOpts,
    ) -> Result<i32, RuntimeError> {
        opts.check(spec.terminal)?;
        if opts.console_socket.is_some() {
            return Err(RuntimeError::InvalidConfig(
                "the simulated runtime has no terminals".to_string(),
            ));
        }
        let output = self.exec_in_container(id, spec)?;
        if let Some(ref path) = opts.pid_file {
            write_pid_file(path, NEXT_SIM_PID.fetch_add(1, Ordering::Relaxed))?;
        }
        let _ = std::io::stdout().write_all(&output.stdout);
        let _ = std::io::stderr().write_all(&output.stderr);
        Ok(if opts.detach { 0 } else { output.exit_code })
    }
}

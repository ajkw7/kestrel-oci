use chrono::Utc;
use kestrel_cgroups::{CgroupManager, CgroupStats};
use kestrel_overlayfs::{LinuxOverlayBackend, OverlayLayout, OverlayManager};
use std::env;
use std::fs::{self, OpenOptions};
use std::os::unix::io::IntoRawFd;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use crate::linux::{namespaces, rootfs, syscall};
use crate::spec::{ContainerCreateConfig, NamespaceType, OciSpec};
use crate::state::{ContainerStatus, OciState, StateStore};
use crate::{ContainerRuntime, RuntimeError};

/// Real Linux container runtime using namespaces, cgroups v2, OverlayFS, and `pivot_root`.
#[derive(Debug, Clone)]
pub struct LinuxContainerRuntime {
    state_store: StateStore,
    cgroup_manager: CgroupManager,
    overlay_manager: OverlayManager<LinuxOverlayBackend>,
}

impl LinuxContainerRuntime {
    pub fn open(state_root: impl Into<PathBuf>) -> Result<Self, RuntimeError> {
        let root: PathBuf = state_root.into();
        let state_store = StateStore::open(&root)?;
        let cgroup_manager = CgroupManager::default();
        let overlay_manager = OverlayManager::new(LinuxOverlayBackend);
        Ok(Self {
            state_store,
            cgroup_manager,
            overlay_manager,
        })
    }

    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    fn exec_container_init(
        &self,
        spec: &OciSpec,
        container_id: &str,
        parent_to_child_read: libc::c_int,
    ) -> ! {
        // Wait for parent to configure cgroups & user namespace mappings.
        let mut signal_byte = [0u8; 1];
        let _ = syscall::read_fd(parent_to_child_read, &mut signal_byte);
        syscall::close_fd(parent_to_child_read);

        if let Err(err) = self.setup_and_exec(spec, container_id) {
            eprintln!("[kestrel-init] fatal error: {err}");
            std::process::exit(127);
        }
        std::process::exit(127);
    }

    fn setup_and_exec(&self, spec: &OciSpec, container_id: &str) -> Result<(), RuntimeError> {
        if spec
            .linux
            .namespaces
            .iter()
            .any(|n| n.ns_type == NamespaceType::Uts)
        {
            syscall::sethostname(&spec.hostname)?;
        }

        rootfs::setup_container_rootfs(&spec.root.path, &spec.mounts, spec.root.readonly)?;

        env::set_current_dir(&spec.process.cwd).map_err(|source| RuntimeError::Io {
            path: spec.process.cwd.clone(),
            source,
        })?;

        if let (Ok(stdout_path), Ok(stderr_path)) = (
            self.state_store.stdout_log_path(container_id),
            self.state_store.stderr_log_path(container_id),
        ) {
            if let Ok(out_file) = OpenOptions::new().create(true).append(true).open(stdout_path) {
                let fd = out_file.into_raw_fd();
                let _ = syscall::dup2(fd, libc::STDOUT_FILENO);
                syscall::close_fd(fd);
            }
            if let Ok(err_file) = OpenOptions::new().create(true).append(true).open(stderr_path) {
                let fd = err_file.into_raw_fd();
                let _ = syscall::dup2(fd, libc::STDERR_FILENO);
                syscall::close_fd(fd);
            }
        }

        namespaces::drop_capabilities(&spec.process.capabilities.bounding)?;
        if spec.process.gid != 0 {
            syscall::setresgid(spec.process.gid)?;
        }
        if spec.process.uid != 0 {
            syscall::setresuid(spec.process.uid)?;
        }

        let program = spec
            .process
            .args
            .first()
            .ok_or(RuntimeError::EmptyCommand)?;
        syscall::execve(program, &spec.process.args, &spec.process.env)
    }
}

impl ContainerRuntime for LinuxContainerRuntime {
    fn run_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&cfg.id)?;
        let container_dir = self.state_store.container_dir(&cfg.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(cfg.id));
        }

        let overlay_base = container_dir.join("overlay");
        let layout = self
            .overlay_manager
            .prepare_and_mount(overlay_base, cfg.image.lower_dirs.clone())?;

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

        let cgroup_dir = self.cgroup_manager.create(&cfg.id, &cfg.resources)?;
        let ns_flags = namespaces::namespace_flags(&spec.linux.namespaces);
        let new_pid_ns = (ns_flags & libc::CLONE_NEWPID) != 0;

        let (p2c_r, p2c_w) = syscall::pipe2_cloexec()?;
        let (c2p_r, c2p_w) = syscall::pipe2_cloexec()?;

        let pid = syscall::fork()?;
        if pid == 0 {
            syscall::close_fd(p2c_w);
            syscall::close_fd(c2p_r);

            if let Err(err) = syscall::unshare(ns_flags) {
                eprintln!("[kestrel] unshare failed: {err}");
                std::process::exit(126);
            }

            if new_pid_ns {
                match syscall::fork() {
                    Ok(0) => {
                        syscall::close_fd(c2p_w);
                        self.exec_container_init(&spec, &cfg.id, p2c_r);
                    }
                    Ok(grandchild_pid) => {
                        let pid_bytes = (grandchild_pid as u32).to_le_bytes();
                        let _ = syscall::write_fd(c2p_w, &pid_bytes);
                        syscall::close_fd(c2p_w);
                        syscall::close_fd(p2c_r);
                        let _ = syscall::waitpid(grandchild_pid as u32, 0);
                        std::process::exit(0);
                    }
                    Err(err) => {
                        eprintln!("[kestrel] grandchild fork failed: {err}");
                        std::process::exit(126);
                    }
                }
            } else {
                let my_pid = std::process::id().to_le_bytes();
                let _ = syscall::write_fd(c2p_w, &my_pid);
                syscall::close_fd(c2p_w);
                self.exec_container_init(&spec, &cfg.id, p2c_r);
            }
        }

        // Parent process.
        syscall::close_fd(p2c_r);
        syscall::close_fd(c2p_w);

        let mut pid_buf = [0u8; 4];
        let _ = syscall::read_fd(c2p_r, &mut pid_buf)?;
        syscall::close_fd(c2p_r);
        let container_pid = u32::from_le_bytes(pid_buf);

        if !spec.linux.uid_mappings.is_empty() || !spec.linux.gid_mappings.is_empty() {
            namespaces::write_user_namespace_maps(
                container_pid,
                &spec.linux.uid_mappings,
                &spec.linux.gid_mappings,
            )?;
        }

        self.cgroup_manager.add_pid(&cfg.id, container_pid)?;

        let mut state = OciState::new(
            cfg.id,
            container_dir,
            cfg.image.reference,
            cfg.image.manifest_digest,
            cfg.annotations,
            Utc::now().to_rfc3339(),
        );
        state.status = ContainerStatus::Running;
        state.pid = Some(container_pid);
        state.cgroup_path = Some(cgroup_dir);
        state.overlay_merged = Some(layout.merged_dir);
        self.state_store.save(&state)?;

        // Release container init process to complete pivot_root & execve.
        let _ = syscall::write_fd(p2c_w, &[1u8])?;
        syscall::close_fd(p2c_w);

        Ok(state)
    }

    fn stop_container(&self, id: &str, timeout_secs: u64) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        if state.status == ContainerStatus::Stopped {
            return Ok(state);
        }

        if let Some(pid) = state.pid {
            let _ = syscall::kill(pid, libc::SIGTERM);
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            while Instant::now() < deadline {
                if !syscall::is_pid_alive(pid) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if syscall::is_pid_alive(pid) {
                let _ = syscall::kill(pid, libc::SIGKILL);
                let _ = self.cgroup_manager.kill_all(id);
            }
            let _ = syscall::waitpid(pid, libc::WNOHANG);
        }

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
        let mut all = self.state_store.list()?;
        for state in &mut all {
            if state.status == ContainerStatus::Running {
                if let Some(pid) = state.pid {
                    if !syscall::is_pid_alive(pid) {
                        state.status = ContainerStatus::Stopped;
                        state.pid = None;
                        let _ = self.state_store.save(state);
                    }
                }
            }
        }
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
        let mut state = self.state_store.get(id)?;
        if state.status == ContainerStatus::Running {
            if let Some(pid) = state.pid {
                if !syscall::is_pid_alive(pid) {
                    state.status = ContainerStatus::Stopped;
                    state.pid = None;
                    let _ = self.state_store.save(&state);
                }
            }
        }
        Ok(state)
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

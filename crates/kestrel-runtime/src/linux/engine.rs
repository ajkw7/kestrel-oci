use chrono::Utc;
use kestrel_cgroups::{CgroupManager, CgroupStats, ResourceLimits};
use kestrel_overlayfs::{LinuxOverlayBackend, OverlayLayout, OverlayManager};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use crate::linux::{namespaces, rootfs, syscall};
use crate::spec::{ContainerCreateConfig, NamespaceType, OciSpec};
use crate::state::{ContainerStatus, OciState, StateStore};
use crate::{ContainerRuntime, CreateFromBundleOpts, ExecOutput, ExecSpec, RuntimeError};

/// Real Linux container runtime using namespaces (`unshare` + `setns`), cgroups v2,
/// OverlayFS, `pivot_root`, and split `create`/`start` lifecycle via `start.sock`.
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

    pub fn cgroup_manager(&self) -> &CgroupManager {
        &self.cgroup_manager
    }

    fn exec_container_init(
        &self,
        spec: &OciSpec,
        container_id: &str,
        parent_to_child_read: libc::c_int,
        start_listener_fd: Option<libc::c_int>,
        inherit_stdio: bool,
        console_socket: Option<&PathBuf>,
    ) -> ! {
        // Wait for parent to configure cgroups & user namespace mappings.
        let mut signal_byte = [0u8; 1];
        let _ = syscall::read_fd(parent_to_child_read, &mut signal_byte);
        syscall::close_fd(parent_to_child_read);

        if let Err(err) =
            self.setup_and_wait_exec(spec, container_id, start_listener_fd, inherit_stdio, console_socket)
        {
            eprintln!("[kestrel-init] fatal error: {err}");
            std::process::exit(127);
        }
        std::process::exit(127);
    }

    fn setup_and_wait_exec(
        &self,
        spec: &OciSpec,
        container_id: &str,
        start_listener_fd: Option<libc::c_int>,
        inherit_stdio: bool,
        console_socket: Option<&PathBuf>,
    ) -> Result<(), RuntimeError> {
        if !spec.hostname.is_empty()
            && spec
                .linux
                .namespaces
                .iter()
                .any(|n| n.ns_type == NamespaceType::Uts && n.path.as_deref().unwrap_or("").is_empty())
        {
            syscall::sethostname(&spec.hostname)?;
        }

        // Set up PTY (--console-socket) and host log file redirection BEFORE pivot_root
        // so host socket/log paths are still reachable.
        if spec.process.terminal {
            if let Some(sock_path) = console_socket {
                let (master_fd, slave_path) = syscall::open_pty()?;
                let _ = syscall::setsid();
                let slave_fd = syscall::open_rdwr_cloexec(&slave_path)?;
                let _ = syscall::set_controlling_tty(slave_fd);
                let _ = syscall::dup2(slave_fd, libc::STDIN_FILENO);
                let _ = syscall::dup2(slave_fd, libc::STDOUT_FILENO);
                let _ = syscall::dup2(slave_fd, libc::STDERR_FILENO);
                if slave_fd > libc::STDERR_FILENO {
                    syscall::close_fd(slave_fd);
                }
                syscall::send_fd_over_unix_socket(sock_path, master_fd)?;
                syscall::close_fd(master_fd);
            }
        } else if !inherit_stdio {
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
        }

        rootfs::setup_container_rootfs(
            &spec.root.path,
            &spec.mounts,
            spec.root.readonly,
            &spec.linux.masked_paths,
            &spec.linux.readonly_paths,
        )?;

        env::set_current_dir(&spec.process.cwd).map_err(|source| RuntimeError::Io {
            path: spec.process.cwd.clone(),
            source,
        })?;

        if let Some(listener_fd) = start_listener_fd {
            syscall::raw_fd_accept_and_wait(listener_fd)?;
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
        syscall::exec_with_path(program, &spec.process.args, &spec.process.env)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_container(
        &self,
        id: String,
        bundle: PathBuf,
        spec: OciSpec,
        image_ref: String,
        image_digest: String,
        cgroup_dir: PathBuf,
        overlay_merged: Option<PathBuf>,
        external_rootfs: bool,
        split_start: bool,
        inherit_stdio: bool,
        pid_file: Option<PathBuf>,
        console_socket: Option<PathBuf>,
    ) -> Result<OciState, RuntimeError> {
        let start_listener_fd = if split_start {
            let sock_path = self.state_store.start_socket_path(&id)?;
            if sock_path.exists() {
                let _ = fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path).map_err(|source| RuntimeError::Io {
                path: sock_path.display().to_string(),
                source,
            })?;
            Some(listener.into_raw_fd())
        } else {
            None
        };

        let unshare_mask = namespaces::unshare_flags(&spec.linux.namespaces);
        let new_pid_ns = (unshare_mask & libc::CLONE_NEWPID) != 0
            || spec
                .linux
                .namespaces
                .iter()
                .any(|n| n.ns_type == NamespaceType::Pid && !n.path.as_deref().unwrap_or("").is_empty());

        let (p2c_r, p2c_w) = syscall::pipe2_cloexec()?;
        let (c2p_r, c2p_w) = syscall::pipe2_cloexec()?;

        let pid = syscall::fork()?;
        if pid == 0 {
            syscall::close_fd(p2c_w);
            syscall::close_fd(c2p_r);

            if let Err(err) = namespaces::join_existing_namespaces(&spec.linux.namespaces) {
                eprintln!("[kestrel] setns failed: {err}");
                std::process::exit(126);
            }
            if unshare_mask != 0 {
                if let Err(err) = syscall::unshare(unshare_mask) {
                    eprintln!("[kestrel] unshare failed: {err}");
                    std::process::exit(126);
                }
            }

            if new_pid_ns {
                match syscall::fork() {
                    Ok(0) => {
                        syscall::close_fd(c2p_w);
                        self.exec_container_init(
                            &spec,
                            &id,
                            p2c_r,
                            start_listener_fd,
                            inherit_stdio,
                            console_socket.as_ref(),
                        );
                    }
                    Ok(grandchild_pid) => {
                        let pid_bytes = (grandchild_pid as u32).to_le_bytes();
                        let _ = syscall::write_fd(c2p_w, &pid_bytes);
                        syscall::close_fd(c2p_w);
                        syscall::close_fd(p2c_r);
                        if let Some(fd) = start_listener_fd {
                            syscall::close_fd(fd);
                        }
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
                self.exec_container_init(
                    &spec,
                    &id,
                    p2c_r,
                    start_listener_fd,
                    inherit_stdio,
                    console_socket.as_ref(),
                );
            }
        }

        // Parent process.
        syscall::close_fd(p2c_r);
        syscall::close_fd(c2p_w);
        if let Some(fd) = start_listener_fd {
            syscall::close_fd(fd);
        }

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

        self.cgroup_manager.add_pid_at(&cgroup_dir, container_pid)?;

        if let Some(ref pf) = pid_file {
            if let Some(parent) = pf.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|source| RuntimeError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
            }
            fs::write(pf, format!("{container_pid}")).map_err(|source| RuntimeError::Io {
                path: pf.display().to_string(),
                source,
            })?;
        }

        let sandbox_id = spec
            .annotations
            .get("io.kubernetes.cri.sandbox-id")
            .cloned();
        let mut state = OciState::new(
            id,
            bundle,
            image_ref,
            image_digest,
            spec.annotations,
            Utc::now().to_rfc3339(),
        );
        state.status = if split_start {
            ContainerStatus::Created
        } else {
            ContainerStatus::Running
        };
        if !split_start {
            state.started_at = Some(Utc::now().to_rfc3339());
        }
        state.pid = Some(container_pid);
        state.cgroup_path = Some(cgroup_dir);
        state.overlay_merged = overlay_merged;
        state.external_rootfs = external_rootfs;
        state.sandbox_id = sandbox_id;
        self.state_store.save(&state)?;

        // Release child to finish rootfs setup (and block on start.sock if split_start).
        let _ = syscall::write_fd(p2c_w, &[1u8])?;
        syscall::close_fd(p2c_w);

        Ok(state)
    }

    fn refresh_state(&self, state: &mut OciState) {
        if matches!(state.status, ContainerStatus::Running | ContainerStatus::Created) {
            if let Some(pid) = state.pid {
                if !syscall::is_pid_alive(pid) {
                    state.status = ContainerStatus::Stopped;
                    state.pid = None;
                    state.finished_at = Some(Utc::now().to_rfc3339());
                    let _ = self.state_store.save(state);
                }
            }
        }
    }
}

impl ContainerRuntime for LinuxContainerRuntime {
    fn create_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError> {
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
        self.spawn_container(
            cfg.id,
            container_dir,
            spec,
            cfg.image.reference,
            cfg.image.manifest_digest,
            cgroup_dir,
            Some(layout.merged_dir),
            false,
            true,
            false,
            None,
            None,
        )
    }

    fn create_from_bundle(&self, opts: CreateFromBundleOpts) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&opts.id)?;
        let container_dir = self.state_store.container_dir(&opts.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(opts.id));
        }

        let spec = OciSpec::load_from_bundle(&opts.bundle)?;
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

        let image_ref = spec
            .annotations
            .get("io.kubernetes.cri.image-name")
            .cloned()
            .unwrap_or_else(|| "oci-bundle".to_string());
        let merged = Some(spec.root.path.clone());

        self.spawn_container(
            opts.id,
            opts.bundle,
            spec,
            image_ref,
            String::new(),
            cgroup_dir,
            merged,
            true,
            true,
            opts.inherit_stdio,
            opts.pid_file,
            opts.console_socket,
        )
    }

    fn start_container(&self, id: &str) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        if state.status != ContainerStatus::Created {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Created",
                state.status
            )));
        }

        let sock_path = self.state_store.start_socket_path(id)?;
        if sock_path.exists() {
            let mut stream = UnixStream::connect(&sock_path).map_err(|source| RuntimeError::Io {
                path: sock_path.display().to_string(),
                source,
            })?;
            stream.write_all(&[1u8]).map_err(|source| RuntimeError::Io {
                path: sock_path.display().to_string(),
                source,
            })?;
            let _ = fs::remove_file(&sock_path);
        }

        state.status = ContainerStatus::Running;
        state.started_at = Some(Utc::now().to_rfc3339());
        self.state_store.save(&state)?;
        Ok(state)
    }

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
        self.spawn_container(
            cfg.id,
            container_dir,
            spec,
            cfg.image.reference,
            cfg.image.manifest_digest,
            cgroup_dir,
            Some(layout.merged_dir),
            false,
            false,
            false,
            None,
            None,
        )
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
                if let Some(ref cg) = state.cgroup_path {
                    let _ = self.cgroup_manager.kill_all_at(cg);
                } else {
                    let _ = self.cgroup_manager.kill_all(id);
                }
            }
            let _ = syscall::waitpid(pid, libc::WNOHANG);
        }

        state.status = ContainerStatus::Stopped;
        state.pid = None;
        state.exit_code = Some(0);
        state.finished_at = Some(Utc::now().to_rfc3339());
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn kill_container(&self, id: &str, signal: i32, all: bool) -> Result<(), RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        if state.status == ContainerStatus::Stopped {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is already stopped"
            )));
        }

        if all {
            if let Some(ref cg) = state.cgroup_path {
                for pid in self.cgroup_manager.read_pids_at(cg)? {
                    let _ = syscall::kill(pid, signal);
                }
            }
        } else if let Some(pid) = state.pid {
            syscall::kill(pid, signal)?;
        }

        if matches!(signal, libc::SIGTERM | libc::SIGKILL | libc::SIGINT | libc::SIGQUIT) {
            if let Some(pid) = state.pid {
                if !syscall::is_pid_alive(pid) {
                    state.status = ContainerStatus::Stopped;
                    state.pid = None;
                    state.finished_at = Some(Utc::now().to_rfc3339());
                    self.state_store.save(&state)?;
                }
            }
        }
        Ok(())
    }

    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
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
        let mut all = self.state_store.list()?;
        for state in &mut all {
            self.refresh_state(state);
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
        self.refresh_state(&mut state);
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
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        if state.status != ContainerStatus::Running {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Running",
                state.status
            )));
        }
        let container_pid = state.pid.ok_or_else(|| {
            RuntimeError::InvalidState(format!("container '{id}' has no running PID"))
        })?;
        if spec.args.is_empty() {
            return Err(RuntimeError::EmptyCommand);
        }

        let (out_r, out_w) = syscall::pipe2_cloexec()?;
        let (err_r, err_w) = syscall::pipe2_cloexec()?;

        let mut env_list: BTreeMap<String, String> = BTreeMap::new();
        for item in &spec.env {
            if let Some((k, v)) = item.split_once('=') {
                env_list.insert(k.to_string(), v.to_string());
            }
        }
        if !env_list.contains_key("PATH") {
            env_list.insert(
                "PATH".to_string(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            );
        }
        let env_vec: Vec<String> = env_list.into_iter().map(|(k, v)| format!("{k}={v}")).collect();

        let child_pid = syscall::fork()?;
        if child_pid == 0 {
            syscall::close_fd(out_r);
            syscall::close_fd(err_r);
            let _ = syscall::dup2(out_w, libc::STDOUT_FILENO);
            let _ = syscall::dup2(err_w, libc::STDERR_FILENO);
            syscall::close_fd(out_w);
            syscall::close_fd(err_w);

            let entered_pid = match namespaces::enter_process_namespaces(container_pid) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("[kestrel-exec] enter_process_namespaces failed: {err}");
                    std::process::exit(126);
                }
            };

            let run_target = || -> Result<(), RuntimeError> {
                if let Some(ref cwd) = spec.cwd {
                    let _ = env::set_current_dir(cwd);
                }
                if let Some(gid) = spec.gid {
                    if gid != 0 {
                        syscall::setresgid(gid)?;
                    }
                }
                if let Some(uid) = spec.uid {
                    if uid != 0 {
                        syscall::setresuid(uid)?;
                    }
                }
                syscall::exec_with_path(&spec.args[0], &spec.args, &env_vec)
            };

            if entered_pid {
                match syscall::fork() {
                    Ok(0) => {
                        if let Err(err) = run_target() {
                            eprintln!("[kestrel-exec] exec failed: {err}");
                            std::process::exit(127);
                        }
                        std::process::exit(127);
                    }
                    Ok(gc_pid) => {
                        let code = match syscall::waitpid(gc_pid as u32, 0) {
                            Ok((_, status)) => syscall::decode_wait_status(status),
                            Err(_) => 1,
                        };
                        std::process::exit(code);
                    }
                    Err(err) => {
                        eprintln!("[kestrel-exec] grandchild fork failed: {err}");
                        std::process::exit(126);
                    }
                }
            } else {
                if let Err(err) = run_target() {
                    eprintln!("[kestrel-exec] exec failed: {err}");
                    std::process::exit(127);
                }
                std::process::exit(127);
            }
        }

        syscall::close_fd(out_w);
        syscall::close_fd(err_w);
        if let Some(ref cg) = state.cgroup_path {
            let _ = self.cgroup_manager.add_pid_at(cg, child_pid as u32);
        }

        let mut stdout = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match syscall::read_fd(out_r, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => stdout.extend_from_slice(&buf[..n]),
            }
        }
        syscall::close_fd(out_r);

        let mut stderr = Vec::new();
        loop {
            match syscall::read_fd(err_r, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => stderr.extend_from_slice(&buf[..n]),
            }
        }
        syscall::close_fd(err_r);

        let exit_code = match syscall::waitpid(child_pid as u32, 0) {
            Ok((_, status)) => syscall::decode_wait_status(status),
            Err(_) => -1,
        };

        Ok(ExecOutput {
            stdout,
            stderr,
            exit_code,
        })
    }
}

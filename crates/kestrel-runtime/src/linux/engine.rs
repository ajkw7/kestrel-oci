use chrono::{DateTime, Utc};
use kestrel_cgroups::{
    allows_all_devices, default_device_rules, device_program, CgroupManager, CgroupStats,
    ResourceLimits,
};
use kestrel_overlayfs::{LinuxOverlayBackend, OverlayLayout, OverlayManager};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::io::{AsRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::linux::child::{Create, Exec, ExecEnds, InitEnds, MonitorEnds, MonitorRequest};
use crate::linux::helper::{Descriptors, Fd, Program, Request};
use crate::linux::overlay_mounts::OverlayMounts;
use crate::linux::security::{ContainerSecurity, ProcessSecurity};
use crate::linux::stream::Stream;
use crate::linux::{namespaces, pause, pinned_ns, rootfs, syscall};
use crate::log_files::{self, skip_hole};
use crate::spec::{ContainerCreateConfig, ContainerStdio, NamespaceType, OciSpec};
use crate::state::{ContainerStatus, OciState, StateStore};
use crate::{
    pause_container, write_pid_file, AttachHandle, ContainerRuntime, CreateFromBundleOpts,
    ExecAttachOpts, ExecOutput, ExecSpec, RuntimeError, StreamingExecHandle,
};

/// Exit code reported when the real one is not known, as in containerd.
const UNKNOWN_EXIT_CODE: i32 = 255;

/// Longest message from init about its setup. Pipes do not split writes of up to this size.
pub(super) const MAX_REPORT: usize = 4096;

/// Maximum buffered output captured per stream by `exec_in_container`.
const FREEZE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// How long to keep draining pipes after the exec process exits (in case a background child
/// still holds stdout/stderr open).
const POST_EXIT_DRAIN: Duration = Duration::from_millis(50);

/// The byte that comes with what the monitor hands out: whether that is a terminal, and whether
/// the container reads it.
pub(super) const ATTACH_TERMINAL: u8 = 1;
pub(super) const ATTACH_STDIN: u8 = 2;

/// How long the monitor may take to answer a client.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll slice used while waiting for exec output / exit when no shorter timeout applies.
const EXEC_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How long to wait for a container to disappear after SIGKILL.
const KILL_WAIT: Duration = Duration::from_secs(10);

/// Real Linux container runtime using namespaces (`unshare` + `setns`), cgroups v2,
/// OverlayFS, `pivot_root`, and split `create`/`start` lifecycle via `start.sock`.
#[derive(Debug, Clone)]
pub struct LinuxContainerRuntime {
    state_store: StateStore,
    cgroup_manager: CgroupManager,
    overlay_manager: OverlayManager<LinuxOverlayBackend>,
    helper: Arc<Program>,
    log_limit: Option<u64>,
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
            helper: Arc::default(),
            log_limit: None,
        })
    }

    /// Keep only about the last `bytes` of stdout and of stderr of each new container, and lose what
    /// came before. Containers of pods are left out, whose output goes to kubelet's log. Fails if the
    /// file system cannot free the start of a file.
    pub fn with_log_limit(self, bytes: u64) -> Result<Self, RuntimeError> {
        if bytes == 0 {
            return Err(RuntimeError::InvalidConfig(
                "the limit for logs must be greater than 0".to_string(),
            ));
        }
        let root = self.state_store.root();
        log_files::check_support(root).map_err(|source| RuntimeError::Io {
            path: format!(
                "{} (a limit for logs needs a file system with holes)",
                root.display()
            ),
            source,
        })?;
        Ok(Self {
            log_limit: Some(bytes),
            ..self
        })
    }

    /// Use `program` to start containers and commands instead of the running one. It has to call
    /// `run_helper_if_asked`, and be of the same version.
    #[must_use]
    pub fn with_helper(self, program: impl Into<PathBuf>) -> Self {
        Self {
            helper: Arc::new(Program::at(program.into())),
            ..self
        }
    }

    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    /// The image layers of all containers, whatever their status. Those of containers from before
    /// layers were recorded are looked up among the mounts. Fails if that does not settle it.
    pub fn lower_dirs_in_use(&self) -> Result<Vec<PathBuf>, RuntimeError> {
        let mut mounts = None;
        self.state_store.lower_dirs_in_use_or(|overlay| {
            mounts
                .get_or_insert_with(OverlayMounts::find)
                .lower_dirs_of(overlay)
        })
    }

    pub fn cgroup_manager(&self) -> &CgroupManager {
        &self.cgroup_manager
    }

    /// The standard streams of a container: what the monitor holds of them, and what init gets.
    fn open_streams(
        &self,
        id: &str,
        stdio: ContainerStdio,
        log_limit: Option<u64>,
        fds: &mut Descriptors,
    ) -> Result<(MonitorEnds, InitEnds), RuntimeError> {
        let open_log = |path: PathBuf| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|source| RuntimeError::Io {
                    path: path.display().to_string(),
                    source,
                })
        };
        let logs = [
            fds.add(open_log(self.state_store.stdout_log_path(id)?)?),
            fds.add(open_log(self.state_store.stderr_log_path(id)?)?),
        ];
        let listener = if stdio.stdin || stdio.terminal {
            let path = self.state_store.attach_socket_path(id)?;
            let _ = fs::remove_file(&path);
            // The client may be gone by the time that the monitor accepts it.
            let listener = UnixListener::bind(&path)
                .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))
                .map_err(|source| RuntimeError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
            Some(fds.add(listener))
        } else {
            None
        };
        let mut monitor = MonitorEnds {
            stdio,
            output: None,
            logs,
            log_limit,
            console: None,
            input: None,
            listener,
        };
        if stdio.terminal {
            let (ours, theirs) = UnixStream::pair().map_err(|source| RuntimeError::Io {
                path: "socket pair".to_string(),
                source,
            })?;
            monitor.console = Some(fds.add(ours));
            return Ok((
                monitor,
                InitEnds {
                    console: Some(fds.add(theirs)),
                    ..InitEnds::default()
                },
            ));
        }
        let stdin = if stdio.stdin {
            let (read, write) = syscall::owned_pipe()?;
            monitor.input = Some(fds.add(write));
            read
        } else {
            open_dev_null()?
        };
        let (out_read, out_write) = syscall::owned_pipe()?;
        let (err_read, err_write) = syscall::owned_pipe()?;
        monitor.output = Some([fds.add(out_read), fds.add(err_read)]);
        let output = Some([fds.add(out_write), fds.add(err_write)]);
        Ok((
            monitor,
            InitEnds {
                stdin: Some(fds.add(stdin)),
                output,
                console: None,
            },
        ))
    }

    /// Open existing namespaces here, where a failure can be reported, so that the helper only calls
    /// `setns`.
    fn preopen_existing_namespaces(
        namespaces: &[crate::spec::LinuxNamespace],
        fds: &mut Descriptors,
    ) -> Result<Vec<(Fd, libc::c_int)>, RuntimeError> {
        let mut ordered: Vec<&crate::spec::LinuxNamespace> = namespaces
            .iter()
            .filter(|ns| !ns.path.as_deref().unwrap_or("").is_empty())
            .collect();
        ordered.sort_by_key(|ns| match ns.ns_type {
            NamespaceType::User => 0,
            NamespaceType::Mount => 1,
            NamespaceType::Ipc => 2,
            NamespaceType::Uts => 3,
            NamespaceType::Network => 4,
            NamespaceType::Cgroup => 5,
            NamespaceType::Pid => 6,
        });
        let mut opened = Vec::with_capacity(ordered.len());
        for ns in ordered {
            let Some(ref path_str) = ns.path else {
                continue;
            };
            if path_str.is_empty() {
                continue;
            }
            let file = fs::File::open(path_str).map_err(|err| {
                RuntimeError::InvalidState(format!("cannot open the namespace '{path_str}': {err}"))
            })?;
            opened.push((fds.add(file), namespaces::namespace_clone_flag(ns.ns_type)));
        }
        Ok(opened)
    }

    /// Pre-open container stdout/stderr log files for the non-monitored redirect fallback.
    fn preopen_log_files(&self, id: &str, fds: &mut Descriptors) -> Option<[Fd; 2]> {
        let out_path = self.state_store.stdout_log_path(id).ok()?;
        let err_path = self.state_store.stderr_log_path(id).ok()?;
        let out_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(out_path)
            .ok()?;
        let err_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(err_path)
            .ok()?;
        Some([fds.add(out_file), fds.add(err_file)])
    }

    fn create_from_image(
        &self,
        cfg: ContainerCreateConfig,
        split_start: bool,
    ) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&cfg.id)?;
        let _lock = self.state_store.lock_creation(&cfg.id)?;
        let container_dir = self.state_store.container_dir(&cfg.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(cfg.id));
        }

        let shared_pid = cfg
            .pid_namespace_of
            .as_deref()
            .map(|other| self.running_init(other))
            .transpose()?;
        let id = cfg.id.clone();
        let overlay_base = container_dir.join("overlay");
        self.mount_and_spawn(
            cfg,
            container_dir,
            overlay_base.clone(),
            shared_pid,
            split_start,
        )
        .inspect_err(|_| self.discard_container(&id, overlay_base))
    }

    /// Remove what a failed creation left, and which would keep the image's layers in use.
    fn discard_container(&self, id: &str, overlay_base: PathBuf) {
        let layout = OverlayLayout::new(overlay_base, Vec::new());
        let discarded = self
            .overlay_manager
            .unmount_and_cleanup(&layout)
            .map_err(RuntimeError::from)
            .and_then(|()| self.state_store.delete(id));
        if let Err(err) = discarded {
            tracing::warn!(container = %id, "cannot remove what is left of the failed container: {err}");
        }
    }

    fn mount_and_spawn(
        &self,
        cfg: ContainerCreateConfig,
        container_dir: PathBuf,
        overlay_base: PathBuf,
        shared_pid: Option<(u32, Option<u64>)>,
        split_start: bool,
    ) -> Result<OciState, RuntimeError> {
        self.state_store
            .save_lower_dirs(&cfg.id, &cfg.image.lower_dirs)?;
        let layout = self
            .overlay_manager
            .prepare_and_mount(overlay_base, cfg.image.lower_dirs.clone())?;

        let mut spec = OciSpec::from_image_and_config(&cfg, layout.merged_dir.clone())?;
        if let Some((pid, _)) = shared_pid {
            spec.join_pid_namespace(pid);
        }
        if spec.process.args.is_empty() {
            return Err(RuntimeError::EmptyCommand);
        }
        let security = ContainerSecurity::prepare(&spec)?;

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

        let cgroup_dir = self.cgroup_dir(&cfg.id, &cfg.annotations)?;
        self.cgroup_manager
            .create_at(&cgroup_dir, &cfg.resources)
            .map_err(RuntimeError::from)
            .and_then(|_| {
                self.spawn_container(
                    cfg.id,
                    container_dir,
                    spec,
                    security,
                    shared_pid,
                    cfg.image.reference,
                    cfg.image.manifest_digest,
                    cgroup_dir.clone(),
                    Some(layout.merged_dir),
                    false,
                    split_start,
                    Some(cfg.stdio),
                    None,
                    None,
                )
            })
            .inspect_err(|_| {
                let _ = self.cgroup_manager.destroy_at(&cgroup_dir);
            })
    }

    fn spawn_from_bundle(
        &self,
        opts: CreateFromBundleOpts,
        spec: OciSpec,
        security: ContainerSecurity,
        container_dir: &Path,
        cgroup_target: &Path,
    ) -> Result<OciState, RuntimeError> {
        fs::create_dir_all(container_dir).map_err(|source| RuntimeError::Io {
            path: container_dir.display().to_string(),
            source,
        })?;
        let cgroup_dir = self
            .cgroup_manager
            .create_at(cgroup_target, &spec.linux.resources)?;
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
            security,
            None,
            image_ref,
            String::new(),
            cgroup_dir,
            merged,
            true,
            true,
            (!opts.inherit_stdio).then(ContainerStdio::default),
            opts.pid_file,
            opts.console_socket,
        )
    }

    /// Delete a container whose creation lock the caller has.
    fn delete_locked(&self, id: &str, force: bool) -> Result<(), RuntimeError> {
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
        // Also the init process of a container that was never started.
        kill_leftovers(&state);

        if let Some(ref cg) = state.cgroup_path {
            let _ = self.cgroup_manager.destroy_at(cg);
        } else {
            let _ = self.cgroup_manager.destroy(id);
        }
        if !state.external_rootfs {
            let overlay_base = state.bundle.join("overlay");
            let layout = OverlayLayout::new(overlay_base, Vec::new());
            // Deleting the rest would go through the mount.
            self.overlay_manager.unmount_and_cleanup(&layout)?;
        }
        if let Ok(sock) = self.state_store.start_socket_path(id) {
            let _ = fs::remove_file(sock);
        }
        self.state_store.delete(id)?;
        Ok(())
    }

    /// Where the cgroup of a container belongs, which for a pod's is below that of the pod.
    fn cgroup_dir(
        &self,
        id: &str,
        annotations: &BTreeMap<String, String>,
    ) -> Result<PathBuf, RuntimeError> {
        let parent = annotations
            .get("io.kubernetes.cri.cgroup-parent")
            .map_or("", String::as_str);
        Ok(self.cgroup_manager.container_path_in(parent, id)?)
    }

    /// Without `stdio`, the container has the caller's own streams.
    #[allow(clippy::too_many_arguments)]
    fn spawn_container(
        &self,
        id: String,
        bundle: PathBuf,
        spec: OciSpec,
        security: ContainerSecurity,
        shared_pid: Option<(u32, Option<u64>)>,
        image_ref: String,
        image_digest: String,
        cgroup_dir: PathBuf,
        overlay_merged: Option<PathBuf>,
        external_rootfs: bool,
        split_start: bool,
        stdio: Option<ContainerStdio>,
        pid_file: Option<PathBuf>,
        console_socket: Option<PathBuf>,
    ) -> Result<OciState, RuntimeError> {
        let mut fds = Descriptors::default();
        let start_listener = if split_start {
            let sock_path = self.state_store.start_socket_path(&id)?;
            if sock_path.exists() {
                let _ = fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path).map_err(|source| RuntimeError::Io {
                path: sock_path.display().to_string(),
                source,
            })?;
            Some(fds.add(listener))
        } else {
            None
        };

        let unshare_mask = namespaces::unshare_flags(&spec.linux.namespaces);
        let owns_pid_ns = (unshare_mask & libc::CLONE_NEWPID) != 0;
        let new_pid_ns = owns_pid_ns
            || spec.linux.namespaces.iter().any(|n| {
                n.ns_type == NamespaceType::Pid && !n.path.as_deref().unwrap_or("").is_empty()
            });

        // A bundle's container belongs to whoever called us (containerd's shim), which reaps it
        // and learns its exit code. For our own containers a monitor process stays behind as the
        // parent and records the code, also while the daemon is not running.
        let exit_code = if external_rootfs {
            None
        } else {
            let path = self.state_store.exit_code_path(&id)?;
            let file = fs::File::create(&path).map_err(|source| RuntimeError::Io {
                path: path.display().to_string(),
                source,
            })?;
            Some(fds.add(file))
        };

        // Only the first process of a PID namespace takes the others with it. For any other
        // container, the monitor kills what is left. It needs a descriptor for that: when init
        // calls `pivot_root`, the monitor's root moves as well, and paths lead into the container.
        let cgroup_to_kill = if owns_pid_ns || exit_code.is_none() {
            None
        } else {
            Some(fds.add(open_cgroup(&cgroup_dir)?))
        };

        let enter = Self::preopen_existing_namespaces(&spec.linux.namespaces, &mut fds)?;
        let (monitor_streams, streams) = match stdio {
            Some(stdio) if exit_code.is_some() => {
                // `kestreld` copies a pod's output, and frees what it has copied.
                let is_pods = spec
                    .annotations
                    .contains_key("io.kubernetes.cri.sandbox-id");
                let limit = self.log_limit.filter(|_| !is_pods);
                let (monitor, init) = self.open_streams(&id, stdio, limit, &mut fds)?;
                (Some(monitor), init)
            }
            Some(_) if !spec.process.terminal => {
                let output = self.preopen_log_files(&id, &mut fds);
                (
                    None,
                    InitEnds {
                        output,
                        ..InitEnds::default()
                    },
                )
            }
            _ => (None, InitEnds::default()),
        };

        let (p2c_r, p2c_w) = syscall::owned_pipe()?;
        let (c2p_r, c2p_w) = syscall::owned_pipe()?;
        // With a separate start, the caller learns whether the container could be set up.
        let (report_r, report_w) = split_start.then(syscall::owned_pipe).transpose()?.unzip();

        let has_monitor = exit_code.is_some();
        let request = Request::Create(Box::new(Create {
            spec: spec.clone(),
            security,
            // Whoever mounted another one has decided this.
            nosuid_is_ours: !external_rootfs,
            enter,
            unshare: unshare_mask,
            new_process: new_pid_ns,
            pid: fds.add(c2p_w),
            release: fds.add(p2c_r),
            report: report_w.map(|report| fds.add(report)),
            start_listener,
            console_socket,
            streams,
            monitor: exit_code.map(|exit_code| MonitorRequest {
                exit_code,
                cgroup: cgroup_to_kill,
                streams: monitor_streams,
            }),
        }));
        let pid = self.helper.start(&id, &request, fds)?;

        let mut pid_buf = [0u8; 4];
        let received = syscall::read_fd(c2p_r.as_raw_fd(), &mut pid_buf);
        drop(c2p_r);
        if !matches!(received, Ok(4)) {
            // PID 0 would mean this process and its whole group in the calls below.
            drop(p2c_w);
            let _ = syscall::waitpid(pid, 0);
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' could not enter its namespaces"
            )));
        }
        if new_pid_ns || has_monitor {
            // Reap the intermediate process, which ends with the container if it is the monitor.
            let _ = thread::Builder::new()
                .name("kestrel-reaper".to_string())
                .spawn(move || syscall::waitpid(pid, 0));
        }
        let container_pid = u32::from_le_bytes(pid_buf);

        let start_time = syscall::process_start_time(container_pid);
        let container_id = id.clone();
        let register = || -> Result<OciState, RuntimeError> {
            // It has entered its namespaces by now. If this is still the process whose PID
            // namespace it was to share, it was so then, too.
            if shared_pid.is_some_and(|(pid, started)| !syscall::is_same_process(pid, started)) {
                return Err(RuntimeError::InvalidState(
                    "the container whose PID namespace is to be shared has exited".to_string(),
                ));
            }
            if start_time.is_none() {
                return Err(RuntimeError::InvalidState(format!(
                    "init of container '{id}' exited early"
                )));
            }
            if !spec.linux.uid_mappings.is_empty() || !spec.linux.gid_mappings.is_empty() {
                namespaces::write_user_namespace_maps(
                    container_pid,
                    &spec.linux.uid_mappings,
                    &spec.linux.gid_mappings,
                )?;
            }

            restrict_devices(&id, &cgroup_dir, &spec)?;
            self.cgroup_manager.add_pid_at(&cgroup_dir, container_pid)?;
            set_oom_score_adj(container_pid, spec.process.oom_score_adj)?;

            if let Some(ref pf) = pid_file {
                write_pid_file(pf, container_pid)?;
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
            state.pid_start_time = start_time;
            state.cgroup_path = Some(cgroup_dir);
            state.overlay_merged = overlay_merged;
            state.external_rootfs = external_rootfs;
            // Commands in it get the same, see `start_exec`.
            state.allow_privilege_escalation = external_rootfs && !spec.process.no_new_privileges;
            state.sandbox_id = sandbox_id;
            self.state_store.save(&state)?;

            // Release child to finish rootfs setup (and block on start.sock if split_start).
            syscall::write_fd(p2c_w.as_raw_fd(), &[1u8])?;
            Ok(state)
        };
        let registered = register();
        drop(p2c_w);
        if registered.is_err() {
            // Init exits when the pipe closes, but do not count on that.
            if start_time.is_some() && syscall::is_same_process(container_pid, start_time) {
                let _ = syscall::kill(container_pid, libc::SIGKILL);
                // Its cgroup cannot be removed before it is gone.
                let deadline = Instant::now() + KILL_WAIT;
                while !syscall::has_ended(container_pid) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            if container_pid == pid {
                let _ = syscall::waitpid(container_pid, 0);
            }
        }
        let Some(report) = report_r else {
            return registered;
        };
        let problem = registered
            .is_ok()
            .then(|| read_init_report(report.as_raw_fd(), container_pid, start_time))
            .flatten();
        drop(report);
        if let Some(problem) = problem {
            if container_pid == pid {
                let _ = syscall::kill(container_pid, libc::SIGKILL);
                let _ = syscall::waitpid(container_pid, 0);
            }
            if let Some(ref file) = pid_file {
                let _ = fs::remove_file(file);
            }
            let _ = self.delete_locked(&container_id, true);
            return Err(RuntimeError::InvalidState(format!(
                "cannot set up container '{container_id}': {problem}"
            )));
        }
        registered
    }

    /// The first process of a running container and when it started.
    fn running_init(&self, id: &str) -> Result<(u32, Option<u64>), RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        match state.pid {
            Some(pid) if state.status == ContainerStatus::Running => {
                Ok((pid, state.pid_start_time))
            }
            _ => Err(RuntimeError::InvalidState(format!(
                "container '{id}' is not running"
            ))),
        }
    }

    /// Freeze or thaw a container, and wait until it is so.
    fn set_frozen(&self, id: &str, frozen: bool) -> Result<(), RuntimeError> {
        let _ = self.running_init(id)?;
        let dir = match self.state_store.get(id)?.cgroup_path {
            Some(p) => p,
            None => self.cgroup_manager.container_path(id)?,
        };
        let path = dir.join("cgroup.freeze");
        fs::write(&path, if frozen { "1" } else { "0" }).map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let wanted = if frozen { "frozen 1" } else { "frozen 0" };
        let deadline = Instant::now() + FREEZE_TIMEOUT;
        // A kernel that does not say is believed.
        while fs::read_to_string(dir.join("cgroup.events"))
            .is_ok_and(|events| events.contains("frozen ") && !events.lines().any(|l| l == wanted))
        {
            if Instant::now() >= deadline {
                if frozen {
                    let _ = fs::write(&path, "0");
                }
                return Err(RuntimeError::InvalidState(format!(
                    "container '{id}' did not reach the state '{wanted}' in time"
                )));
            }
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    fn refresh_state(&self, state: &mut OciState) {
        if matches!(
            state.status,
            ContainerStatus::Running | ContainerStatus::Created
        ) {
            if let Some(pid) = state.pid {
                if !syscall::is_same_process(pid, state.pid_start_time) {
                    self.mark_stopped(state);
                    let _ = self.state_store.save(state);
                }
            }
        }
    }

    fn mark_stopped(&self, state: &mut OciState) {
        state.exit_code = self.recorded_exit_code(state);
        state.status = ContainerStatus::Stopped;
        state.pid = None;
        state.pid_start_time = None;
        let finished_at = self.recorded_exit_time(state).unwrap_or_else(Utc::now);
        state.finished_at = Some(finished_at.to_rfc3339());
    }

    /// When the monitor recorded the exit code, which may be long before anyone asked.
    fn recorded_exit_time(&self, state: &OciState) -> Option<DateTime<Utc>> {
        if state.external_rootfs {
            return None;
        }
        let recorded = fs::metadata(self.state_store.exit_code_path(&state.id).ok()?).ok()?;
        // The file is created empty, before the container starts.
        (recorded.len() > 0).then(|| recorded.modified().ok().map(DateTime::from))?
    }

    /// The exit code left by the monitor. `None` for bundle containers, which have no monitor.
    fn recorded_exit_code(&self, state: &OciState) -> Option<i32> {
        if state.external_rootfs {
            return None;
        }
        let recorded = self
            .state_store
            .exit_code_path(&state.id)
            .ok()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|code| code.trim().parse().ok());
        Some(recorded.unwrap_or(UNKNOWN_EXIT_CODE))
    }
}

/// Wait until init has set up its container. Returns what went wrong, if anything did.
fn read_init_report(report: libc::c_int, init_pid: u32, start_time: Option<u64>) -> Option<String> {
    loop {
        // Asked before looking at the pipe, so that nothing written before the end is missed.
        let ended = !syscall::is_same_process(init_pid, start_time) || syscall::has_ended(init_pid);
        // Not simply until the pipe ends, in case another process holds a copy of its other end.
        let timeout = Duration::from_millis(if ended { 0 } else { 50 });
        match syscall::poll_readable([report, -1], Some(timeout)) {
            Ok([true, _]) => {
                let mut message = [0u8; MAX_REPORT];
                return match syscall::read_fd(report, &mut message) {
                    Ok(n @ 1..) if message[0] == 0 && n == 1 => None,
                    Ok(n @ 1..) => Some(String::from_utf8_lossy(&message[1..n]).into_owned()),
                    _ => Some("its init process ended early".to_string()),
                };
            }
            Ok(_) if ended => return Some("its init process ended early".to_string()),
            Ok(_) => {}
            Err(err) => return Some(err.to_string()),
        }
    }
}

/// Read a log file as UTF-8, replacing invalid byte sequences instead of failing.
fn read_log_lossy(path: &Path) -> Result<String, RuntimeError> {
    if !path.exists() {
        return Ok(String::new());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|mut file| {
            let start = skip_hole(&file, 0);
            file.seek(SeekFrom::Start(start))?;
            file.read_to_end(&mut bytes)
        })
        .map_err(|source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        })?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Append `chunk` into `dst` without exceeding `max_bytes`.
/// Whether all of `chunk` fitted.
fn append_bounded(dst: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) -> bool {
    let take = max_bytes.saturating_sub(dst.len()).min(chunk.len());
    dst.extend_from_slice(&chunk[..take]);
    take == chunk.len()
}

/// Read a command's output (capped per stream) until both pipes end or `child` exits plus a
/// short drain window, preventing background grandchildren from hanging forever. After `timeout`,
/// kill the process group that `child` leads. Closes both descriptors.
fn collect_exec_output(
    child: u32,
    out_r: libc::c_int,
    err_r: libc::c_int,
    timeout: Option<Duration>,
) -> Result<ExecOutput, RuntimeError> {
    let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
    let time_left = || deadline.map(|d| d.saturating_duration_since(Instant::now()));
    let mut fds = [out_r, err_r];
    let mut output = [Vec::new(), Vec::new()];
    let mut buf = [0u8; 4096];
    let mut waited_status: Option<libc::c_int> = None;
    let mut drain_deadline: Option<Instant> = None;
    let mut is_cut = false;

    while fds != [-1, -1] {
        if waited_status.is_none() {
            if let Ok((done, status)) = syscall::waitpid(child, libc::WNOHANG) {
                if done != 0 {
                    waited_status = Some(status);
                    drain_deadline = Instant::now().checked_add(POST_EXIT_DRAIN);
                }
            }
        }
        let poll_timeout = match (drain_deadline, time_left()) {
            (Some(d), _) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                Some(left)
            }
            (None, Some(Duration::ZERO)) => break,
            (None, Some(left)) => Some(left.min(EXEC_POLL_INTERVAL)),
            (None, None) => Some(EXEC_POLL_INTERVAL),
        };
        // If polling is impossible, reading in turn still works for most commands.
        let ready = syscall::poll_readable(fds, poll_timeout).unwrap_or([true; 2]);
        for i in 0..fds.len() {
            if !ready[i] || fds[i] < 0 {
                continue;
            }
            match syscall::read_fd(fds[i], &mut buf) {
                Ok(0) | Err(_) => {
                    syscall::close_fd(fds[i]);
                    fds[i] = -1;
                }
                Ok(n) => {
                    is_cut |= !append_bounded(&mut output[i], &buf[..n], MAX_EXEC_OUTPUT_BYTES)
                }
            }
        }
    }
    for fd in fds.into_iter().filter(|fd| *fd >= 0) {
        syscall::close_fd(fd);
    }
    if is_cut {
        tracing::warn!("the command's output was cut off after {MAX_EXEC_OUTPUT_BYTES} bytes");
    }

    let exit_code = if let Some(status) = waited_status {
        syscall::decode_wait_status(status)
    } else {
        let options = if deadline.is_some() { libc::WNOHANG } else { 0 };
        let mut waited = syscall::waitpid(child, options);
        while matches!(waited, Ok((0, _))) && time_left() != Some(Duration::ZERO) {
            thread::sleep(Duration::from_millis(10));
            waited = syscall::waitpid(child, options);
        }
        if let (Ok((0, _)), Some(timeout)) = (&waited, timeout) {
            let _ = syscall::kill_process_group(child);
            let _ = syscall::waitpid(child, 0);
            return Err(RuntimeError::ExecTimeout(timeout));
        }
        waited.map_or(-1, |(_, status)| syscall::decode_wait_status(status))
    };
    let [stdout, stderr] = output;
    Ok(ExecOutput {
        stdout,
        stderr,
        exit_code,
    })
}

/// Set how likely the kernel is to choose process `pid` and what it starts when memory runs out.
fn set_oom_score_adj(pid: u32, adjustment: Option<i32>) -> Result<(), RuntimeError> {
    let Some(adjustment) = adjustment else {
        return Ok(());
    };
    let path = format!("/proc/{pid}/oom_score_adj");
    match fs::write(&path, adjustment.to_string()) {
        // Only the real root can lower it.
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && !namespaces::in_initial_user_namespace() =>
        {
            tracing::warn!("cannot set an OOM score adjustment of {adjustment} without being root");
            Ok(())
        }
        result => result.map_err(|source| RuntimeError::Io { path, source }),
    }
}

fn open_dev_null() -> Result<OwnedFd, RuntimeError> {
    fs::File::open("/dev/null")
        .map(OwnedFd::from)
        .map_err(|source| RuntimeError::Io {
            path: "/dev/null".to_string(),
            source,
        })
}

/// Limit the processes in a new cgroup to the devices that `rules` allow, and those that every
/// container needs.
///
/// Fails if that is not possible, as in runc, unless nothing is lost without the filter.
fn restrict_devices(id: &str, cgroup_dir: &Path, spec: &OciSpec) -> Result<(), RuntimeError> {
    // Only the real root can load such programs, and nobody else can create device nodes.
    if !namespaces::in_initial_user_namespace() {
        return Ok(());
    }
    let mut rules = spec.linux.device_rules.clone();
    rules.extend(default_device_rules());
    let attached = open_cgroup(cgroup_dir)
        .and_then(|cgroup| syscall::attach_device_program(&cgroup, &device_program(&rules)));
    let Err(err) = attached else {
        return Ok(());
    };
    // In a user namespace that a user has made, there is only what that user may open anyway.
    let is_users_own = !spec.linux.uid_mappings.is_empty() && syscall::effective_uid() != 0;
    if is_users_own || allows_all_devices(&spec.linux.device_rules) {
        tracing::warn!(container = %id, "running without a device filter: {err}");
        return Ok(());
    }
    Err(RuntimeError::InvalidState(format!(
        "cannot restrict the devices of container '{id}', which needs cgroup v2 and a kernel with \
         CONFIG_CGROUP_BPF: {err}"
    )))
}

pub(super) fn open_cgroup(dir: &Path) -> Result<OwnedFd, RuntimeError> {
    fs::File::open(dir)
        .map(OwnedFd::from)
        .map_err(|source| RuntimeError::Io {
            path: dir.display().to_string(),
            source,
        })
}

/// The processes in a cgroup, as PIDs of the caller's namespace.
fn cgroup_pids(cgroup: &OwnedFd) -> Result<Vec<u32>, RuntimeError> {
    let mut pids = String::new();
    syscall::open_at(cgroup, c"cgroup.procs", libc::O_RDONLY)?
        .read_to_string(&mut pids)
        .map_err(|source| RuntimeError::Io {
            path: "cgroup.procs".to_string(),
            source,
        })?;
    // 0 stands for processes outside the caller's namespace, and to `kill` for its own group.
    Ok(pids
        .lines()
        .filter_map(|pid| pid.trim().parse().ok())
        .filter(|pid| *pid != 0)
        .collect())
}

/// Send SIGKILL to every process in a cgroup.
pub(super) fn kill_cgroup(cgroup: &OwnedFd) -> Result<(), RuntimeError> {
    if let Ok(mut file) = syscall::open_write_at(cgroup, c"cgroup.kill") {
        if file.write_all(b"1").is_ok() {
            return Ok(());
        }
    }
    // Linux before 5.14. Processes may start others while being killed, so look again.
    let mut killed = Vec::new();
    loop {
        let new: Vec<u32> = cgroup_pids(cgroup)?
            .into_iter()
            .filter(|pid| !killed.contains(pid))
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        for pid in new {
            let _ = syscall::kill(pid, libc::SIGKILL);
            killed.push(pid);
        }
    }
}

/// Kill what a container without a running init process left behind, and wait until it is gone.
fn kill_leftovers(state: &OciState) {
    let Some(ref dir) = state.cgroup_path else {
        return;
    };
    let Ok(cgroup) = open_cgroup(dir) else {
        return;
    };
    let running =
        || cgroup_pids(&cgroup).is_ok_and(|pids| pids.iter().any(|pid| !syscall::has_ended(*pid)));
    if !running() {
        return;
    }
    if let Err(err) = kill_cgroup(&cgroup) {
        tracing::warn!(container = %state.id, "cannot kill the container's processes: {err}");
        return;
    }
    let deadline = Instant::now() + KILL_WAIT;
    while running() {
        if Instant::now() > deadline {
            tracing::warn!(container = %state.id, "some of the container's processes do not end");
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

impl ContainerRuntime for LinuxContainerRuntime {
    fn create_container(&self, cfg: ContainerCreateConfig) -> Result<OciState, RuntimeError> {
        self.create_from_image(cfg, true)
    }

    fn create_from_bundle(&self, opts: CreateFromBundleOpts) -> Result<OciState, RuntimeError> {
        StateStore::validate_id(&opts.id)?;
        let _lock = self.state_store.lock_creation(&opts.id)?;
        let container_dir = self.state_store.container_dir(&opts.id)?;
        if container_dir.join("state.json").exists() {
            return Err(RuntimeError::AlreadyExists(opts.id));
        }

        let spec = OciSpec::load_from_bundle_with(&opts.bundle, opts.allow_privilege_escalation)?;
        if spec
            .ignored_settings
            .iter()
            .any(|name| name == "process.capabilities.ambient")
        {
            tracing::warn!(container = %opts.id, "ambient capabilities are not supported and are left out");
        }
        if spec.process.args.is_empty() {
            return Err(RuntimeError::EmptyCommand);
        }
        let security = ContainerSecurity::prepare(&spec)?;

        let cgroup_target = self.cgroup_manager.resolve_oci_cgroup_path(
            spec.linux.cgroups_path.as_deref().unwrap_or(""),
            opts.systemd_cgroup,
            &opts.id,
        )?;
        let had_cgroup = cgroup_target.exists();
        let id = opts.id.clone();
        self.spawn_from_bundle(opts, spec, security, &container_dir, &cgroup_target).inspect_err(|_| {
            // Someone else's stays, whatever is in it.
            if !had_cgroup {
                let _ = self.cgroup_manager.destroy_at(&cgroup_target);
            }
            if let Err(err) = self.state_store.delete(&id) {
                tracing::warn!(container = %id, "cannot remove what is left of the failed container: {err}");
            }
        })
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
            let mut stream =
                UnixStream::connect(&sock_path).map_err(|source| RuntimeError::Io {
                    path: sock_path.display().to_string(),
                    source,
                })?;
            stream
                .write_all(&[1u8])
                .map_err(|source| RuntimeError::Io {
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
        self.create_from_image(cfg, false)
    }

    fn stop_container(&self, id: &str, timeout_secs: u64) -> Result<OciState, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        if state.status == ContainerStatus::Stopped {
            kill_leftovers(&state);
            return Ok(state);
        }

        if let Some(pid) = state.pid {
            let start_time = state.pid_start_time;
            let wait_until_gone = |timeout| {
                let deadline = Instant::now() + timeout;
                while syscall::is_same_process(pid, start_time) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(50));
                }
                !syscall::is_same_process(pid, start_time)
            };
            let _ = syscall::kill(pid, libc::SIGTERM);
            if !wait_until_gone(Duration::from_secs(timeout_secs)) {
                let _ = syscall::kill(pid, libc::SIGKILL);
                if let Some(ref cg) = state.cgroup_path {
                    let _ = self.cgroup_manager.kill_all_at(cg);
                } else {
                    let _ = self.cgroup_manager.kill_all(id);
                }
                wait_until_gone(KILL_WAIT);
            }
        }
        kill_leftovers(&state);

        self.mark_stopped(&mut state);
        self.state_store.save(&state)?;
        Ok(state)
    }

    fn kill_container(&self, id: &str, signal: i32, all: bool) -> Result<(), RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        // Processes may outlive the first one if it shares its PID namespace. containerd then kills
        // them with `all`.
        let mut pids = match state.cgroup_path {
            Some(ref cg) if all => self.cgroup_manager.read_pids_at(cg)?,
            _ => Vec::new(),
        };
        pids.retain(|pid| *pid != 0 && !syscall::has_ended(*pid));
        if state.status == ContainerStatus::Stopped && pids.is_empty() {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is already stopped"
            )));
        }

        if all {
            for pid in pids {
                let _ = syscall::kill(pid, signal);
            }
        } else if let Some(pid) = state.pid {
            syscall::kill(pid, signal)?;
        }

        if matches!(
            signal,
            libc::SIGTERM | libc::SIGKILL | libc::SIGINT | libc::SIGQUIT
        ) {
            self.refresh_state(&mut state);
        }
        Ok(())
    }

    fn delete_container(&self, id: &str, force: bool) -> Result<(), RuntimeError> {
        StateStore::validate_id(id)?;
        let _lock = self.state_store.lock_creation(id)?;
        self.delete_locked(id, force)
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
        read_log_lossy(&path)
    }

    fn pause_container(&self, id: &str) -> Result<(), RuntimeError> {
        self.set_frozen(id, true)
    }

    fn resume_container(&self, id: &str) -> Result<(), RuntimeError> {
        self.set_frozen(id, false)
    }

    fn is_paused(&self, id: &str) -> Result<bool, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        if state.status != ContainerStatus::Running {
            return Ok(false);
        }
        let dir = match state.cgroup_path {
            Some(p) => p,
            None => self.cgroup_manager.container_path(id)?,
        };
        Ok(fs::read_to_string(dir.join("cgroup.freeze")).is_ok_and(|value| value.trim() == "1"))
    }

    fn container_pids(&self, id: &str) -> Result<Vec<u32>, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        if state.status != ContainerStatus::Running {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Running",
                state.status
            )));
        }
        let cg_dir = match state.cgroup_path {
            Some(p) => p,
            None => self.cgroup_manager.container_path(id)?,
        };
        let cgroup = open_cgroup(&cg_dir)?;
        cgroup_pids(&cgroup)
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

    fn connect_to_sandbox(&self, sandbox_id: &str, port: u16) -> Result<TcpStream, RuntimeError> {
        // The containers of a pod share a network namespace, except in pods from before that was so.
        // For those, look for the container listening on `port`.
        let mut result = Err(RuntimeError::PortForward(format!(
            "pod '{sandbox_id}' has no running container"
        )));
        for state in self.list_containers(false)? {
            if state.sandbox_id.as_deref() != Some(sandbox_id) {
                continue;
            }
            if let Some(pid) = state.pid {
                result = namespaces::connect_in_network_namespace(pid, port);
                if result.is_ok() {
                    break;
                }
            }
        }
        result
    }

    fn exec_in_container(&self, id: &str, spec: ExecSpec) -> Result<ExecOutput, RuntimeError> {
        let (out_r, out_w) = syscall::owned_pipe()?;
        let (err_r, err_w) = syscall::owned_pipe()?;
        let timeout = spec.timeout;
        let own_group = timeout.is_some();
        let stdio = ExecStdio::Pipes {
            stdin: None,
            stdout: out_w,
            stderr: err_w,
        };
        let child = self.start_exec(id, &spec, stdio, own_group)?;
        collect_exec_output(child, out_r.into_raw_fd(), err_r.into_raw_fd(), timeout)
    }

    fn start_streaming_exec(
        &self,
        id: &str,
        spec: ExecSpec,
    ) -> Result<StreamingExecHandle, RuntimeError> {
        if spec.terminal {
            return self.start_terminal_exec(id, &spec);
        }
        let (in_r, in_w) = syscall::owned_pipe()?;
        let (out_r, out_w) = syscall::owned_pipe()?;
        let (err_r, err_w) = syscall::owned_pipe()?;
        let stdio = ExecStdio::Pipes {
            stdin: Some(in_r),
            stdout: out_w,
            stderr: err_w,
        };
        let child = self.start_exec(id, &spec, stdio, true)?;

        let reaped = Arc::new(AtomicBool::new(false));
        let reaped_for_cancel = Arc::clone(&reaped);
        let cancel = Box::new(move || {
            if !reaped_for_cancel.load(Ordering::Acquire) {
                let _ = syscall::kill_process_group(child);
            }
        });
        let reaped_for_wait = Arc::clone(&reaped);
        let wait = Box::new(move || {
            let res =
                syscall::waitpid(child, 0).map(|(_, status)| syscall::decode_wait_status(status));
            reaped_for_wait.store(true, Ordering::Release);
            res
        });

        Ok(StreamingExecHandle {
            stdin: Some(Box::new(Stream::pipe(in_w))),
            stdout: Some(Box::new(Stream::pipe(out_r))),
            stderr: Some(Box::new(Stream::pipe(err_r))),
            resize: Box::new(|_width, _height| Ok(())),
            wait,
            cancel,
        })
    }

    fn attach_container(&self, id: &str) -> Result<AttachHandle, RuntimeError> {
        self.running_init(id)?;
        let path = self.state_store.attach_socket_path(id)?;
        let failed = |source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        };
        if !path.exists() {
            return Ok(AttachHandle::default());
        }
        let monitor = UnixStream::connect(&path).map_err(failed)?;
        monitor
            .set_read_timeout(Some(ATTACH_TIMEOUT))
            .map_err(failed)?;
        let Some((fd, kind)) = syscall::receive_fd(monitor.as_raw_fd())? else {
            // Another client has ended stdin.
            return Ok(AttachHandle::default());
        };
        let has_stdin = kind & ATTACH_STDIN != 0;
        if kind & ATTACH_TERMINAL == 0 {
            return Ok(AttachHandle {
                stdin: Some(Box::new(Stream::pipe(fd))),
                resize: None,
            });
        }
        let terminal = Stream::terminal(fd);
        let stdin = has_stdin
            .then(|| terminal.try_clone())
            .transpose()
            .map_err(failed)?;
        Ok(AttachHandle {
            stdin: stdin.map(|stdin| Box::new(stdin) as Box<dyn Write + Send>),
            resize: Some(Box::new(move |columns, rows| {
                terminal.resize(columns, rows)
            })),
        })
    }

    fn check_mount_propagation(&self, source: &Path, both_ways: bool) -> Result<(), RuntimeError> {
        rootfs::check_propagation(source, both_ways)
    }

    fn clean_up_unfinished(&self) -> Result<(), RuntimeError> {
        for id in self.state_store.unfinished()? {
            // Without the lock, it is being created right now.
            let Some(_lock) = self.state_store.try_lock_creation(&id)? else {
                continue;
            };
            if !self.state_store.is_unfinished(&id) {
                continue;
            }
            tracing::info!(container = %id, "removing what an interrupted creation left");
            let dir = self.state_store.container_dir(&id)?;
            // A bundle's is not here, and its cgroup is up to its container manager.
            if let Ok(spec) = OciSpec::load_from_bundle(&dir) {
                if let Ok(cgroup) = self.cgroup_dir(&id, &spec.annotations) {
                    // Its init process ended with the daemon. Fails if anything still runs there.
                    let _ = fs::remove_dir(cgroup);
                }
            }
            self.discard_container(&id, dir.join("overlay"));
        }
        Ok(())
    }

    fn run_pause_container(&self, id: &str) -> Result<OciState, RuntimeError> {
        let program = pause::program().ok_or_else(|| {
            RuntimeError::InvalidConfig(
                "sharing a PID namespace is not supported on this architecture".to_string(),
            )
        })?;
        self.run_container(pause_container(id, self.state_store.root(), &program)?)
    }

    fn create_network_namespace(&self, path: &Path) -> Result<(), RuntimeError> {
        pinned_ns::create_network(path)
    }

    fn has_network_namespace(&self, path: &Path) -> bool {
        syscall::is_namespace(path)
    }

    fn delete_network_namespace(&self, path: &Path) -> Result<(), RuntimeError> {
        pinned_ns::delete(path)
    }

    fn create_ipc_namespace(&self, path: &Path, shm: &Path) -> Result<(), RuntimeError> {
        pinned_ns::create_ipc(path, shm)
    }

    fn has_ipc_namespace(&self, path: &Path) -> bool {
        syscall::is_namespace(path)
    }

    fn delete_ipc_namespace(&self, path: &Path, shm: &Path) -> Result<(), RuntimeError> {
        pinned_ns::delete_ipc(path, shm)
    }

    fn exec_attached(
        &self,
        id: &str,
        spec: ExecSpec,
        opts: ExecAttachOpts,
    ) -> Result<i32, RuntimeError> {
        opts.check(spec.terminal)?;
        // The socket's path is one of ours, not the container's, so connect before going there.
        let console = match opts.console_socket {
            Some(ref path) => {
                Some(
                    UnixStream::connect(path).map_err(|source| RuntimeError::Io {
                        path: path.display().to_string(),
                        source,
                    })?,
                )
            }
            None => None,
        };
        let console = console.map(OwnedFd::from);
        let (child, pid) = self.start_reported_exec(id, &spec, console, opts.detach)?;
        // With `detach` this is only the process in between, which has already ended.
        let wait = || syscall::waitpid(child, 0);
        if let Some(ref path) = opts.pid_file {
            if let Err(err) = write_pid_file(path, pid) {
                // Nobody would know about the command.
                let _ = syscall::kill(pid, libc::SIGKILL);
                let _ = wait();
                return Err(err);
            }
        }
        let (_, status) = wait()?;
        Ok(syscall::decode_wait_status(status))
    }
}

/// Where the standard streams of a command in a container lead.
enum ExecStdio {
    /// To these pipes, with optional redirected stdin. Problems are reported on stderr and by exit code.
    Pipes {
        stdin: Option<OwnedFd>,
        stdout: OwnedFd,
        stderr: OwnedFd,
    },
    /// To the caller's own, or to a new terminal whose master is sent over the socket `console`.
    Caller {
        console: Option<OwnedFd>,
        /// Receives the PID of the command.
        pid: OwnedFd,
        /// Receives what went wrong before the command could run.
        error: OwnedFd,
        detach: bool,
    },
}

impl LinuxContainerRuntime {
    /// Start a command with the caller's streams, or on a terminal whose master goes to `console`.
    /// Returns the child process that `start_exec` does, and the command itself.
    fn start_reported_exec(
        &self,
        id: &str,
        spec: &ExecSpec,
        console: Option<OwnedFd>,
        detach: bool,
    ) -> Result<(u32, u32), RuntimeError> {
        let (pid_r, pid_w) = syscall::owned_pipe()?;
        let (error_r, error_w) = syscall::owned_pipe()?;
        let own_group = spec.timeout.is_some() || (console.is_some() && !detach);
        let stdio = ExecStdio::Caller {
            console,
            pid: pid_w,
            error: error_w,
            detach,
        };
        let child = self.start_exec(id, spec, stdio, own_group)?;
        let mut pid = [0u8; 4];
        let has_pid = matches!(syscall::read_fd(pid_r.as_raw_fd(), &mut pid), Ok(4));
        // Ends without a message when the command replaces the process that would write one.
        let mut error = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n @ 1..) = syscall::read_fd(error_r.as_raw_fd(), &mut buf) {
            error.extend_from_slice(&buf[..n]);
        }

        if !has_pid || !error.is_empty() {
            let _ = syscall::waitpid(child, 0);
            return Err(RuntimeError::InvalidState(format!(
                "cannot run the command in container '{id}': {}",
                String::from_utf8_lossy(&error)
            )));
        }
        Ok((child, u32::from_le_bytes(pid)))
    }

    /// `start_streaming_exec` for a command that gets a terminal.
    fn start_terminal_exec(
        &self,
        id: &str,
        spec: &ExecSpec,
    ) -> Result<StreamingExecHandle, RuntimeError> {
        let failed = |source| RuntimeError::Io {
            path: "terminal".to_string(),
            source,
        };
        let (ours, theirs) = UnixStream::pair().map_err(failed)?;
        let (child, command) = self.start_reported_exec(id, spec, Some(theirs.into()), false)?;
        let started = syscall::process_start_time(command);
        // It leads a session of its own, so it is not in the group of the process in between.
        let kill = move || {
            if syscall::is_same_process(command, started) {
                let _ = syscall::kill_process_group(command);
            }
        };
        let streams = syscall::receive_fd(ours.as_raw_fd()).and_then(|received| {
            let (master, _) = received.ok_or_else(|| {
                RuntimeError::InvalidState(format!("no terminal came from container '{id}'"))
            })?;
            let terminal = Stream::terminal(master);
            let input = terminal.try_clone().map_err(failed)?;
            let output = terminal.try_clone().map_err(failed)?;
            Ok((terminal, input, output))
        });
        let (terminal, input, output) = match streams {
            Ok(streams) => streams,
            Err(err) => {
                kill();
                let _ = syscall::waitpid(child, 0);
                return Err(err);
            }
        };
        Ok(StreamingExecHandle {
            stdin: Some(Box::new(input)),
            stdout: Some(Box::new(output)),
            stderr: None,
            resize: Box::new(move |columns, rows| terminal.resize(columns, rows)),
            wait: Box::new(move || {
                syscall::waitpid(child, 0).map(|(_, status)| syscall::decode_wait_status(status))
            }),
            cancel: Box::new(kill),
        })
    }

    /// Start a command in a running container. Returns a child process that ends with the
    /// command's exit code or, if the command is detached, right away.
    fn start_exec(
        &self,
        id: &str,
        spec: &ExecSpec,
        stdio: ExecStdio,
        own_group: bool,
    ) -> Result<u32, RuntimeError> {
        let mut state = self.state_store.get(id)?;
        self.refresh_state(&mut state);
        if state.status != ContainerStatus::Running {
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is {:?}, expected Running",
                state.status
            )));
        }
        if self.is_paused(id)? {
            // The command would be frozen as well, and whoever waits for it would hang.
            return Err(RuntimeError::InvalidState(format!(
                "container '{id}' is paused"
            )));
        }
        let container_pid = state.pid.ok_or_else(|| {
            RuntimeError::InvalidState(format!("container '{id}' has no running PID"))
        })?;
        if spec.args.is_empty() {
            return Err(RuntimeError::EmptyCommand);
        }

        // The new process gets the container's identity and limits unless `spec` narrows them.
        let container_spec =
            OciSpec::load_from_bundle_with(&state.bundle, state.allow_privilege_escalation)?;
        let mut process = container_spec.process.clone();
        if let Some(uid) = spec.uid {
            process.uid = uid;
            process.gid = 0;
            process.additional_gids.clear();
        }
        if let Some(gid) = spec.gid {
            process.gid = gid;
        }
        if let Some(ref gids) = spec.additional_gids {
            process.additional_gids.clone_from(gids);
        }
        if let Some(ref caps) = spec.capabilities {
            process.capabilities.bounding.retain(|c| caps.contains(c));
        }
        process.no_new_privileges |= spec.no_new_privileges;
        if spec.apparmor_profile.is_some() {
            process.apparmor_profile.clone_from(&spec.apparmor_profile);
        }
        if spec.selinux_label.is_some() {
            process.selinux_label.clone_from(&spec.selinux_label);
        }
        let security = ProcessSecurity::prepare(&process, &container_spec)?;

        let mut env_list: BTreeMap<String, String> = BTreeMap::new();
        if spec.terminal && !spec.clean_env {
            env_list.insert("TERM".to_string(), "xterm".to_string());
        }
        let inherited = if spec.clean_env {
            &[][..]
        } else {
            &process.env[..]
        };
        for item in inherited.iter().chain(&spec.env) {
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
        let env_vec: Vec<String> = env_list
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();

        let mut fds = Descriptors::default();
        let (go_r, go_w) = syscall::owned_pipe()?;
        let oom_score_adj = process.oom_score_adj;
        let request = Request::Exec(Box::new(Exec {
            args: spec.args.clone(),
            env: env_vec,
            cwd: spec.cwd.clone().unwrap_or_else(|| process.cwd.clone()),
            process,
            security,
            container: (container_pid, state.pid_start_time),
            own_group,
            release: fds.add(go_r),
            stdio: match stdio {
                ExecStdio::Pipes {
                    stdin,
                    stdout,
                    stderr,
                } => ExecEnds::Pipes {
                    stdin: stdin.map(|stdin| fds.add(stdin)),
                    stdout: fds.add(stdout),
                    stderr: fds.add(stderr),
                },
                ExecStdio::Caller {
                    console,
                    pid,
                    error,
                    detach,
                } => ExecEnds::Caller {
                    console: console.map(|console| fds.add(console)),
                    pid: fds.add(pid),
                    error: fds.add(error),
                    detach,
                },
            },
        }));
        let child = self.helper.start(id, &request, fds)?;

        let released = state
            .cgroup_path
            .as_ref()
            .map_or(Ok(()), |cg| self.join_cgroup(cg, container_pid, child))
            .and_then(|()| set_oom_score_adj(child, oom_score_adj))
            .and_then(|()| syscall::write_fd(go_w.as_raw_fd(), &[1u8]));
        drop(go_w);
        if let Err(err) = released {
            let _ = syscall::waitpid(child, 0);
            return Err(err);
        }
        Ok(child)
    }

    /// Put process `pid` into the container's cgroup `dir`.
    fn join_cgroup(&self, dir: &Path, container_pid: u32, pid: u32) -> Result<(), RuntimeError> {
        let Err(err) = self.cgroup_manager.add_pid_at(dir, pid) else {
            return Ok(());
        };
        // A container that manages cgroups itself, such as one with systemd, has moved its processes to
        // cgroups below, and then the kernel lets none into this one.
        let current = fs::read_to_string(format!("/proc/{container_pid}/cgroup"))
            .ok()
            .and_then(|cgroup| self.cgroup_manager.cgroup_within(dir, &cgroup))
            .filter(|current| current != dir);
        match current {
            Some(current) => Ok(self.cgroup_manager.add_pid_at(&current, pid)?),
            None => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{collect_exec_output, syscall};
    use crate::{ExecOutput, RuntimeError};
    use std::error::Error;
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    /// Start `script` as `exec_in_container` starts its command, but outside any container.
    fn run(script: &str, timeout: Option<Duration>) -> Result<ExecOutput, Box<dyn Error>> {
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("no stdout")?.into_raw_fd();
        let stderr = child.stderr.take().ok_or("no stderr")?.into_raw_fd();
        Ok(collect_exec_output(child.id(), stdout, stderr, timeout)?)
    }

    const LONG: Duration = Duration::from_secs(600);

    #[test]
    fn exec_output_is_collected_from_both_streams() -> Result<(), Box<dyn Error>> {
        // More on stderr than a pipe holds, before stdout ends.
        let script = "head -c 300000 /dev/zero >&2; echo out; exit 3";
        for timeout in [None, Some(LONG)] {
            let out = run(script, timeout)?;
            assert_eq!(
                (out.stdout.as_slice(), out.stderr.len(), out.exit_code),
                (&b"out\n"[..], 300_000, 3)
            );
        }
        Ok(())
    }

    #[test]
    fn exec_timeout_kills_the_whole_group() -> Result<(), Box<dyn Error>> {
        let (read, write) = syscall::pipe2_cloexec()?;
        // Hand the write end to a grandchild, so that `read` ends once the grandchild is dead too.
        let held = format!("/proc/{}/fd/{write}", std::process::id());
        let script = format!("exec 9>{held}; sleep 100000 & sleep 100000");
        // One without output to wait for, too: closing stdout early must not evade the timeout.
        for script in [script.clone(), format!("exec >/dev/null 2>&1; {script}")] {
            let failed = run(&script, Some(Duration::from_millis(1500)));
            let err = failed.err().ok_or("did not time out")?;
            assert!(
                matches!(err.downcast_ref(), Some(RuntimeError::ExecTimeout(_))),
                "{err}"
            );
        }
        syscall::close_fd(write);
        let mut buf = [0u8; 64];
        while syscall::read_fd(read, &mut buf)? > 0 {}
        syscall::close_fd(read);
        Ok(())
    }

    #[test]
    fn read_log_lossy_handles_invalid_utf8() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stdout.log");
        std::fs::write(&path, b"hello \xff\xfe world")?;
        let text = super::read_log_lossy(&path)?;
        assert!(text.starts_with("hello "));
        assert!(text.ends_with(" world"));
        assert!(text.contains('\u{FFFD}'));
        Ok(())
    }

    #[test]
    fn append_bounded_enforces_cap() {
        let mut buf = Vec::new();
        assert!(super::append_bounded(&mut buf, b"abc", 4));
        assert!(!super::append_bounded(&mut buf, b"def", 4));
        assert_eq!(buf, b"abcd");
        assert!(!super::append_bounded(&mut buf, b"ghij", 4));
        assert_eq!(buf, b"abcd");
    }

    #[test]
    fn exec_returns_promptly_when_background_child_holds_output_open() -> Result<(), Box<dyn Error>>
    {
        let start = std::time::Instant::now();
        let out = run("sleep 30 & echo done; exit 0", None)?;
        assert_eq!(out.stdout, b"done\n");
        assert_eq!(out.exit_code, 0);
        assert!(start.elapsed() < Duration::from_secs(5));
        Ok(())
    }
}

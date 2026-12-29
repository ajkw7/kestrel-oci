//! What the helper does: enter or create the namespaces of a container, set it up, become its first
//! process or a command in it, and stay behind as the monitor of a container.

use std::convert::Infallible;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::linux::engine::{kill_cgroup, ATTACH_STDIN, ATTACH_TERMINAL, MAX_REPORT};
use crate::linux::helper::{Descriptors, Fd};
use crate::linux::security::{self, ContainerSecurity, ProcessSecurity};
use crate::linux::{namespaces, rootfs, syscall};
use crate::spec::{cgroup_v2_mounts, ContainerStdio, NamespaceType, OciSpec, ProcessSpec};
use crate::RuntimeError;

/// The start of a log is freed in steps of this size, a multiple of any block size.
const FREE_STEP: u64 = 1024 * 1024;

/// What processes in containers start with, as in runc. The daemon's own may be stricter.
const CONTAINER_UMASK: libc::mode_t = 0o022;

/// Create a container and run its first process.
#[derive(Serialize, Deserialize)]
pub struct Create {
    pub spec: OciSpec,
    pub security: ContainerSecurity,
    /// Whether `nosuid` on the root filesystem comes from the runtime, which then also takes it away
    /// for a container that may gain privileges.
    pub nosuid_is_ours: bool,
    /// Existing namespaces to enter, in this order, with their `CLONE_NEW*` flags.
    pub enter: Vec<(Fd, libc::c_int)>,
    /// `CLONE_NEW*` flags of the namespaces to create.
    pub unshare: libc::c_int,
    /// Whether init has to be another process than the helper: one that is in the PID namespace.
    pub new_process: bool,
    /// Receives the PID of init.
    pub pid: Fd,
    /// Gives a byte once the runtime has set up the container from outside.
    pub release: Fd,
    /// Receives the result of the setup, if someone waits for that.
    pub report: Option<Fd>,
    /// Init waits here for the container's start, if that is separate.
    pub start_listener: Option<Fd>,
    pub console_socket: Option<PathBuf>,
    pub streams: InitEnds,
    pub monitor: Option<MonitorRequest>,
}

/// Init's part of a container's streams. Those that are not there stay the caller's.
#[derive(Default, Serialize, Deserialize)]
pub struct InitEnds {
    pub stdin: Option<Fd>,
    pub output: Option<[Fd; 2]>,
    pub console: Option<Fd>,
}

/// Asks the helper to stay as the parent of init.
#[derive(Serialize, Deserialize)]
pub struct MonitorRequest {
    /// The file for the exit code.
    pub exit_code: Fd,
    /// The cgroup to empty when init has ended, unless its PID namespace sees to that.
    pub cgroup: Option<Fd>,
    pub streams: Option<MonitorEnds>,
}

/// The monitor's part of a container's streams, see `ContainerStreams`.
#[derive(Serialize, Deserialize)]
pub struct MonitorEnds {
    pub stdio: ContainerStdio,
    pub output: Option<[Fd; 2]>,
    pub logs: [Fd; 2],
    /// How much of each log to keep, if not all.
    pub log_limit: Option<u64>,
    pub console: Option<Fd>,
    pub input: Option<Fd>,
    pub listener: Option<Fd>,
}

struct Monitor {
    exit_code: OwnedFd,
    cgroup: Option<OwnedFd>,
    streams: Option<ContainerStreams>,
}

/// Run a command in a container.
#[derive(Serialize, Deserialize)]
pub struct Exec {
    pub process: ProcessSpec,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub security: ProcessSecurity,
    /// The container's first process, and when it started.
    pub container: (u32, Option<u64>),
    pub own_group: bool,
    /// Gives a byte once the helper is in the container's cgroup.
    pub release: Fd,
    pub stdio: ExecEnds,
}

/// See `ExecStdio`.
#[derive(Serialize, Deserialize)]
pub enum ExecEnds {
    Pipes {
        stdin: Option<Fd>,
        stdout: Fd,
        stderr: Fd,
    },
    Caller {
        console: Option<Fd>,
        pid: Fd,
        error: Fd,
        detach: bool,
    },
}

/// Returns only if it cannot get as far as having an init process.
pub fn create(request: Create, mut fds: Descriptors) -> Result<Infallible, RuntimeError> {
    let monitor = match request.monitor {
        Some(monitor) => Some(Monitor {
            exit_code: fds.take(monitor.exit_code)?,
            cgroup: fds.take_if(monitor.cgroup)?,
            streams: monitor
                .streams
                .map(|ends| ContainerStreams::receive(ends, &mut fds))
                .transpose()?,
        }),
        None => None,
    };
    let init = Init {
        new_cgroup_ns: request.unshare & libc::CLONE_NEWCGROUP != 0,
        allow_suid: request.nosuid_is_ours && !request.spec.process.no_new_privileges,
        spec: request.spec,
        security: request.security,
        release: fds.take(request.release)?,
        report: fds.take_if(request.report)?,
        start_listener: fds.take_if(request.start_listener)?,
        streams: InitStreams::receive(request.streams, &mut fds)?,
        console_socket: request.console_socket,
    };
    let pid = fds.take(request.pid)?;

    for (namespace, flag) in request.enter {
        syscall::setns(fds.take(namespace)?.as_raw_fd(), flag)?;
    }
    let unshare = request.unshare & !libc::CLONE_NEWCGROUP;
    if unshare != 0 {
        syscall::unshare(unshare)?;
    }
    if !(request.new_process || monitor.is_some()) {
        syscall::write_fd(pid.as_raw_fd(), &std::process::id().to_le_bytes())?;
        drop(pid);
        init.run();
    }
    match syscall::fork()? {
        0 => {
            drop(monitor);
            drop(pid);
            init.run()
        }
        init_pid => {
            let _ = syscall::write_fd(pid.as_raw_fd(), &(init_pid as u32).to_le_bytes());
            drop(init);
            // Closes the rest of the descriptors above as well.
            if let Some(monitor) = monitor {
                record_exit_code(init_pid as u32, monitor);
            }
            syscall::exit_now(0)
        }
    }
}

/// Returns only if it cannot get as far as having a process for the command.
pub fn exec(request: Exec, mut fds: Descriptors) -> Result<Infallible, RuntimeError> {
    let Exec {
        process,
        args,
        env,
        cwd,
        security,
        container: (container_pid, started),
        ..
    } = request;
    syscall::set_process_name(c"kestrel-exec");
    let release = fds.take(request.release)?;
    let caller = match request.stdio {
        ExecEnds::Pipes {
            stdin,
            stdout,
            stderr,
        } => {
            if let Some(stdin) = stdin {
                syscall::dup2(fds.take(stdin)?.as_raw_fd(), libc::STDIN_FILENO)?;
            }
            syscall::dup2(fds.take(stdout)?.as_raw_fd(), libc::STDOUT_FILENO)?;
            syscall::dup2(fds.take(stderr)?.as_raw_fd(), libc::STDERR_FILENO)?;
            None
        }
        ExecEnds::Caller {
            console,
            pid,
            error,
            detach,
        } => Some((
            fds.take_if(console)?,
            fds.take(pid)?,
            fds.take(error)?,
            detach,
        )),
    };
    let fail = |code: i32, message: String| -> ! {
        match caller {
            Some((ref console, _, ref error, detach)) if detach || console.is_some() => {
                let _ = syscall::write_fd(error.as_raw_fd(), message.as_bytes());
            }
            _ => syscall::print_error(&format!("[kestrel-exec] {message}")),
        }
        syscall::exit_now(code)
    };

    // Everything the command starts must count towards the container's limits.
    if !wait_for_release(release) {
        fail(126, "the runtime ended".to_string());
    }
    let proc = match security.has_labels().then(security::open_proc).transpose() {
        Ok(proc) => proc,
        Err(err) => fail(126, err.to_string()),
    };
    if let Err(err) = namespaces::enter_process_namespaces(container_pid, started) {
        fail(126, format!("enter_process_namespaces failed: {err}"));
    }
    // Only children enter a PID namespace.
    let command_pid = match syscall::fork() {
        Ok(0) => {
            let run = || -> Result<Infallible, RuntimeError> {
                syscall::set_umask(CONTAINER_UMASK);
                // Closed before the working directory is set, or `cwd` could lead through it to the
                // host's files.
                if let Some(proc) = proc {
                    security.apply_labels(&proc)?;
                }
                if let Some((ref console, _, _, detach)) = caller {
                    if detach || console.is_some() {
                        syscall::setsid()?;
                    }
                    if let Some(socket) = console {
                        attach_new_terminal(socket.as_raw_fd(), process.uid)?;
                    }
                }
                enter_working_dir(&cwd)?;
                if caller.is_none() {
                    chown_stdio_pipes(process.uid);
                }
                Err(become_program(&process, &args, &env, &security))
            };
            let Err(err) = run();
            fail(127, format!("exec failed: {err}"))
        }
        Ok(command_pid) => command_pid as u32,
        Err(err) => fail(126, format!("grandchild fork failed: {err}")),
    };
    if let Some((_, pid, _, detach)) = caller {
        let _ = syscall::write_fd(pid.as_raw_fd(), &command_pid.to_le_bytes());
        if detach {
            syscall::exit_now(0);
        }
    }
    // The command's stdin only ends once nobody holds its other end.
    syscall::close_other_fds(Vec::new());
    let code = match syscall::waitpid(command_pid, 0) {
        Ok((_, status)) => syscall::decode_wait_status(status),
        Err(_) => 1,
    };
    syscall::exit_now(code)
}

/// What the first process of a container needs until it runs the user's program.
struct Init {
    spec: OciSpec,
    security: ContainerSecurity,
    allow_suid: bool,
    new_cgroup_ns: bool,
    release: OwnedFd,
    report: Option<OwnedFd>,
    start_listener: Option<OwnedFd>,
    streams: InitStreams,
    console_socket: Option<PathBuf>,
}

impl Init {
    fn run(self) -> ! {
        let Self {
            spec,
            security,
            allow_suid,
            new_cgroup_ns,
            release,
            report,
            start_listener,
            streams,
            console_socket,
        } = self;
        syscall::set_process_name(c"kestrel-init");
        // Wait for the runtime to configure cgroups and user namespace mappings.
        if !wait_for_release(release) {
            syscall::print_error("[kestrel-init] the runtime failed to set up the container");
            syscall::exit_now(126);
        }

        let ready = setup_container(
            &spec,
            &security,
            allow_suid,
            new_cgroup_ns,
            &streams,
            console_socket.as_ref(),
        );
        drop(streams);
        // Until it is started, this process must not hold on to anything of the daemon's: others wait
        // for the ends of their pipes.
        let keep = report.iter().chain(&start_listener).map(AsRawFd::as_raw_fd);
        syscall::close_other_fds(keep.collect());
        if let Some(report) = report {
            // The runtime reads this at once, so it must be written at once: up to 4096 bytes.
            let mut message = vec![u8::from(ready.is_err())];
            if let Err(ref err) = ready {
                message.extend(err.to_string().bytes().take(MAX_REPORT - 1));
            }
            let _ = syscall::write_fd(report.as_raw_fd(), &message);
            if ready.is_err() {
                syscall::exit_now(127);
            }
        }
        let run = || -> Result<Infallible, RuntimeError> {
            ready?;
            if let Some(listener) = start_listener {
                syscall::accept_and_wait(listener)?;
            }
            Err(become_program(
                &spec.process,
                &spec.process.args,
                &spec.process.env,
                security.process(),
            ))
        };
        let Err(err) = run();
        syscall::print_error(&format!("[kestrel-init] fatal error: {err}"));
        syscall::exit_now(127)
    }
}

/// Everything that init does before the container is started.
fn setup_container(
    spec: &OciSpec,
    security: &ContainerSecurity,
    allow_suid: bool,
    new_cgroup_ns: bool,
    streams: &InitStreams,
    console_socket: Option<&PathBuf>,
) -> Result<(), RuntimeError> {
    if new_cgroup_ns {
        // Its root is the cgroup of the caller, which is the container's only by now.
        syscall::unshare(libc::CLONE_NEWCGROUP)?;
    }
    let is_new = |ns_type| {
        spec.linux
            .namespaces
            .iter()
            .any(|n| n.ns_type == ns_type && n.path.as_deref().unwrap_or("").is_empty())
    };
    if !spec.hostname.is_empty() && is_new(NamespaceType::Uts) {
        syscall::sethostname(&spec.hostname)?;
    }
    if is_new(NamespaceType::Network) {
        // Port forwarding connects over loopback. A container can run without it.
        let _ = syscall::bring_up_loopback();
    }

    // Both go through the host's `/proc`, and the container's makes the sysctls read-only.
    security.apply_sysctls()?;
    if security.process().has_labels() {
        security.process().apply_labels(&security::open_proc()?)?;
    }

    // Set up PTY (--console-socket) and pre-opened stdout/stderr redirection BEFORE pivot_root
    // so host socket paths are still reachable.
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
    } else if let Some([ref stdout, ref stderr]) = streams.output {
        if let Some(ref stdin) = streams.stdin {
            syscall::dup2(stdin.as_raw_fd(), libc::STDIN_FILENO)?;
        }
        syscall::dup2(stdout.as_raw_fd(), libc::STDOUT_FILENO)?;
        syscall::dup2(stderr.as_raw_fd(), libc::STDERR_FILENO)?;
    }

    // As in runc: only the owner of a pipe can open it again, through `/dev/stdout`.
    chown_stdio_pipes(spec.process.uid);

    syscall::set_umask(CONTAINER_UMASK);
    rootfs::setup_container_rootfs(
        &spec.root.path,
        &cgroup_v2_mounts(spec),
        spec.root.readonly,
        allow_suid,
        &spec.linux.masked_paths,
        &spec.linux.readonly_paths,
        security.mount_label.as_deref(),
    )?;
    if let Some(ref console) = streams.console {
        syscall::setsid()?;
        attach_new_terminal(console.as_raw_fd(), spec.process.uid)?;
    }

    enter_working_dir(&spec.process.cwd)?;

    let program = spec
        .process
        .args
        .first()
        .ok_or(RuntimeError::EmptyCommand)?;
    syscall::check_program(program, &spec.process.env)
}

/// Fails if `cwd` leads out of the container, as `/proc/self/fd/7` can.
fn enter_working_dir(cwd: &str) -> Result<(), RuntimeError> {
    env::set_current_dir(cwd).map_err(|source| RuntimeError::Io {
        path: cwd.to_string(),
        source,
    })?;
    syscall::check_working_dir()
}

/// The ends of a container's streams that its init process gets.
struct InitStreams {
    stdin: Option<OwnedFd>,
    output: Option<[OwnedFd; 2]>,
    /// Where init sends the master of the terminal that it opens.
    console: Option<OwnedFd>,
}

impl InitStreams {
    fn receive(ends: InitEnds, fds: &mut Descriptors) -> Result<Self, RuntimeError> {
        let output = match ends.output {
            Some([out, err]) => Some([fds.take(out)?, fds.take(err)?]),
            None => None,
        };
        Ok(Self {
            stdin: fds.take_if(ends.stdin)?,
            output,
            console: fds.take_if(ends.console)?,
        })
    }
}

/// The file for one stream of a container.
struct Log {
    file: fs::File,
    limit: Option<u64>,
    size: u64,
    /// How much of the start has been freed.
    freed: u64,
}

impl Log {
    fn new(file: fs::File, limit: Option<u64>) -> Self {
        let size = file.metadata().map_or(0, |meta| meta.len());
        Self {
            file,
            limit,
            size,
            freed: 0,
        }
    }

    fn append(&mut self, data: &[u8]) {
        // With a full disk, losing output is better than stopping the container.
        let _ = self.file.write_all(data);
        let Some(limit) = self.limit else {
            return;
        };
        self.size += data.len() as u64;
        let end = self.size.saturating_sub(limit) / FREE_STEP * FREE_STEP;
        if end > self.freed {
            // It was possible when the runtime was opened. After a failure, the next step tries again.
            let _ = syscall::punch_hole(&self.file, end);
            self.freed = end;
        }
    }
}

/// What the monitor holds of a container's streams. The container does not get the logs themselves, as
/// it would empty them with `echo > /dev/stdout`.
struct ContainerStreams {
    stdio: ContainerStdio,
    /// The first is the master of the terminal if there is one.
    pipes: [Option<fs::File>; 2],
    logs: [Log; 2],
    /// Where the terminal's master arrives.
    console: Option<OwnedFd>,
    /// What writes to stdin. For as long as this is open, stdin does not end between clients.
    input: Option<OwnedFd>,
    /// Hands out copies of `input`.
    listener: Option<UnixListener>,
}

impl ContainerStreams {
    fn receive(ends: MonitorEnds, fds: &mut Descriptors) -> Result<Self, RuntimeError> {
        let MonitorEnds {
            stdio,
            output,
            logs: [out, err],
            log_limit,
            console,
            input,
            listener,
        } = ends;
        let pipes = match output {
            Some([out, err]) => [Some(fds.take(out)?.into()), Some(fds.take(err)?.into())],
            None => [None, None],
        };
        Ok(Self {
            stdio,
            pipes,
            logs: [
                Log::new(fds.take(out)?.into(), log_limit),
                Log::new(fds.take(err)?.into(), log_limit),
            ],
            console: fds.take_if(console)?,
            input: fds.take_if(input)?,
            listener: fds.take_if(listener)?.map(UnixListener::from),
        })
    }

    fn descriptors(&self) -> Vec<libc::c_int> {
        let files = self
            .pipes
            .iter()
            .flatten()
            .chain(self.logs.iter().map(|log| &log.file))
            .map(AsRawFd::as_raw_fd);
        let others = self
            .console
            .iter()
            .chain(&self.input)
            .map(AsRawFd::as_raw_fd);
        files
            .chain(others)
            .chain(self.listener.as_ref().map(AsRawFd::as_raw_fd))
            .collect()
    }

    /// Take the terminal that init has sent.
    fn receive_terminal(&mut self) {
        let console = self.console.take();
        let received =
            console.and_then(|socket| syscall::receive_fd(socket.as_raw_fd()).ok().flatten());
        if let Some((master, _)) = received {
            self.input = master.try_clone().ok();
            self.pipes[0] = Some(master.into());
        }
    }

    /// Give a client the terminal or what writes to stdin. Without either, it finds the connection
    /// closed.
    fn accept_client(&mut self) {
        let Some(Ok((client, _))) = self.listener.as_ref().map(UnixListener::accept) else {
            return;
        };
        let Some(ref input) = self.input else {
            return;
        };
        let ContainerStdio {
            terminal,
            stdin,
            stdin_once,
        } = self.stdio;
        let kind = u8::from(terminal) * ATTACH_TERMINAL + u8::from(stdin) * ATTACH_STDIN;
        let sent = syscall::send_fd_with(client.as_raw_fd(), input.as_raw_fd(), kind);
        if sent.is_ok() && stdin_once && !terminal {
            // Now stdin ends when the client closes its copy.
            self.input = None;
        }
    }

    /// Copy until process `init_pid`, a child, has ended.
    fn copy_while_running(&mut self, init_pid: u32) {
        let pidfd = syscall::pidfd_open(init_pid);
        let timeout = if pidfd.is_some() {
            None
        } else {
            Some(Duration::from_millis(100))
        };
        while !syscall::child_has_ended(init_pid) {
            if self.copy_ready(pidfd.as_ref(), timeout).is_err() {
                return;
            }
        }
    }

    /// Copy what is left in the pipes.
    fn copy_rest(&mut self) {
        while let Ok(true) = self.copy_ready(None, Some(Duration::ZERO)) {}
    }

    /// Wait for output or for `other`, and copy the output. Returns whether there was any.
    fn copy_ready(
        &mut self,
        other: Option<&OwnedFd>,
        timeout: Option<Duration>,
    ) -> Result<bool, RuntimeError> {
        let [out, err] = self
            .pipes
            .each_ref()
            .map(|pipe| pipe.as_ref().map_or(-1, AsRawFd::as_raw_fd));
        let console = self.console.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        let listener = self.listener.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        let other = other.map_or(-1, AsRawFd::as_raw_fd);
        let [out, err, console, client, _] =
            syscall::poll_readable([out, err, console, listener, other], timeout)?;
        if console {
            self.receive_terminal();
            // It may have been handed the number of a descriptor that was not ready.
            return Ok(true);
        }
        if client {
            self.accept_client();
        }
        let mut copied = false;
        let mut buffer = [0u8; 16 * 1024];
        for ((pipe, log), _) in self
            .pipes
            .iter_mut()
            .zip(&mut self.logs)
            .zip([out, err])
            .filter(|(_, ready)| *ready)
        {
            match pipe.as_mut().map(|pipe| pipe.read(&mut buffer)) {
                Some(Ok(n @ 1..)) => {
                    copied = true;
                    log.append(&buffer[..n]);
                }
                Some(Err(err)) if err.kind() == std::io::ErrorKind::Interrupted => {}
                _ => *pipe = None,
            }
        }
        Ok(copied)
    }
}

/// Body of the monitor process: copy the output of the container until its init process ends, kill
/// what is left in its cgroup and write the exit code. The init process is reaped only afterwards, so whoever
/// sees its PID gone finds the code, and nothing of the container running.
fn record_exit_code(init_pid: u32, monitor: Monitor) {
    let Monitor {
        exit_code,
        cgroup,
        streams: mut output,
    } = monitor;
    let fd = exit_code.as_raw_fd();
    syscall::set_process_name(c"kestrel-monitor");
    // The monitor may outlive the daemon and must not hold on to its sockets.
    let mut keep = vec![fd];
    keep.extend(cgroup.as_ref().map(AsRawFd::as_raw_fd));
    keep.extend(output.iter().flat_map(ContainerStreams::descriptors));
    syscall::close_other_fds(keep);
    // Nor end with the daemon at Ctrl-C.
    let _ = syscall::setsid();
    if let Some(ref mut output) = output {
        output.copy_while_running(init_pid);
    }
    if let Ok(code) = syscall::wait_without_reaping(init_pid) {
        if let Some(cgroup) = cgroup {
            let _ = kill_cgroup(&cgroup);
        }
        if let Some(ref mut output) = output {
            output.copy_rest();
        }
        let _ = syscall::write_fd(fd, code.to_string().as_bytes());
    }
    let _ = syscall::waitpid(init_pid, 0);
}

/// Take on the identity and restrictions of `process` and run `args`. Returns only on failure.
fn become_program(
    process: &ProcessSpec,
    args: &[String],
    env: &[String],
    security: &ProcessSecurity,
) -> RuntimeError {
    let run = || -> Result<RuntimeError, RuntimeError> {
        let program = args.first().ok_or(RuntimeError::EmptyCommand)?;
        let command = syscall::Command::new(program, args, env)?;
        syscall::close_other_fds_on_exec();
        namespaces::apply_process_credentials(process, || security.apply_seccomp())?;
        Ok(command.exec())
    };
    run().unwrap_or_else(|err| err)
}

/// Wait on the pipe from the runtime until it has set up the container from outside. Returns false
/// if the pipe closed instead, because the runtime failed or died.
fn wait_for_release(pipe: OwnedFd) -> bool {
    matches!(syscall::read_fd(pipe.as_raw_fd(), &mut [0u8; 1]), Ok(1))
}

/// Make a new terminal of the container's the caller's standard streams and controlling terminal,
/// and send its master over `socket`. The caller must lead a session.
/// As in runc: only the owner of a pipe can open it again through `/dev/stdout` or `/dev/stderr`.
fn chown_stdio_pipes(uid: u32) {
    for (fd, proc_path) in [
        (libc::STDIN_FILENO, "/proc/self/fd/0"),
        (libc::STDOUT_FILENO, "/proc/self/fd/1"),
        (libc::STDERR_FILENO, "/proc/self/fd/2"),
    ] {
        let stat = fs::metadata(proc_path);
        if stat.is_ok_and(|s| s.file_type().is_fifo() && s.uid() != uid) {
            let _ = syscall::fchown_user(fd, uid);
        }
    }
}

fn attach_new_terminal(socket: libc::c_int, uid: u32) -> Result<(), RuntimeError> {
    let (master, slave) = syscall::open_container_pty()?;
    syscall::set_controlling_tty(slave)?;
    // As a terminal from `login` belongs to the user. Works without where IDs are not mapped.
    let _ = syscall::fchown_user(slave, uid);
    for stream in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        syscall::dup2(slave, stream)?;
    }
    syscall::send_fd(socket, master)?;
    syscall::close_fd(master);
    if slave > libc::STDERR_FILENO {
        syscall::close_fd(slave);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn init_goes_on_only_when_released() -> Result<(), Box<dyn Error>> {
        let (read, write) = syscall::owned_pipe()?;
        syscall::write_fd(write.as_raw_fd(), &[1])?;
        assert!(wait_for_release(read));

        // The runtime failed or was killed: its end closes without a byte.
        let (read, write) = syscall::owned_pipe()?;
        drop(write);
        assert!(!wait_for_release(read));
        Ok(())
    }
}

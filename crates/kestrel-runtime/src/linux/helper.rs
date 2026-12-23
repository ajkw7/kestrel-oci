//! Starts the helper: a process with a single thread that does all that a container or a command in one
//! needs done from inside, until it becomes the user's program.
//!
//! The runtime's own processes have many threads. In a child that such a process forks, a lock that
//! another thread held stays locked, that of the memory allocator included, so the child could wait for
//! ever. `std::process` starts the helper without anything of that kind, and the helper may then fork
//! and allocate as it likes. It gets its orders and descriptors over a socket, its standard input.
//!
//! The helper is a sealed copy in memory of the running program or of one that was set. A container can
//! get at the file that its processes run, through `/proc/<pid>/exe`, and must not find the one on the
//! host there (CVE-2019-5736). Where the kernel allows no programs in memory, the copy is in a file system
//! of its own, which is read-only and mounted nowhere.

use std::env;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use serde::{Deserialize, Serialize};

use crate::linux::{child, syscall};
use crate::RuntimeError;

/// The first argument that turns a program into the helper.
const ARGUMENT: &str = "kestrel-container-helper";

/// Whether this program calls `run_if_asked`. If not, it would do something else as the helper.
static CAN_BE_HELPER: AtomicBool = AtomicBool::new(false);

/// What the helper is to do.
#[derive(Serialize, Deserialize)]
pub enum Request {
    Create(Box<child::Create>),
    Exec(Box<child::Exec>),
}

/// The place in `Descriptors` of one that a request names.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Fd(usize);

/// The descriptors that go with a request. The runtime's own copies are closed once the helper has them.
#[derive(Default)]
pub struct Descriptors(Vec<Option<OwnedFd>>);

impl Descriptors {
    pub fn add(&mut self, fd: impl Into<OwnedFd>) -> Fd {
        self.0.push(Some(fd.into()));
        Fd(self.0.len() - 1)
    }

    pub fn take(&mut self, fd: Fd) -> Result<OwnedFd, RuntimeError> {
        self.0
            .get_mut(fd.0)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeError::InvalidState("a descriptor is missing".to_string()))
    }

    pub fn take_if(&mut self, fd: Option<Fd>) -> Result<Option<OwnedFd>, RuntimeError> {
        fd.map(|fd| self.take(fd)).transpose()
    }
}

/// The program to run as the helper.
#[derive(Debug, Default)]
pub struct Program {
    /// The running one if `None`.
    path: Option<PathBuf>,
    /// Made when first needed.
    copy: Mutex<Option<Arc<OwnedFd>>>,
}

impl Program {
    pub fn at(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            ..Self::default()
        }
    }

    fn sealed_copy(&self) -> Result<Arc<OwnedFd>, RuntimeError> {
        let mut copy = self.copy.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ref copy) = *copy {
            return Ok(Arc::clone(copy));
        }
        let path = match self.path {
            Some(ref path) => path,
            None if CAN_BE_HELPER.load(Ordering::Relaxed) => Path::new("/proc/self/exe"),
            None => {
                return Err(RuntimeError::InvalidState(
                    "this program cannot start containers: it neither calls `run_helper_if_asked` when \
                     it starts nor sets a helper program"
                        .to_string(),
                ))
            }
        };
        let failed = |source| RuntimeError::Io {
            path: path.display().to_string(),
            source,
        };
        let fill = |copy: &mut File| {
            let mut original = File::open(path).map_err(failed)?;
            io::copy(&mut original, copy).map_err(failed)?;
            Ok(())
        };
        let in_memory = || {
            let mut memory = syscall::executable_memory(c"kestrel-helper")?;
            fill(&mut memory)?;
            syscall::seal(&memory)?;
            // Without the right to write, even if that is of no use by now.
            File::open(format!("/proc/self/fd/{}", memory.as_raw_fd())).map_err(failed)
        };
        let sealed = in_memory().or_else(|refused| {
            // As with the sysctl `vm.memfd_noexec` at 2.
            syscall::file_on_read_only_mount(c"kestrel-helper", fill).map_err(|err| {
                RuntimeError::InvalidState(format!(
                    "cannot make a copy of the helper that containers cannot change: {refused}; {err}"
                ))
            })
        })?;
        Ok(Arc::clone(copy.insert(Arc::new(sealed.into()))))
    }

    /// Start a helper for container `id` and hand it `request`. Returns its PID once it has everything.
    /// It is a child of the caller, with the caller's standard streams.
    pub fn start(
        &self,
        id: &str,
        request: &Request,
        mut fds: Descriptors,
    ) -> Result<u32, RuntimeError> {
        let failed = |problem: String| {
            RuntimeError::InvalidState(format!(
                "cannot start the helper for container '{id}': {problem}"
            ))
        };
        let program = self.sealed_copy()?;
        let request = serde_json::to_vec(request)?;
        // The helper's own is the socket.
        let stdin = io::stdin().as_fd().try_clone_to_owned();
        fds.add(
            stdin
                .or_else(|_| File::open("/dev/null").map(OwnedFd::from))
                .map_err(|e| failed(e.to_string()))?,
        );

        let (mut ours, theirs) = UnixStream::pair().map_err(|e| failed(e.to_string()))?;
        let mut command = Command::new(format!("/proc/self/fd/{}", program.as_raw_fd()));
        command
            .arg0("kestrel")
            .args([ARGUMENT, id])
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let child = spawn_with_capabilities(&mut command)
            .map_err(|e| failed(e.to_string()))?
            .id();
        // Or the helper's end would stay open here.
        drop(command);

        let numbers: Vec<_> = fds.0.iter().flatten().map(AsRawFd::as_raw_fd).collect();
        let sent = syscall::send_fds(ours.as_raw_fd(), &[0], &numbers)
            .and_then(|()| ours.write_all(&request).map_err(|e| failed(e.to_string())));
        // Also ends a helper that did not get everything.
        let _ = ours.shutdown(Shutdown::Write);
        let mut answer = Vec::new();
        let _ = ours.read_to_end(&mut answer);
        if sent.is_ok() && answer == [0] {
            return Ok(child);
        }
        let _ = syscall::kill(child, libc::SIGKILL);
        let ended = syscall::waitpid(child, 0);
        if let Some(text @ [_, ..]) = answer.get(1..) {
            return Err(failed(String::from_utf8_lossy(text).into_owned()));
        }
        let mut problem = match ended {
            Ok((_, status)) => {
                format!("it ended with code {}", syscall::decode_wait_status(status))
            }
            Err(err) => err.to_string(),
        };
        if let Err(err) = sent {
            problem.push_str(&format!(" ({err})"));
        }
        Err(failed(problem))
    }
}

/// Start the helper with the capabilities of this process. A user other than root would lose those that
/// come from the file of its program, as the copy has none. The helper's own programs get nothing of
/// this: see `drop_capabilities`.
fn spawn_with_capabilities(command: &mut Command) -> io::Result<Child> {
    if syscall::effective_uid() == 0 {
        return command.spawn();
    }
    // Only this thread changes, and the child it starts.
    thread::scope(|scope| {
        let spawn = || {
            if let Err(err) = syscall::keep_caps_on_exec() {
                tracing::warn!("the helper may lack capabilities of this process: {err}");
            }
            command.spawn()
        };
        scope
            .spawn(spawn)
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the thread to start it panicked")))
    })
}

/// See `kestrel_runtime::run_helper_if_asked`.
pub fn run_if_asked() {
    if env::args_os().nth(1).as_deref() == Some(OsStr::new(ARGUMENT)) {
        run();
    }
    CAN_BE_HELPER.store(true, Ordering::Relaxed);
}

fn run() -> ! {
    // Whatever the runtime's process had open without marking it to be closed.
    syscall::close_other_fds(Vec::new());
    let Err(err) = receive().and_then(|(request, fds)| match request {
        Request::Create(request) => child::create(*request, fds),
        Request::Exec(request) => child::exec(*request, fds),
    });
    syscall::print_error(&format!("[kestrel] {err}"));
    syscall::exit_now(126)
}

/// Take the request from the runtime, and put its standard input in place of the socket.
fn receive() -> Result<(Request, Descriptors), RuntimeError> {
    let failed = |source| RuntimeError::Io {
        path: "socket".to_string(),
        source,
    };
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().map_err(failed)?);
    let mut read = || -> Result<(Request, Descriptors), RuntimeError> {
        let (_, mut fds) = syscall::receive_fds(socket.as_raw_fd(), &mut [0])?;
        let mut request = Vec::new();
        socket.read_to_end(&mut request).map_err(failed)?;
        let request = serde_json::from_slice(&request)?;
        let stdin = fds
            .pop()
            .ok_or_else(|| RuntimeError::InvalidState("a descriptor is missing".to_string()))?;
        syscall::dup2(stdin.as_raw_fd(), libc::STDIN_FILENO)?;
        if matches!(request, Request::Exec(ref exec) if exec.own_group) {
            // Before the runtime goes on, which may soon want to kill the group.
            syscall::new_process_group(0)?;
        }
        Ok((request, Descriptors(fds.into_iter().map(Some).collect())))
    };
    let received = read();
    let mut answer = vec![u8::from(received.is_err())];
    if let Err(ref err) = received {
        answer.extend(err.to_string().bytes());
    }
    let _ = socket.write_all(&answer);
    received
}

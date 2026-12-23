//! Checks what happens between the runtime and the user's program: that a new container does not depend on
//! locks of this process, and that nothing of the host's reaches it on the way.
//!
//! As in `linux_runtime_tests.rs`, each test starts itself again inside new namespaces.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ContainerConfig, Platform, StoredImageMetadata};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, ContainerStatus, ContainerStdio, ExecAttachOpts,
    ExecSpec, LinuxContainerRuntime, MountSpec, RuntimeError, SeccompConfig, SecurityConfig,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

const HELPER: &str = env!("CARGO_BIN_EXE_kestrel-init");

/// Like the allocator of a C library that does nothing about `fork`: if another thread is allocating at
/// that moment, the child can never allocate.
struct ForkUnsafe(AtomicBool);

impl ForkUnsafe {
    fn locked<T>(&self, allocate: impl FnOnce() -> T) -> T {
        while self.0.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
        let result = allocate();
        self.0.store(false, Ordering::Release);
        result
    }
}

// SAFETY: passes everything on to the system's allocator.
unsafe impl GlobalAlloc for ForkUnsafe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.locked(|| System.alloc(layout))
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        self.locked(|| System.dealloc(memory, layout));
    }
}

#[global_allocator]
static ALLOCATOR: ForkUnsafe = ForkUnsafe(AtomicBool::new(false));

fn in_namespaces(test: &str, body: fn(&LinuxContainerRuntime, &Path) -> TestResult) -> TestResult {
    const INNER: &str = "KESTREL_TEST_IN_NAMESPACES";
    if std::env::var_os(INNER).is_none() {
        let unshare = [
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--mount-proc",
        ];
        if !Command::new("unshare")
            .args(unshare)
            .arg("true")
            .status()
            .is_ok_and(|s| s.success())
        {
            eprintln!("SKIPPED {test}: unprivileged user namespaces are not available");
            return Ok(());
        }
        let status = Command::new("unshare")
            .args(unshare)
            .arg(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(INNER, "1")
            .status()?;
        assert!(status.success(), "{test} failed inside the namespaces");
        return Ok(());
    }

    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "cgroup", "/sys/fs/cgroup"])
        .status()?;
    assert!(mounted.success());
    let tmp = TempDir::new()?;
    let rt = LinuxContainerRuntime::open(tmp.path().join("state"))?.with_helper(HELPER);
    body(&rt, tmp.path())
}

/// A container running `script` in the host's shell, whose directories are bind-mounted.
fn shell_container(
    tmp: &Path,
    id: &str,
    script: &str,
) -> Result<ContainerCreateConfig, Box<dyn Error>> {
    let layer = tmp.join("layer");
    fs::create_dir_all(&layer)?;
    let mounts = ["/bin", "/usr", "/lib", "/lib64"]
        .iter()
        .filter(|dir| Path::new(dir).exists())
        .map(|dir| MountSpec {
            destination: (*dir).to_string(),
            fs_type: "bind".to_string(),
            source: (*dir).to_string(),
            options: vec!["rbind".to_string()],
        })
        .collect();
    Ok(ContainerCreateConfig {
        id: id.to_string(),
        image: StoredImageMetadata {
            reference: "test/shell:v1".to_string(),
            manifest_digest: String::new(),
            config_digest: String::new(),
            layer_digests: Vec::new(),
            lower_dirs: vec![layer],
            total_size_bytes: 0,
            config: ContainerConfig::default(),
            platform: Platform::default(),
            pulled_at: String::new(),
        },
        command: Some(["/bin/sh", "-c", script].map(String::from).to_vec()),
        args: None,
        env: Vec::new(),
        cwd: None,
        hostname: None,
        resources: ResourceLimits::default(),
        device_rules: Vec::new(),
        namespaces: ContainerCreateConfig::default_namespaces(),
        pid_namespace_of: None,
        network_namespace: None,
        ipc_namespace: None,
        mounts,
        readonly_rootfs: false,
        rootless: false,
        annotations: BTreeMap::new(),
        security: SecurityConfig {
            seccomp: SeccompConfig::RuntimeDefault,
            ..SecurityConfig::default()
        },
        stdio: ContainerStdio::default(),
    })
}

fn shell_exec(script: &str) -> ExecSpec {
    ExecSpec {
        args: ["/bin/sh", "-c", script].map(String::from).to_vec(),
        ..ExecSpec::default()
    }
}

/// Wait until `done` returns something.
fn wait_for<T>(what: &str, mut done: impl FnMut() -> Option<T>) -> Result<T, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(result) = done() {
            return Ok(result);
        }
        if Instant::now() > deadline {
            return Err(format!("waited for {what} in vain").into());
        }
        sleep(Duration::from_millis(10));
    }
}

#[test]
fn containers_start_while_other_threads_hold_locks() -> TestResult {
    in_namespaces(
        "containers_start_while_other_threads_hold_locks",
        |rt, tmp| {
            // Allocates half of the time.
            thread::spawn(|| loop {
                let busy = |micros| {
                    let start = Instant::now();
                    while start.elapsed() < Duration::from_micros(micros) {}
                };
                ALLOCATOR.locked(|| busy(20));
                busy(20);
            });
            thread::spawn(|| loop {
                let _lock = std::io::stderr().lock();
                sleep(Duration::from_millis(1));
            });
            // A child that waits for a lock would do so for ever.
            thread::spawn(|| {
                sleep(Duration::from_secs(60));
                let _ = write_without_lock(b"a container or command does not start\n");
                std::process::abort();
            });

            for round in 0..5 {
                let id = format!("web{round}");
                rt.create_container(shell_container(tmp, &id, "echo started; exec sleep 60")?)?;
                rt.start_container(&id)?;
                wait_for("output", || {
                    rt.container_logs(&id).ok().filter(|out| out == "started\n")
                })?;
                for _ in 0..3 {
                    let out =
                        rt.exec_in_container(&id, shell_exec("echo out; echo err >&2; exit 3"))?;
                    assert_eq!(
                        (&out.stdout[..], &out.stderr[..], out.exit_code),
                        (&b"out\n"[..], &b"err\n"[..], 3)
                    );
                    let pid_file = tmp.join("exec.pid");
                    let detached = ExecAttachOpts {
                        detach: true,
                        pid_file: Some(pid_file.clone()),
                        ..ExecAttachOpts::default()
                    };
                    assert_eq!(rt.exec_attached(&id, shell_exec("true"), detached)?, 0);
                    // This process, PID 1 here, has adopted it. The container cannot end before it is reaped.
                    let pid = fs::read_to_string(&pid_file)?.parse()?;
                    // SAFETY: `waitpid` may leave out the status.
                    assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
                }
                // Its first process would ignore anything else.
                rt.kill_container(&id, 9, false)?;
                rt.delete_container(&id, true)?;

                // The monitor, another process that was forked, records this.
                rt.run_container(shell_container(tmp, &id, "exit 5")?)?;
                let state = wait_for("the exit", || {
                    rt.inspect_container(&id)
                        .ok()
                        .filter(|state| state.status == ContainerStatus::Stopped)
                })?;
                assert_eq!(state.exit_code, Some(5));
                rt.delete_container(&id, true)?;
            }
            Ok(())
        },
    )
}

/// Write to stderr without its lock.
fn write_without_lock(message: &[u8]) -> std::io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open("/proc/self/fd/2")?
        .write_all(message)
}

/// Where the open descriptors of a process lead, by number.
fn descriptors(pid: u32) -> Result<BTreeMap<u32, String>, Box<dyn Error>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        let target = fs::read_link(entry.path())?.display().to_string();
        found.insert(entry.file_name().to_string_lossy().parse()?, target);
    }
    Ok(found)
}

#[test]
fn nothing_of_the_host_reaches_a_container() -> TestResult {
    in_namespaces("nothing_of_the_host_reaches_a_container", |rt, tmp| {
        // Without the flag that closes it on `exec`.
        let secret = tmp.join("secret-of-the-host");
        fs::write(&secret, "secret")?;
        let file = File::open(&secret)?;
        // SAFETY: `dup` returns a new descriptor.
        let leaky = unsafe { OwnedFd::from_raw_fd(libc::dup(file.as_raw_fd())) };
        assert!(leaky.as_raw_fd() > 2);

        let state = rt.create_container(shell_container(tmp, "web", "exec sleep 60")?)?;
        let pid = state.pid.ok_or("no PID")?;
        let proc = |file: &str| fs::read(format!("/proc/{pid}/{file}"));

        // Until the start, it is the helper, in memory.
        let exe = format!("/proc/{pid}/exe");
        let program = fs::read_link(&exe)?.display().to_string();
        assert!(program.starts_with("/memfd:kestrel-helper"), "{program}");
        assert!(String::from_utf8(proc("cmdline")?)?.contains("kestrel-container-helper"));
        assert_eq!(proc("environ")?, b"");
        // In the end only its streams and the socket on which it waits.
        let open = wait_for("4 descriptors", || {
            descriptors(pid).ok().filter(|open| open.len() == 4)
        })?;
        let status = String::from_utf8(proc("status")?)?;
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:\t"))
            .ok_or("no parent")?;
        let monitor = descriptors(parent.parse()?)?;
        for open in [&open, &monitor] {
            assert!(
                !open
                    .values()
                    .any(|target| target.contains("secret-of-the-host")),
                "{open:?}"
            );
        }

        // As in CVE-2019-5736: keep the file and wait until it is not running any more.
        let program = File::open(&exe)?;
        rt.start_container("web")?;
        wait_for("the command", || {
            proc("cmdline").ok().filter(|line| line == b"sleep\x0060\0")
        })?;
        // SAFETY: `F_GET_SEALS` takes no argument.
        let seals = unsafe { libc::fcntl(program.as_raw_fd(), libc::F_GET_SEALS) };
        assert_eq!(seals & libc::F_SEAL_WRITE, libc::F_SEAL_WRITE);
        let again = OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", program.as_raw_fd()));
        assert!(again.and_then(|mut file| file.write_all(b"evil")).is_err());

        assert!(!fs::read_link(&exe)?.to_string_lossy().contains("memfd"));
        // It opens libraries when it starts.
        wait_for("3 descriptors", || {
            descriptors(pid)
                .ok()
                .filter(|open| open.keys().eq(&[0, 1, 2]))
        })?;
        let environ = String::from_utf8(proc("environ")?)?;
        assert!(
            environ.contains("PATH=") && !environ.contains("KESTREL_TEST"),
            "{environ}"
        );

        // `ls` itself opens the directory.
        let out = rt.exec_in_container(
            "web",
            shell_exec("ls /proc/self/fd; tr '\\0' '\\n' < /proc/self/environ"),
        )?;
        let out = String::from_utf8(out.stdout)?;
        assert!(
            out.starts_with("0\n1\n2\n3\n") && !out.contains("4\n"),
            "{out}"
        );
        assert!(
            out.contains("PATH=") && !out.contains("KESTREL_TEST"),
            "{out}"
        );

        // What a container finds as `/proc/self/exe` in the place of its command is the copy, too.
        let itself = ExecSpec {
            args: vec!["/proc/self/exe".to_string()],
            ..ExecSpec::default()
        };
        let out = rt.exec_in_container("web", itself)?;
        assert!(String::from_utf8(out.stderr)?.contains("not by hand"));
        rt.kill_container("web", 9, false)?;
        rt.delete_container("web", true)?;
        Ok(())
    })
}

/// Refuse `memfd_create` to this thread and what it starts, like the sysctl `vm.memfd_noexec` at 2, which
/// only real root can set.
fn refuse_executable_memory() -> TestResult {
    let statement = |code: u32, k: u32, jf: u8| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    // The system call's number comes first in the data that filters get.
    let mut filter = [
        statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        statement(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            libc::SYS_memfd_create as u32,
            1,
        ),
        statement(
            libc::BPF_RET | libc::BPF_K,
            libc::SECCOMP_RET_ERRNO | libc::EACCES as u32,
            0,
        ),
        statement(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW, 0),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `program` describes a live array. Root of the namespace needs no `no_new_privs` for this.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &program as *const libc::sock_fprog,
        )
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the name ends in NUL.
    assert_eq!(unsafe { libc::memfd_create(c"test".as_ptr(), 0) }, -1);
    Ok(())
}

#[test]
fn containers_start_without_executable_memory() -> TestResult {
    in_namespaces("containers_start_without_executable_memory", |rt, tmp| {
        refuse_executable_memory()?;
        let state = rt.create_container(shell_container(tmp, "web", "exec sleep 60")?)?;
        let exe = format!("/proc/{}/exe", state.pid.ok_or("no PID")?);
        let program = File::open(&exe)?;
        let copy = fs::read_link(&exe)?.display().to_string();
        assert!(
            copy.contains("kestrel-helper") && !copy.contains("memfd"),
            "{copy}"
        );
        rt.start_container("web")?;
        wait_for("the command", || {
            fs::read_link(&exe)
                .ok()
                .filter(|exe| !exe.to_string_lossy().contains("kestrel-helper"))
        })?;

        // As in CVE-2019-5736, now that nothing runs it: neither its contents nor its mode change.
        let path = format!("/proc/self/fd/{}", program.as_raw_fd());
        for attempt in [
            OpenOptions::new().write(true).open(&path).map(|_| ()),
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
                .map(|_| ()),
            fs::set_permissions(&path, fs::Permissions::from_mode(0o777)),
        ] {
            let kind = attempt.err().map(|err| err.kind());
            assert_eq!(kind, Some(std::io::ErrorKind::ReadOnlyFilesystem));
        }
        // Nor does it show up among the mounts.
        assert!(!fs::read_to_string("/proc/self/mountinfo")?.contains("kestrel-helper"));

        // The same from inside, for a command that is the copy itself.
        let itself = ExecSpec {
            args: vec!["/proc/self/exe".to_string()],
            ..ExecSpec::default()
        };
        let out = rt.exec_in_container("web", itself)?;
        assert!(String::from_utf8(out.stderr)?.contains("not by hand"));
        let out = rt.exec_in_container("web", shell_exec("echo works"))?;
        assert_eq!(out.stdout, b"works\n");
        rt.kill_container("web", 9, false)?;
        rt.delete_container("web", true)?;
        Ok(())
    })
}

#[test]
fn nothing_starts_without_a_helper() -> TestResult {
    in_namespaces("nothing_starts_without_a_helper", |rt, tmp| {
        rt.run_container(shell_container(tmp, "web", "exec sleep 60")?)?;
        let open = || LinuxContainerRuntime::open(rt.state_store().root());
        for (other, reason) in [
            // Test programs do not call `run_helper_if_asked`.
            (open()?, "run_helper_if_asked"),
            (open()?.with_helper("/no/such/helper"), "/no/such/helper"),
            // Another program, which ends at once: it finds no script of that name.
            (open()?.with_helper("/bin/sh"), "ended with code"),
            (
                open()?.with_helper("/etc/passwd"),
                "cannot start the helper",
            ),
        ] {
            let check = |err: Option<RuntimeError>| -> TestResult {
                let err = err.ok_or("it started")?.to_string();
                assert!(err.contains(reason), "{err}");
                Ok(())
            };
            check(
                other
                    .run_container(shell_container(tmp, "failed", "true")?)
                    .err(),
            )?;
            assert!(matches!(
                rt.inspect_container("failed"),
                Err(RuntimeError::NotFound(_))
            ));
            check(other.exec_in_container("web", shell_exec("true")).err())?;
            check(
                other
                    .exec_attached("web", shell_exec("true"), ExecAttachOpts::default())
                    .err(),
            )?;
        }
        rt.kill_container("web", 9, false)?;
        rt.delete_container("web", true)?;
        Ok(())
    })
}

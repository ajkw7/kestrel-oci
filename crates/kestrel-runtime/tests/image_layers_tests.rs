//! Unpacks layers with owners, devices, capabilities and whiteouts, mounts them with the kernel's
//! OverlayFS and runs containers from them.
//!
//! As in `linux_runtime_tests.rs`, tests start themselves again inside new namespaces, so that
//! nothing reaches the host. Those named `real_root_*` are ignored by default, see the README.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use kestrel_cgroups::{rules_for_host_device, DeviceAccess, DeviceRule, ResourceLimits};
use kestrel_oci::store::unpack_tar_safely;
use kestrel_oci::{ContainerConfig, Platform, SkippedItem, SkippedKind, StoredImageMetadata};
use kestrel_overlayfs::{LinuxOverlayBackend, OverlayManager};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, ContainerStatus, ContainerStdio, CreateFromBundleOpts,
    ExecSpec, LinuxContainerRuntime, MountSpec, OciSpec, SeccompConfig, SecurityConfig,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tar::{Builder, EntryType, Header};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;
type Body = fn(&LinuxContainerRuntime, &Path) -> TestResult;

/// Who a test runs as.
#[derive(Clone, Copy, PartialEq)]
enum As {
    /// Root of a user namespace that has no other IDs.
    NamespaceRoot,
    /// Root of a user namespace with the caller's IDs from `/etc/subuid`.
    NamespaceRootWithIds,
    /// User 101, group 102 of a user namespace, with all capabilities there.
    NamespaceUser,
    RealRoot,
}

/// Run `body` inside new namespaces, with a tmpfs in place of the cgroup hierarchy. For real root it is
/// a cgroup of its own, as only there devices can be restricted.
fn in_namespaces(test: &str, who: As, body: Body) -> TestResult {
    const INNER: &str = "KESTREL_TEST_IN_NAMESPACES";
    if std::env::var_os(INNER).is_some() {
        let tmp = TempDir::new()?;
        let rt = LinuxContainerRuntime::open(tmp.path().join("state"))?
            .with_helper(env!("CARGO_BIN_EXE_kestrel-init"));
        return body(&rt, tmp.path());
    }

    let ids: &[&str] = match who {
        As::RealRoot => &[],
        As::NamespaceRootWithIds => &["--user", "--map-root-user", "--map-auto"],
        As::NamespaceRoot | As::NamespaceUser => &["--user", "--map-root-user"],
    };
    let user = match who {
        As::NamespaceUser => "unshare --user --map-user=101 --map-group=102 --keep-caps --mount",
        _ => "",
    };
    let cgroup = Path::new("/sys/fs/cgroup").join(format!("kestrel-{test}"));
    let mount = match who {
        As::RealRoot => format!("--bind {}", cgroup.display()),
        _ => "-t tmpfs cgroup".to_string(),
    };
    let script = format!("mount {mount} /sys/fs/cgroup && exec {user} \"$@\"");
    let run = |program: &[&str]| {
        Command::new("unshare")
            .args(ids)
            .args([
                "--mount",
                "--pid",
                "--fork",
                "--mount-proc",
                "sh",
                "-c",
                &script,
                "sh",
            ])
            .args(program)
            .env(INNER, "1")
            .status()
    };
    if who == As::RealRoot {
        let ids = fs::read_to_string("/proc/self/uid_map")?;
        let real = fs::metadata("/proc/self")?.uid() == 0
            && ids.split_whitespace().eq(["0", "0", "4294967295"]);
        assert!(
            real,
            "{test} needs real root: see \"Tests that need root\" in the README"
        );
        fs::create_dir_all(&cgroup)?;
    } else if !run(&["true"]).is_ok_and(|s| s.success()) {
        let what = match who {
            As::NamespaceRootWithIds => "newuidmap (package uidmap) or IDs in /etc/subuid",
            _ => "unprivileged user namespaces",
        };
        eprintln!("SKIPPED {test}: not available: {what}");
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().ok_or("the test's path is not UTF-8")?;
    let status = run(&[exe, "--exact", test, "--nocapture", "--include-ignored"])?;
    if who == As::RealRoot {
        // Its processes have ended with their PID namespace.
        remove_cgroups(&cgroup)?;
    }
    assert!(status.success(), "{test} failed inside the namespaces");
    Ok(())
}

fn remove_cgroups(dir: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_cgroups(&entry.path())?;
        }
    }
    fs::remove_dir(dir)
}

/// An entry of a layer: a root-owned, empty file unless changed.
#[derive(Clone, Copy)]
struct Item<'a> {
    path: &'a str,
    kind: EntryType,
    mode: u32,
    owner: (u64, u64),
    data: &'a [u8],
    link: &'a str,
    device: (u32, u32),
    capabilities: &'a [u8],
}

const FILE: Item<'_> = Item {
    path: "",
    kind: EntryType::Regular,
    mode: 0o644,
    owner: (0, 0),
    data: b"",
    link: "",
    device: (0, 0),
    capabilities: b"",
};
const DIR: Item<'_> = Item {
    kind: EntryType::Directory,
    mode: 0o755,
    ..FILE
};

fn unpack(dir: &Path, items: &[Item<'_>]) -> Result<Vec<SkippedItem>, Box<dyn Error>> {
    let mut tar = Builder::new(Vec::new());
    for item in items {
        if !item.capabilities.is_empty() {
            tar.append_pax_extensions([("SCHILY.xattr.security.capability", item.capabilities)])?;
        }
        let mut header = Header::new_gnu();
        header.set_entry_type(item.kind);
        header.set_size(item.data.len() as u64);
        header.set_mode(item.mode);
        header.set_uid(item.owner.0);
        header.set_gid(item.owner.1);
        header.set_device_major(item.device.0)?;
        header.set_device_minor(item.device.1)?;
        header.set_path(item.path)?;
        if !item.link.is_empty() {
            header.set_link_name(item.link)?;
        }
        header.set_cksum();
        tar.append(&header, item.data)?;
    }
    fs::create_dir_all(dir)?;
    Ok(unpack_tar_safely(tar.into_inner()?.as_slice(), dir)?)
}

/// A `security.capability` value, version 2, permitted and effective.
fn capabilities(set: u32) -> [u8; 20] {
    let mut value = [0; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    value[4..8].copy_from_slice(&set.to_le_bytes());
    value
}

fn xattr(path: &Path, name: &str) -> Result<Vec<u8>, io::Error> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let name = CString::new(name)?;
    let mut value = vec![0u8; 256];
    // SAFETY: the path and name are NUL-terminated and `value` is writable for its length.
    let n = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    value.truncate(usize::try_from(n).map_err(|_| io::Error::last_os_error())?);
    Ok(value)
}

fn names(dir: &Path) -> Result<Vec<String>, io::Error> {
    let mut names = fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

/// A container running `script` in the host's shell, whose directories are bind-mounted.
fn shell_container(
    id: &str,
    layer: PathBuf,
    user: Option<&str>,
    script: &str,
) -> ContainerCreateConfig {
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
    ContainerCreateConfig {
        id: id.to_string(),
        image: StoredImageMetadata {
            reference: "test/layers:v1".to_string(),
            manifest_digest: String::new(),
            config_digest: String::new(),
            layer_digests: Vec::new(),
            lower_dirs: vec![layer],
            total_size_bytes: 0,
            config: ContainerConfig {
                user: user.map(String::from),
                ..ContainerConfig::default()
            },
            platform: Platform::default(),
            pulled_at: String::new(),
        },
        command: Some(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
        ]),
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
        security: SecurityConfig::default(),
        stdio: ContainerStdio::default(),
    }
}

/// Run a container to its end and return its output and errors.
fn output_of(
    rt: &LinuxContainerRuntime,
    cfg: ContainerCreateConfig,
) -> Result<String, Box<dyn Error>> {
    let id = cfg.id.clone();
    rt.run_container(cfg)?;
    finished_output(rt, &id)
}

fn finished_output(rt: &LinuxContainerRuntime, id: &str) -> Result<String, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while rt.inspect_container(id)?.status != ContainerStatus::Stopped {
        if Instant::now() > deadline {
            return Err(format!("container '{id}' did not exit").into());
        }
        sleep(Duration::from_millis(20));
    }
    let (stdout, stderr) = rt.container_log_paths(id)?;
    Ok(fs::read_to_string(stdout)? + &fs::read_to_string(stderr)?)
}

/// `cap_dac_override,cap_fowner=ep`, which is a newline in the archive.
const NEWLINE: u32 = 0x0a;
const NET_BIND_SERVICE: u32 = 1 << 10;
const NET_RAW: u32 = 1 << 13;

fn check_layers(tmp: &Path, real_root: bool) -> TestResult {
    let (base, top) = (tmp.join("base"), tmp.join("top"));
    unpack(
        &base,
        &[
            Item {
                path: "dir/old",
                ..FILE
            },
            Item {
                path: "gone",
                ..FILE
            },
            Item {
                path: "device-gone",
                ..FILE
            },
            Item {
                path: "again/old",
                ..FILE
            },
            Item {
                path: "tool",
                capabilities: &capabilities(NET_RAW),
                ..FILE
            },
        ],
    )?;
    let newline = capabilities(NEWLINE);
    // As written by a user namespace, whose root was user 100000.
    let mut version_3 = capabilities(NET_BIND_SERVICE).to_vec();
    version_3[3] = 3;
    version_3.extend(100_000u32.to_le_bytes());
    let skipped = unpack(
        &top,
        &[
            Item {
                path: "dir/new",
                ..FILE
            },
            Item {
                path: "dir/.wh..wh..opq",
                ..FILE
            },
            Item {
                path: ".wh.gone",
                ..FILE
            },
            Item {
                path: "device-gone",
                kind: EntryType::Char,
                ..FILE
            },
            Item {
                path: ".wh.again",
                ..FILE
            },
            Item {
                path: "again/new",
                ..FILE
            },
            // Without capabilities, unlike in the layer below.
            Item {
                path: "tool",
                data: b"new",
                ..FILE
            },
            Item {
                path: "newline",
                mode: 0o4755,
                data: b"x",
                capabilities: &newline,
                ..FILE
            },
            Item {
                path: "newline-link",
                kind: EntryType::Link,
                link: "newline",
                ..FILE
            },
            Item {
                path: "version-3",
                capabilities: &version_3,
                ..FILE
            },
            Item {
                path: "invalid",
                capabilities: b"nonsense",
                ..FILE
            },
            // A later entry for the same path starts from nothing.
            Item {
                path: "replaced",
                capabilities: &newline,
                ..FILE
            },
            Item {
                path: "replaced",
                data: b"y",
                ..FILE
            },
            Item {
                path: "pipe",
                kind: EntryType::Fifo,
                mode: 0o622,
                ..FILE
            },
            Item {
                path: "null",
                kind: EntryType::Char,
                mode: 0o666,
                device: (1, 3),
                ..FILE
            },
            Item {
                path: "null-link",
                kind: EntryType::Link,
                link: "null",
                ..FILE
            },
            Item {
                path: "disk",
                kind: EntryType::Block,
                mode: 0o660,
                device: (7, 300),
                ..FILE
            },
        ],
    )?;
    let skipped: Vec<_> = skipped
        .iter()
        .map(|s| (s.path.to_str().unwrap_or("?"), s.kind))
        .collect();
    let mut expected = vec![("invalid", SkippedKind::Capabilities)];
    if !real_root {
        expected.extend(["null", "null-link", "disk"].map(|path| (path, SkippedKind::SpecialFile)));
    }
    assert_eq!(skipped, expected);

    let manager = OverlayManager::new(LinuxOverlayBackend);
    let layout = manager.prepare_and_mount(tmp.join("overlay"), vec![top, base])?;
    let merged = &layout.merged_dir;
    let check = || -> TestResult {
        assert_eq!(names(&merged.join("dir"))?, ["new"]);
        assert_eq!(names(&merged.join("again"))?, ["new"]);
        let mut expected = vec![
            "again",
            "dir",
            "invalid",
            "newline",
            "newline-link",
            "pipe",
            "replaced",
            "tool",
            "version-3",
        ];
        if real_root {
            expected.extend(["disk", "null", "null-link"]);
            expected.sort_unstable();
        }
        assert_eq!(names(merged)?, expected);

        let caps = |name: &str| xattr(&merged.join(name), "security.capability");
        assert_eq!(caps("newline")?, newline);
        assert_eq!(caps("newline-link")?, newline);
        assert_eq!(caps("version-3")?, capabilities(NET_BIND_SERVICE));
        for name in ["tool", "invalid", "replaced"] {
            assert!(caps(name).is_err(), "{name} has capabilities");
        }
        let meta = |name: &str| fs::symlink_metadata(merged.join(name));
        assert_eq!(meta("newline")?.mode() & 0o7777, 0o4755);
        assert!(meta("pipe")?.file_type().is_fifo());
        assert_eq!(meta("pipe")?.mode() & 0o7777, 0o622);
        if real_root {
            let null = meta("null")?;
            assert!(null.file_type().is_char_device());
            assert_eq!(
                (null.rdev(), null.mode() & 0o7777),
                (libc::makedev(1, 3), 0o666)
            );
            assert_eq!(meta("null-link")?.ino(), null.ino());
            let disk = meta("disk")?;
            assert!(disk.file_type().is_block_device());
            assert_eq!(
                (disk.rdev(), disk.mode() & 0o7777),
                (libc::makedev(7, 300), 0o660)
            );
            // Root may open any device, but not on this mount.
            let refused = fs::File::open(merged.join("null")).err().map(|e| e.kind());
            assert_eq!(refused, Some(io::ErrorKind::PermissionDenied));
        }

        // Changes land in the upper directory, whiteouts included.
        fs::write(merged.join("dir/new"), "changed")?;
        fs::remove_file(merged.join("tool"))?;
        fs::remove_dir_all(merged.join("again"))?;
        fs::create_dir(merged.join("again"))?;
        assert!(names(&merged.join("again"))?.is_empty() && !merged.join("tool").exists());
        Ok(())
    };
    let checked = check();
    manager.unmount_and_cleanup(&layout)?;
    checked
}

#[test]
fn layers_work_in_a_user_namespace() -> TestResult {
    in_namespaces(
        "layers_work_in_a_user_namespace",
        As::NamespaceRoot,
        |_, tmp| check_layers(tmp, false),
    )
}

#[test]
#[ignore = "needs real root"]
fn real_root_layers_keep_devices_and_capabilities() -> TestResult {
    in_namespaces(
        "real_root_layers_keep_devices_and_capabilities",
        As::RealRoot,
        |_, tmp| check_layers(tmp, true),
    )
}

/// The host's shell with a capability that containers do not have by default.
fn unpack_shell_with_net_raw(layer: &Path) -> TestResult {
    let shell = fs::read("/bin/sh")?;
    let value = capabilities(NET_RAW);
    let item = Item {
        path: "opt/tool",
        mode: 0o755,
        data: &shell,
        capabilities: &value,
        ..FILE
    };
    assert_eq!(unpack(layer, &[item])?, []);
    Ok(())
}

fn check_program_with_capabilities(rt: &LinuxContainerRuntime, tmp: &Path) -> TestResult {
    let layer = tmp.join("layer");
    unpack_shell_with_net_raw(&layer)?;
    assert_eq!(
        xattr(&layer.join("opt/tool"), "security.capability")?,
        capabilities(NET_RAW)
    );
    let script = "/opt/tool -c 'grep CapPrm /proc/self/status'";
    let out = output_of(rt, shell_container("caps", layer, None, script))?;
    // Bit 13 stays off: the capability is not the container's to use.
    assert_eq!(out, "CapPrm:\t00000000000004eb\n");
    Ok(())
}

/// Outside of a `nosuid` mount, the kernel refuses to start such a program.
#[test]
fn programs_with_capabilities_the_container_lacks_run() -> TestResult {
    let test = "programs_with_capabilities_the_container_lacks_run";
    in_namespaces(test, As::NamespaceRoot, check_program_with_capabilities)
}

/// Lists the mount options of `/`.
const ROOT_OPTIONS: &str = "while read -r _ _ _ _ at options _; do \
    [ \"$at\" = / ] && echo \"root:$options,\"; done < /proc/self/mountinfo";

#[test]
fn devices_do_not_work_in_the_root_filesystem() -> TestResult {
    in_namespaces(
        "devices_do_not_work_in_the_root_filesystem",
        As::NamespaceRoot,
        |rt, tmp| {
            let layer = tmp.join("layer");
            unpack(&layer, &[Item { path: "etc", ..DIR }])?;
            let script = format!("{ROOT_OPTIONS}; echo x > /dev/null && echo null works");
            let mut cfg = shell_container("image", layer, None, &script);
            for readonly in [false, true] {
                cfg.id = format!("image-{readonly}");
                cfg.readonly_rootfs = readonly;
                let out = output_of(rt, cfg.clone())?;
                assert!(out.contains(",nodev,") && out.contains(",nosuid,"), "{out}");
                assert_eq!(out.contains("root:ro,"), readonly, "{out}");
                assert!(out.contains("null works"), "{out}");
            }

            // A root filesystem that someone else has prepared, where devices would work.
            let bundle = tmp.join("bundle");
            let rootfs = bundle.join("rootfs");
            fs::create_dir_all(&rootfs)?;
            let mounted = Command::new("mount")
                .args(["-t", "tmpfs", "rootfs"])
                .arg(&rootfs)
                .status()?;
            assert!(mounted.success());
            let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
            let rootfs = format!(" {} ", rootfs.display());
            assert!(
                mountinfo
                    .lines()
                    .any(|l| l.contains(&rootfs) && !l.contains("nodev")),
                "{mountinfo}"
            );
            let mounts: Vec<String> = cfg
            .mounts
            .iter()
            .map(|m| {
                let dir = &m.destination;
                format!(r#"{{"destination":"{dir}","type":"bind","source":"{dir}","options":["rbind"]}}"#)
            })
            .collect();
            let script = format!("{{ {script}; }} > /out/log 2>&1")
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            let out = tmp.join("out");
            fs::create_dir(&out)?;
            let config = format!(
                r#"{{"ociVersion":"1.0.2","hostname":"b","root":{{"path":"rootfs"}},
            "process":{{"args":["/bin/sh","-c","{script}"],"env":["PATH=/usr/bin:/bin"],"cwd":"/"}},
            "mounts":[{},{{"destination":"/out","type":"bind","source":"{}","options":["bind"]}}],
            "linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"network"}}]}}}}"#,
                mounts.join(","),
                out.display()
            );
            fs::write(bundle.join("config.json"), config)?;
            rt.create_from_bundle(CreateFromBundleOpts {
                id: "bundle".to_string(),
                bundle,
                pid_file: None,
                console_socket: None,
                systemd_cgroup: false,
                inherit_stdio: false,
                no_pivot: false,
                allow_privilege_escalation: false,
            })?;
            rt.start_container("bundle")?;
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let log = fs::read_to_string(out.join("log")).unwrap_or_default();
                if log.contains("null works") {
                    assert!(log.contains(",nodev,"), "{log}");
                    return Ok(());
                }
                assert!(
                    Instant::now() < deadline,
                    "the bundle's container did not finish: {log}"
                );
                sleep(Duration::from_millis(20));
            }
        },
    )
}

/// What a container's process can do as another user than root. `$1` is its directory.
const USER_SCRIPT: &str = "
    grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapAmb)' /proc/self/status
    echo stdout > /dev/stdout
    echo stderr > /dev/stderr
    echo x > /home/app/file && cat /home/app/file
    cat /home/app/private
    echo x > /etc/passwd || echo passwd is protected
";

fn check_user_output(out: &str) {
    for line in [
        "Uid:\t101\t101\t101\t101",
        "Gid:\t102\t102\t102\t102",
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapAmb:\t0000000000000000",
        "stdout",
        "stderr",
        "x",
        "secret",
    ] {
        assert!(out.lines().any(|l| l == line), "no {line:?} in {out}");
    }
}

/// Run as `app`, and as the same user through `exec`.
fn run_as_app(rt: &LinuxContainerRuntime, layer: PathBuf) -> Result<String, Box<dyn Error>> {
    let script = format!("{USER_SCRIPT}\necho ready; exec sleep 60");
    rt.run_container(shell_container("app", layer, Some("app"), &script))?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let (stdout, stderr) = rt.container_log_paths("app")?;
    let out = loop {
        let out = fs::read_to_string(&stdout)? + &fs::read_to_string(&stderr)?;
        if out.contains("ready") {
            break out;
        }
        if Instant::now() > deadline {
            return Err(format!("the container is not ready: {out}").into());
        }
        sleep(Duration::from_millis(20));
    };
    check_user_output(&out);
    let exec = rt.exec_in_container(
        "app",
        ExecSpec {
            args: ["/bin/sh", "-c", USER_SCRIPT].map(String::from).to_vec(),
            timeout: Some(Duration::from_secs(20)),
            ..ExecSpec::default()
        },
    )?;
    check_user_output(&String::from_utf8([exec.stdout, exec.stderr].concat())?);
    rt.delete_container("app", true)?;
    Ok(out)
}

const PASSWD: &[u8] = b"root:x:0:0::/root:/bin/sh\napp:x:101:102::/home/app:/bin/sh\n";

/// What a daemon has that gets its capabilities from the file of its program.
#[test]
fn the_helper_gets_capabilities_that_end_with_exec() -> TestResult {
    let test = "the_helper_gets_capabilities_that_end_with_exec";
    in_namespaces(test, As::NamespaceUser, |rt, tmp| {
        // SAFETY: `prctl` with integer arguments.
        let rc = unsafe {
            let clear = libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong;
            libc::prctl(libc::PR_CAP_AMBIENT, clear, 0, 0, 0)
        };
        assert_eq!(rc, 0);
        let status = Command::new("grep")
            .args(["CapEff", "/proc/self/status"])
            .output()?;
        assert_eq!(status.stdout, b"CapEff:\t0000000000000000\n");

        let layer = tmp.join("layer");
        let passwd = Item {
            path: "etc/passwd",
            data: PASSWD,
            ..FILE
        };
        let private = Item {
            path: "home/app/private",
            mode: 0o600,
            data: b"secret\n",
            ..FILE
        };
        unpack(&layer, &[passwd, private])?;
        // This also checks that the container gets none of them.
        run_as_app(rt, layer).map(|_| ())
    })
}

/// A user that is not root starts a setuid program and one with a capability.
fn check_new_privileges(rt: &LinuxContainerRuntime, tmp: &Path) -> TestResult {
    let layer = tmp.join("privileges");
    let grep = fs::read("/usr/bin/grep")?;
    let value = capabilities(1 << 10); // CAP_NET_BIND_SERVICE
    let program = Item {
        mode: 0o755,
        data: &grep,
        ..FILE
    };
    let items = [
        Item {
            path: "opt/setuid",
            mode: 0o4755,
            ..program
        },
        Item {
            path: "opt/capable",
            capabilities: &value,
            ..program
        },
    ];
    assert_eq!(unpack(&layer, &items)?, []);
    let script = "/opt/setuid -E '^(Uid|CapEff)' /proc/self/status; \
                  /opt/capable -E '^(Uid|CapEff)' /proc/self/status";
    for (allowed, expected) in [
        (
            false,
            "Uid:\t101\t101\t101\t101\nCapEff:\t0000000000000000\n\
             Uid:\t101\t101\t101\t101\nCapEff:\t0000000000000000\n",
        ),
        (
            true,
            // Root's, but no more than the container may have.
            "Uid:\t101\t0\t0\t0\nCapEff:\t00000000000004eb\n\
             Uid:\t101\t101\t101\t101\nCapEff:\t0000000000000400\n",
        ),
    ] {
        let id = format!("allowed-{allowed}");
        let mut cfg = shell_container(&id, layer.clone(), Some("101:102"), script);
        cfg.security.allow_new_privileges = allowed;
        cfg.security.seccomp = SeccompConfig::RuntimeDefault;
        assert_eq!(output_of(rt, cfg)?, expected);
    }
    Ok(())
}

#[test]
fn programs_give_privileges_on_request_in_a_user_namespace() -> TestResult {
    let test = "programs_give_privileges_on_request_in_a_user_namespace";
    in_namespaces(test, As::NamespaceRootWithIds, check_new_privileges)
}

#[test]
#[ignore = "needs real root"]
fn real_root_programs_give_privileges_on_request() -> TestResult {
    let test = "real_root_programs_give_privileges_on_request";
    in_namespaces(test, As::RealRoot, check_new_privileges)
}

/// The sysctl belongs to the PID namespace, so the host's stays as it is.
#[test]
#[ignore = "needs real root"]
fn real_root_containers_start_without_executable_memory() -> TestResult {
    let test = "real_root_containers_start_without_executable_memory";
    in_namespaces(test, As::RealRoot, |rt, tmp| {
        let namespace = |pid: &str| fs::read_link(format!("/proc/{pid}/ns/pid"));
        assert!(std::process::id() < 100 && namespace("self")? == namespace("1")?);
        fs::write("/proc/sys/vm/memfd_noexec", "2")?;
        // SAFETY: the name ends in NUL.
        let refused = unsafe { libc::memfd_create(c"test".as_ptr(), 0x10) };
        assert_eq!(refused, -1);
        let layer = tmp.join("layer");
        fs::create_dir(&layer)?;
        let out = output_of(rt, shell_container("web", layer, None, "echo works"))?;
        assert_eq!(out, "works\n");
        Ok(())
    })
}

/// There is only one ID, so all files belong to the user and it cannot be protected from any.
#[test]
fn containers_run_as_another_user_in_a_user_namespace() -> TestResult {
    let test = "containers_run_as_another_user_in_a_user_namespace";
    in_namespaces(test, As::NamespaceUser, |rt, tmp| {
        let layer = tmp.join("layer");
        unpack(
            &layer,
            &[
                Item {
                    path: "etc/passwd",
                    data: PASSWD,
                    ..FILE
                },
                Item {
                    path: "home/app/private",
                    mode: 0o600,
                    data: b"secret\n",
                    ..FILE
                },
            ],
        )?;
        run_as_app(rt, layer).map(|_| ())
    })
}

fn check_owners_and_users(rt: &LinuxContainerRuntime, tmp: &Path) -> TestResult {
    let layer = tmp.join("layer");
    let app = (101, 102);
    let caps = capabilities(NET_BIND_SERVICE);
    unpack(
        &layer,
        &[
            Item {
                path: "etc/passwd",
                data: PASSWD,
                ..FILE
            },
            Item {
                path: "etc/group",
                data: b"app:x:102:\nlogs:x:7:app\n",
                ..FILE
            },
            Item {
                path: "home/app",
                owner: app,
                mode: 0o700,
                ..DIR
            },
            Item {
                path: "home/app/private",
                owner: app,
                mode: 0o600,
                data: b"secret\n",
                ..FILE
            },
            Item {
                path: "pipe",
                kind: EntryType::Fifo,
                owner: app,
                mode: 0o600,
                ..FILE
            },
            Item {
                path: "tool",
                owner: app,
                mode: 0o2755,
                capabilities: &caps,
                ..FILE
            },
        ],
    )?;
    for (path, mode) in [
        ("home/app", 0o700),
        ("home/app/private", 0o600),
        ("pipe", 0o600),
        ("tool", 0o2755),
    ] {
        let meta = fs::symlink_metadata(layer.join(path))?;
        assert_eq!(
            (meta.uid(), meta.gid(), meta.mode() & 0o7777),
            (101, 102, mode),
            "{path}"
        );
    }
    // Changing the owner would have cleared them.
    assert_eq!(xattr(&layer.join("tool"), "security.capability")?, caps);

    let out = run_as_app(rt, layer.clone())?;
    assert!(out.contains("passwd is protected"), "{out}");
    let out = output_of(
        rt,
        shell_container(
            "groups",
            layer,
            Some("app"),
            "grep Groups /proc/self/status",
        ),
    )?;
    assert_eq!(out.trim_end(), "Groups:\t7");
    Ok(())
}

#[test]
fn owners_are_kept_and_users_switched_in_a_user_namespace() -> TestResult {
    let test = "owners_are_kept_and_users_switched_in_a_user_namespace";
    in_namespaces(test, As::NamespaceRootWithIds, check_owners_and_users)
}

#[test]
#[ignore = "needs real root"]
fn real_root_owners_are_kept_and_users_switched() -> TestResult {
    in_namespaces(
        "real_root_owners_are_kept_and_users_switched",
        As::RealRoot,
        check_owners_and_users,
    )
}

#[test]
#[ignore = "needs real root"]
fn real_root_containers_cannot_use_devices_or_capabilities_of_an_image() -> TestResult {
    let test = "real_root_containers_cannot_use_devices_or_capabilities_of_an_image";
    in_namespaces(test, As::RealRoot, |rt, tmp| {
        check_program_with_capabilities(rt, tmp)?;
        let layer = tmp.join("devices");
        let zero = Item {
            path: "zero",
            kind: EntryType::Char,
            mode: 0o666,
            device: (1, 5),
            ..FILE
        };
        assert_eq!(unpack(&layer, &[zero])?, []);
        let script = "[ -c /zero ] && echo exists; head -c 1 /zero > /dev/null || echo refused; \
            head -c 1 /dev/zero > /dev/null && echo dev works";
        let out = output_of(rt, shell_container("devices", layer, None, script))?;
        assert!(out.contains("Permission denied"), "{out}");
        for line in ["exists", "refused", "dev works"] {
            assert!(out.lines().any(|l| l == line), "no {line:?} in {out}");
        }
        Ok(())
    })
}

/// Owners that cannot be represented must not silently become root.
#[test]
fn owners_that_are_not_mapped_are_refused() -> TestResult {
    in_namespaces(
        "owners_that_are_not_mapped_are_refused",
        As::NamespaceRoot,
        |_, tmp| {
            let item = Item {
                path: "tool",
                owner: (101, 102),
                mode: 0o4755,
                ..FILE
            };
            let err = unpack(&tmp.join("layer"), &[item])
                .err()
                .ok_or("the layer was unpacked")?;
            assert!(err.to_string().contains("101:102 is not mapped"), "{err}");
            Ok(())
        },
    )
}

/// The daemon's umask must not reach its containers, nor what is made for them.
fn check_umask(rt: &LinuxContainerRuntime, tmp: &Path) -> TestResult {
    // SAFETY: umask has no preconditions, and this process runs nothing but this test.
    unsafe { libc::umask(0o077) };
    let layer = tmp.join("layer");
    // The archive has no entries for the directories. Their modes are compared, as there may be no
    // second user here to enter them.
    unpack(
        &layer,
        &[Item {
            path: "srv/data/file",
            data: b"readable\n",
            ..FILE
        }],
    )?;
    let source = tmp.join("mounted");
    fs::write(&source, "mounted\n")?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o644))?;
    let script = "umask; stat -c %a / /srv /srv/data /new /new/dir; cat /srv/data/file /new/dir/file; echo ready; exec sleep 60";
    let mut cfg = shell_container("umask", layer, None, script);
    cfg.mounts.push(MountSpec {
        destination: "/new/dir/file".to_string(),
        fs_type: "bind".to_string(),
        source: source.display().to_string(),
        options: vec!["bind".to_string()],
    });
    rt.run_container(cfg)?;
    let (stdout, stderr) = rt.container_log_paths("umask")?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut out = String::new();
    while !out.contains("ready") && Instant::now() < deadline {
        sleep(Duration::from_millis(20));
        out = fs::read_to_string(&stdout)? + &fs::read_to_string(&stderr)?;
    }
    assert_eq!(
        out,
        "0022\n755\n755\n755\n755\n755\nreadable\nmounted\nready\n"
    );
    let exec = rt.exec_in_container(
        "umask",
        ExecSpec {
            args: ["/bin/sh", "-c", "umask"].map(String::from).to_vec(),
            timeout: Some(Duration::from_secs(20)),
            ..ExecSpec::default()
        },
    )?;
    assert_eq!(String::from_utf8(exec.stdout)?, "0022\n");
    rt.delete_container("umask", true)?;
    Ok(())
}

#[test]
fn a_strict_umask_does_not_reach_containers() -> TestResult {
    let test = "a_strict_umask_does_not_reach_containers";
    in_namespaces(test, As::NamespaceRoot, check_umask)
}

/// Devices from a mount without `nodev`, so that only the device cgroup is in the way.
#[test]
#[ignore = "needs real root"]
fn real_root_containers_can_only_open_the_usual_devices() -> TestResult {
    let test = "real_root_containers_can_only_open_the_usual_devices";
    in_namespaces(test, As::RealRoot, |rt, tmp| {
        let run = |program: &str, args: &[&str]| -> TestResult {
            let status = Command::new(program).args(args).status()?;
            assert!(status.success(), "{program} {args:?}");
            Ok(())
        };
        let nodes = tmp.join("nodes");
        fs::create_dir(&nodes)?;
        let dir = nodes.to_str().ok_or("the path is not UTF-8")?;
        run("mount", &["-t", "tmpfs", "nodes", dir])?;
        run("mknod", &[&format!("{dir}/zero"), "c", "1", "5"])?;
        // No driver has this number, so without a filter the error is another one.
        run("mknod", &[&format!("{dir}/other"), "c", "300", "77"])?;

        let layer = tmp.join("layer");
        fs::create_dir(&layer)?;
        let script = "head -c 1 /nodes/zero > /dev/null && echo zero works; \
            head -c 1 /nodes/other; head -c 1 /dev/urandom > /dev/null && echo dev works";
        let mut container = shell_container("device-filter", layer, None, script);
        container.mounts.push(MountSpec {
            destination: "/nodes".to_string(),
            fs_type: "bind".to_string(),
            source: dir.to_string(),
            options: vec!["rbind".to_string()],
        });
        let mut allowed = container.clone();
        allowed.id = "device-rule".to_string();
        allowed.device_rules = rules_for_host_device(&nodes.join("other"), DeviceAccess::ALL)?;

        let out = output_of(rt, container)?;
        rt.delete_container("device-filter", true)?;
        for part in ["zero works", "Operation not permitted", "dev works"] {
            assert!(out.contains(part), "no {part:?} in {out}");
        }
        // Past the filter, there is no driver.
        let out = output_of(rt, allowed)?;
        rt.delete_container("device-rule", true)?;
        assert!(out.contains("No such device"), "{out}");
        Ok(())
    })
}

/// A program cannot be attached to a directory that is no cgroup.
#[test]
#[ignore = "needs real root"]
fn real_root_containers_do_not_start_without_a_device_filter() -> TestResult {
    let test = "real_root_containers_do_not_start_without_a_device_filter";
    in_namespaces(test, As::RealRoot, |rt, tmp| {
        let mounted = Command::new("mount")
            .args(["-t", "tmpfs", "cgroup", "/sys/fs/cgroup"])
            .status()?;
        assert!(mounted.success());
        let layer = tmp.join("layer");
        fs::create_dir(&layer)?;
        let mut container = shell_container("filtered", layer, None, "echo runs");
        let err = rt
            .run_container(container.clone())
            .err()
            .ok_or("it was created")?;
        assert!(
            err.to_string().contains("cannot restrict the devices"),
            "{err}"
        );
        assert!(rt.inspect_container("filtered").is_err());

        // One that may use all devices loses nothing.
        container.device_rules = vec![DeviceRule {
            allow: true,
            kind: None,
            major: None,
            minor: None,
            access: DeviceAccess::ALL,
        }];
        assert_eq!(output_of(rt, container)?, "runs\n");
        Ok(())
    })
}

/// A bundle with a user namespace of its own, whose process has another group besides its main one.
fn check_groups_in_a_new_user_namespace(rt: &LinuxContainerRuntime, tmp: &Path) -> TestResult {
    let bundle = tmp.join("bundle");
    fs::create_dir_all(bundle.join("rootfs"))?;
    let script = "grep Groups /proc/self/status; echo ready; exec sleep 60";
    let cfg = shell_container("grouped", tmp.to_path_buf(), None, script);
    let spec = OciSpec::from_image_and_config(&cfg, bundle.join("rootfs"))?;
    let mut json = serde_json::to_value(&spec)?;
    json["process"]["user"]["additionalGids"] = serde_json::json!([7]);
    // The range of the first ID ends there in the namespace that this may run in.
    let ids = serde_json::json!([{ "containerID": 0, "hostID": 0, "size": 1 },
        { "containerID": 1, "hostID": 1, "size": 99 }]);
    json["linux"]["uidMappings"] = ids.clone();
    json["linux"]["gidMappings"] = ids;
    let namespaces = json["linux"]["namespaces"].as_array_mut();
    let namespaces = namespaces.ok_or("no namespaces")?;
    namespaces.push(serde_json::json!({ "type": "user" }));
    fs::write(bundle.join("config.json"), json.to_string())?;
    rt.create_from_bundle(CreateFromBundleOpts {
        id: "grouped".to_string(),
        bundle,
        pid_file: None,
        console_socket: None,
        systemd_cgroup: false,
        inherit_stdio: false,
        no_pivot: false,
        allow_privilege_escalation: false,
    })?;
    rt.start_container("grouped")?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let out = loop {
        let out = rt.container_logs("grouped")?;
        if out.contains("ready") || Instant::now() > deadline {
            break out;
        }
        sleep(Duration::from_millis(20));
    };
    rt.kill_container("grouped", 9, false)?;
    assert_eq!(out, "Groups:\t7 \nready\n");
    Ok(())
}

#[test]
fn groups_work_in_a_new_user_namespace() -> TestResult {
    let test = "groups_work_in_a_new_user_namespace";
    let body = check_groups_in_a_new_user_namespace;
    in_namespaces(test, As::NamespaceRootWithIds, body)
}

#[test]
#[ignore = "needs real root"]
fn real_root_groups_work_in_a_new_user_namespace() -> TestResult {
    let test = "real_root_groups_work_in_a_new_user_namespace";
    in_namespaces(test, As::RealRoot, check_groups_in_a_new_user_namespace)
}

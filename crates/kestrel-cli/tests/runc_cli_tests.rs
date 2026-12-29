use std::fs;
use std::process::Command;
use tempfile::TempDir;

/// containerd reports the last error it finds in the log.
#[test]
fn errors_are_written_to_the_log() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let log = tmp.path().join("log.json");
    let bundle = tmp.path().join("bundle");
    fs::create_dir(&bundle)?;
    fs::write(
        bundle.join("config.json"),
        r#"{ "process": { "args": ["/bin/true"], "apparmorProfile": "mine" }, "root": { "path": "rootfs" } }"#,
    )?;
    let run = |format: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kestrel-runc"))
            .args(["--simulate", "--root"])
            .arg(tmp.path().join("root"))
            .arg("--log")
            .arg(&log)
            .args(["--log-format", format])
            .args(args)
            .current_dir(&bundle)
            .output()
    };

    let exec = run("json", &["exec", "--detach", "no-such-container", "true"])?;
    assert_eq!(exec.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&exec.stderr).contains("no-such-container"));
    assert_eq!(run("json", &["create", "c1"])?.status.code(), Some(1));
    let written = fs::read_to_string(&log)?;
    let lines: Vec<serde_json::Value> = written
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(lines.len(), 2, "{written}");
    for (line, named) in lines.iter().zip(["no-such-container", "apparmorProfile"]) {
        assert_eq!(line["level"], "error");
        assert!(
            line["msg"].as_str().is_some_and(|msg| msg.contains(named)),
            "{line}"
        );
    }

    // Success adds nothing, and an unknown format is an error.
    assert!(run("json", &["list"])?.status.success());
    assert_eq!(fs::read_to_string(&log)?, written);
    assert_eq!(run("xml", &["list"])?.status.code(), Some(1));

    fs::remove_file(&log)?;
    run("text", &["state", "no-such-container"])?;
    let written = fs::read_to_string(&log)?;
    assert!(
        written.starts_with("time=\"") && written.contains(" level=error msg=\""),
        "{written}"
    );
    Ok(())
}

#[test]
fn kestrel_runc_full_containerd_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_kestrel-runc");
    let tmp = TempDir::new()?;
    let root = tmp.path().join("runc-root");
    let bundle = tmp.path().join("bundle");
    let rootfs = bundle.join("rootfs");
    fs::create_dir_all(&rootfs)?;
    fs::write(rootfs.join("keep.txt"), "bundle-rootfs-intact")?;

    let config_json = r#"{
        "ociVersion": "1.0.2",
        "process": {
            "args": ["/bin/sleep", "60"],
            "cwd": "/"
        },
        "root": { "path": "rootfs", "readonly": false },
        "linux": {
            "cgroupsPath": "/kubepods/burstable/pod-test/ctr-test",
            "resources": {
                "memory": { "limit": 67108864 }
            }
        },
        "annotations": {
            "io.kubernetes.cri.image-name": "alpine:3.20"
        }
    }"#;
    fs::write(bundle.join("config.json"), config_json)?;
    let pid_file = tmp.path().join("ctr-test.pid");

    // features
    let feat = Command::new(bin).arg("features").output()?;
    assert!(feat.status.success());
    let feat_json: serde_json::Value = serde_json::from_slice(&feat.stdout)?;
    assert_eq!(feat_json["linux"]["cgroup"]["v2"], true);

    // version
    let ver = Command::new(bin).arg("version").output()?;
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("spec: 1.0.2"));

    // create
    let create = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["create", "--bundle"])
        .arg(&bundle)
        .arg("--pid-file")
        .arg(&pid_file)
        .arg("ctr-test")
        .output()?;
    assert!(
        create.status.success(),
        "create stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let pid_str = fs::read_to_string(&pid_file)?;
    let pid: u32 = pid_str.trim().parse()?;
    assert!(pid > 0);

    // state == created
    let state_out = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["state", "ctr-test"])
        .output()?;
    assert!(state_out.status.success());
    let state_json: serde_json::Value = serde_json::from_slice(&state_out.stdout)?;
    assert_eq!(state_json["status"], "created");
    assert_eq!(state_json["pid"], pid);

    // start
    let start_out = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["start", "ctr-test"])
        .output()?;
    assert!(start_out.status.success());

    // state == running
    let state_run = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["state", "ctr-test"])
        .output()?;
    let state_run_json: serde_json::Value = serde_json::from_slice(&state_run.stdout)?;
    assert_eq!(state_run_json["status"], "running");

    // exec
    let exec_out = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["exec", "ctr-test", "echo", "hello-runc"])
        .output()?;
    assert!(exec_out.status.success());
    assert_eq!(String::from_utf8_lossy(&exec_out.stdout), "hello-runc\n");

    // exec as containerd runs it
    let exec_pid = tmp.path().join("exec.pid");
    let exec = |flags: &[&str]| {
        Command::new(bin)
            .args(["--simulate", "--root"])
            .arg(&root)
            .args(["exec", "--pid-file"])
            .arg(&exec_pid)
            .args(flags)
            .args(["ctr-test", "false"])
            .status()
    };
    assert_eq!(exec(&[])?.code(), Some(1));
    fs::remove_file(&exec_pid)?;
    assert_eq!(exec(&["--detach"])?.code(), Some(0));
    assert!(fs::read_to_string(&exec_pid)?.parse::<u32>()? > 0);
    // Rejected as by runc: a terminal nobody holds, and a socket nothing is sent to.
    assert_eq!(exec(&["--detach", "--tty"])?.code(), Some(1));
    assert_eq!(exec(&["--console-socket", "x.sock"])?.code(), Some(1));

    // list --format json
    let list_out = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["list", "--format", "json"])
        .output()?;
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(list_json.as_array().map(Vec::len), Some(1));

    // kill
    let kill_out = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["kill", "ctr-test", "SIGTERM"])
        .output()?;
    assert!(kill_out.status.success());

    // delete
    let del_out = Command::new(bin)
        .args(["--simulate", "--root"])
        .arg(&root)
        .args(["delete", "ctr-test"])
        .output()?;
    assert!(del_out.status.success());

    // External bundle rootfs preserved.
    assert_eq!(
        fs::read_to_string(rootfs.join("keep.txt"))?,
        "bundle-rootfs-intact"
    );
    Ok(())
}

#[test]
fn privilege_escalation_can_be_allowed_by_option_or_environment(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    fs::write(
        tmp.path().join("config.json"),
        r#"{ "process": { "args": ["/bin/true"] }, "root": { "path": "rootfs" } }"#,
    )?;
    let root = tmp.path().join("root");
    for (id, option, variable, expected) in [
        ("neither", false, None, false),
        ("off", false, Some("0"), false),
        ("option", true, None, true),
        ("variable", false, Some("1"), true),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kestrel-runc"));
        command.env_remove("KESTREL_ALLOW_PRIVILEGE_ESCALATION");
        command.args(["--simulate", "--root"]).arg(&root);
        if option {
            command.arg("--allow-privilege-escalation");
        }
        if let Some(value) = variable {
            command.env("KESTREL_ALLOW_PRIVILEGE_ESCALATION", value);
        }
        let out = command
            .args(["create", "--bundle"])
            .arg(tmp.path())
            .arg(id)
            .output()?;
        assert!(out.status.success(), "{out:?}");
        let state = fs::read_to_string(root.join("containers").join(id).join("state.json"))?;
        let state: serde_json::Value = serde_json::from_str(&state)?;
        assert_eq!(state["allowPrivilegeEscalation"] == true, expected, "{id}");
    }
    Ok(())
}

/// Runs a real container, in a cgroup that systemd hands to us and new namespaces, so without root.
#[cfg(target_os = "linux")]
#[test]
fn kestrel_runc_controls_a_real_container() -> Result<(), Box<dyn std::error::Error>> {
    // The processes that are in the way have to leave the cgroup before it can have children.
    const OUTSIDE: &str = r#"
        set -e
        export C=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
        mkdir $C/outside $C/inside
        for pid in $(cat $C/cgroup.procs); do echo $pid > $C/outside/cgroup.procs 2>/dev/null || true; done
        echo "+memory +pids +cpu" > $C/cgroup.subtree_control
        if [ "$1" = check ]; then exit 0; fi
        exec unshare --user --map-root-user --mount --pid --fork --kill-child --mount-proc bash -c '
            echo 0 > $C/inside/cgroup.procs && exec unshare --cgroup bash -c "$0" "$@"' "$@"
    "#;
    const INSIDE: &str = r#"
        set -eu
        runc() { "$BIN" --root "$DIR/state" "$@"; }
        fail() { echo "FAILED: $*" >&2; exit 1; }
        count() { wc -l < "$DIR/bundle/rootfs/count"; }
        mount -t tmpfs tmpfs /sys/fs/cgroup
        mount -t cgroup2 cgroup2 /sys/fs/cgroup
        mkdir /sys/fs/cgroup/init
        echo 0 > /sys/fs/cgroup/init/cgroup.procs

        runc create --bundle "$DIR/bundle" c1 < /dev/null > /dev/null 2> "$DIR/err" || fail "$(cat "$DIR/err")"
        runc start c1
        cgroup=/sys/fs/cgroup/pod/ctr
        for _ in $(seq 100); do [ -s "$DIR/bundle/rootfs/count" ] && break; sleep 0.05; done
        [ "$(cat $cgroup/memory.max)" = 67108864 ] || fail "memory limit"

        runc pause c1
        grep -q "frozen 1" $cgroup/cgroup.events || fail "not frozen"
        before=$(count); sleep 0.3
        [ "$before" = "$(count)" ] || fail "runs while paused"
        runc state c1 | grep -q '"status": "paused"' || fail "state of a paused container"
        timeout 5 "$BIN" --root "$DIR/state" exec c1 /bin/true 2> "$DIR/err" && fail "exec while paused"
        grep -q paused "$DIR/err" || fail "exec while paused: $(cat "$DIR/err")"
        runc resume c1
        for _ in $(seq 100); do [ "$before" != "$(count)" ] && break; sleep 0.05; done
        [ "$before" != "$(count)" ] || fail "does not go on"
        runc state c1 | grep -q '"status": "running"' || fail "state after resuming"

        pid=$(head -1 $cgroup/cgroup.procs)
        runc ps c1 | grep -qx "$pid" || fail "ps"
        runc ps --format json c1 | grep -q "\[$pid" || fail "ps --format json"
        echo '{"memory":{"limit":33554432},"pids":{"limit":50}}' | runc update -r - c1
        [ "$(cat $cgroup/memory.max) $(cat $cgroup/pids.max)" = "33554432 50" ] || fail "update"
        runc events --stats c1 | grep -q '"limit":33554432' || fail "events --stats"
        [ "$(timeout 2 "$BIN" --root "$DIR/state" events --interval 200ms c1 | wc -l)" -ge 2 ] || fail "events"

        runc pause c1
        runc kill c1 KILL
        for _ in $(seq 100); do runc state c1 | grep -q stopped && break; sleep 0.05; done
        runc pause c1 2> /dev/null && fail "paused a stopped container"
        runc delete c1
        [ ! -e $cgroup ] || fail "the cgroup is left"

        # The container has the caller's own streams.
        sed -i 's/while.*done/read line; echo got $line; echo problem >\&2/' "$DIR/bundle/config.json"
        echo typed > "$DIR/in"
        runc create --bundle "$DIR/bundle" c2 < "$DIR/in" > "$DIR/out" 2> "$DIR/err" || fail "$(cat "$DIR/err")"
        runc start c2
        for _ in $(seq 100); do grep -q problem "$DIR/err" && break; sleep 0.05; done
        [ "$(cat "$DIR/out") $(cat "$DIR/err")" = "got typed problem" ] || fail "streams"
        for _ in $(seq 100); do runc state c2 | grep -q stopped && break; sleep 0.05; done
        runc delete c2
        echo ALL-DONE
    "#;
    let outside = |args: &[&str]| {
        let mut command = Command::new("systemd-run");
        command.args([
            "--user",
            "--scope",
            "--quiet",
            "-p",
            "Delegate=yes",
            "bash",
            "-c",
            OUTSIDE,
            "_",
        ]);
        command.args(args);
        command
    };
    let unshare = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "true"])
        .status();
    if !unshare.is_ok_and(|s| s.success())
        || !outside(&["check"]).status().is_ok_and(|s| s.success())
    {
        eprintln!("SKIPPED: needs user namespaces and a cgroup from systemd");
        return Ok(());
    }

    let tmp = TempDir::new()?;
    let bundle = tmp.path().join("bundle");
    let mut mounts =
        vec![serde_json::json!({"destination": "/proc", "type": "proc", "source": "proc"})];
    for dir in ["/bin", "/usr", "/lib", "/lib64"] {
        if std::path::Path::new(dir).exists() {
            fs::create_dir_all(bundle.join("rootfs").join(&dir[1..]))?;
            mounts.push(serde_json::json!({
                "destination": dir, "type": "bind", "source": dir, "options": ["rbind", "ro"],
            }));
        }
    }
    let config = serde_json::json!({
        "ociVersion": "1.0.2",
        "process": {
            "args": ["/bin/sh", "-c", "while :; do echo x >> /count; sleep 0.02; done"],
            "cwd": "/",
            "env": ["PATH=/bin:/usr/bin"],
        },
        "root": { "path": "rootfs" },
        "mounts": mounts,
        "linux": {
            "namespaces": [{"type": "pid"}, {"type": "mount"}, {"type": "network"}],
            "cgroupsPath": "/pod/ctr",
            "resources": { "memory": { "limit": 67_108_864 } },
        },
    });
    fs::write(bundle.join("config.json"), config.to_string())?;
    let output = outside(&[INSIDE])
        .env("BIN", env!("CARGO_BIN_EXE_kestrel-runc"))
        .env("DIR", tmp.path())
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("ALL-DONE"),
        "{text}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// The runtime starts these programs anew as its helper, which must happen before anything else.
#[cfg(target_os = "linux")]
#[test]
fn programs_can_be_the_helper() -> Result<(), Box<dyn std::error::Error>> {
    for program in [
        env!("CARGO_BIN_EXE_kestrel"),
        env!("CARGO_BIN_EXE_kestrel-runc"),
    ] {
        // Without its socket.
        let out = Command::new(program)
            .args(["kestrel-container-helper", "c1"])
            .stdin(std::process::Stdio::null())
            .output()?;
        assert_eq!(out.status.code(), Some(126));
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("[kestrel] "),
            "{out:?}"
        );
    }
    Ok(())
}

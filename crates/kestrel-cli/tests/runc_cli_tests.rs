use std::fs;
use std::process::Command;
use tempfile::TempDir;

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

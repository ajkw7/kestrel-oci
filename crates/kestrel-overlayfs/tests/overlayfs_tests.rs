use kestrel_overlayfs::{
    escape_mount_path, inspect_upper_diff, OverlayError, OverlayLayout, OverlayManager,
    SimulatedOverlayBackend, UpperDiffKind,
};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[test]
fn formats_and_escapes_mount_options() -> Result<(), OverlayError> {
    let mut layout = OverlayLayout::new(
        PathBuf::from("/var/lib/kestrel/c1"),
        vec![
            PathBuf::from("/layers/top"),
            PathBuf::from("/layers/mid:1,2"),
            PathBuf::from("/layers/base"),
        ],
    );
    // Keep POSIX forward slashes on Windows hosts when verifying Linux mount(2) syntax.
    layout.upper_dir = PathBuf::from("/var/lib/kestrel/c1/upper");
    layout.work_dir = PathBuf::from("/var/lib/kestrel/c1/work");
    let opts = layout.build_mount_options()?;
    assert_eq!(
        opts,
        "lowerdir=/layers/top:/layers/mid\\:1\\,2:/layers/base,upperdir=/var/lib/kestrel/c1/upper,workdir=/var/lib/kestrel/c1/work"
    );
    assert_eq!(escape_mount_path(Path::new("/a:b,c")), "/a\\:b\\,c");

    let empty = OverlayLayout::new(PathBuf::from("/tmp/c"), Vec::new());
    assert!(matches!(
        empty.build_mount_options(),
        Err(OverlayError::EmptyLowerDirs)
    ));
    Ok(())
}

#[test]
fn a_repeated_layer_is_mounted_once() -> Result<(), OverlayError> {
    let layers = ["/empty", "/top", "/empty", "/base", "/top"];
    let layout = OverlayLayout::new("/c".into(), layers.map(PathBuf::from).to_vec());
    let options = layout.build_mount_options()?;
    let lower = options.split(',').next();
    assert_eq!(lower, Some("lowerdir=/empty:/top:/base"));
    Ok(())
}

#[test]
fn simulated_overlay_handles_overrides_and_whiteouts() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let base_layer = tmp.path().join("layer_base");
    let top_layer = tmp.path().join("layer_top");
    let mount_base = tmp.path().join("container_ovl");

    fs::create_dir_all(base_layer.join("etc"))?;
    fs::write(base_layer.join("etc/version"), "1.0")?;
    fs::write(base_layer.join("etc/remove_me"), "gone")?;
    fs::create_dir_all(base_layer.join("opt/app"))?;
    fs::write(base_layer.join("opt/app/old.txt"), "old")?;

    fs::create_dir_all(top_layer.join("etc"))?;
    fs::write(top_layer.join("etc/version"), "2.0")?;
    fs::write(top_layer.join("etc/.wh.remove_me"), "")?;
    fs::create_dir_all(top_layer.join("opt/app"))?;
    fs::write(top_layer.join("opt/app/.wh..wh..opq"), "")?;
    fs::write(top_layer.join("opt/app/new.txt"), "new")?;

    let manager = OverlayManager::new(SimulatedOverlayBackend);
    // Topmost layer first.
    let layout = manager.prepare_and_mount(mount_base.clone(), vec![top_layer, base_layer])?;

    assert_eq!(
        fs::read_to_string(layout.merged_dir.join("etc/version"))?,
        "2.0"
    );
    assert!(!layout.merged_dir.join("etc/remove_me").exists());
    assert!(!layout.merged_dir.join("opt/app/old.txt").exists());
    assert_eq!(
        fs::read_to_string(layout.merged_dir.join("opt/app/new.txt"))?,
        "new"
    );

    // Populate upperdir diff entries and inspect.
    fs::create_dir_all(layout.upper_dir.join("var/log"))?;
    fs::write(layout.upper_dir.join("var/log/app.log"), "hello")?;
    fs::write(layout.upper_dir.join("var/.wh.stale"), "")?;
    fs::write(layout.upper_dir.join("var/log/.wh..wh..opq"), "")?;

    let diff = inspect_upper_diff(&layout.upper_dir)?;
    assert!(diff.iter().any(
        |e| e.kind == UpperDiffKind::AddedOrModified && e.path == Path::new("var/log/app.log")
    ));
    assert!(diff
        .iter()
        .any(|e| e.kind == UpperDiffKind::Deleted && e.path == Path::new("var/stale")));
    assert!(diff
        .iter()
        .any(|e| e.kind == UpperDiffKind::OpaqueDir && e.path == Path::new("var/log")));

    manager.unmount_and_cleanup(&layout)?;
    assert!(!mount_base.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn simulated_overlay_honors_kernel_whiteouts() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let base = tmp.path().join("base");
    let top = tmp.path().join("top");
    fs::create_dir(&base)?;
    fs::create_dir(&top)?;
    fs::write(base.join("gone"), "x")?;
    fs::write(base.join("kept"), "x")?;
    // Kernels since 5.8 let unprivileged users create the 0:0 whiteout device.
    let made = std::process::Command::new("mknod")
        .arg(top.join("gone"))
        .args(["c", "0", "0"])
        .status()?;
    assert!(made.success(), "mknod failed");

    let layout = OverlayManager::new(SimulatedOverlayBackend)
        .prepare_and_mount(tmp.path().join("ovl"), vec![top, base])?;
    assert!(!layout.merged_dir.join("gone").exists());
    assert!(layout.merged_dir.join("kept").exists());
    Ok(())
}

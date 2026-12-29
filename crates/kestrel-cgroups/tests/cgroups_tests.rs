use kestrel_cgroups::{
    cpu_millis_to_quota, parse_cpu_millis, parse_memory_bytes, CgroupError, CgroupManager,
    IoDeviceLimit, ResourceLimits, DEFAULT_CPU_PERIOD_US,
};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

#[test]
fn parses_cpu_quantities() -> Result<(), CgroupError> {
    assert_eq!(parse_cpu_millis("500m")?, 500);
    assert_eq!(parse_cpu_millis("250m")?, 250);
    assert_eq!(parse_cpu_millis("1")?, 1000);
    assert_eq!(parse_cpu_millis("1.5")?, 1500);
    assert_eq!(parse_cpu_millis("0.25")?, 250);
    assert_eq!(
        cpu_millis_to_quota(500, DEFAULT_CPU_PERIOD_US)?,
        (50_000, 100_000)
    );
    assert!(parse_cpu_millis("").is_err());
    assert!(parse_cpu_millis("0m").is_err());
    assert!(parse_cpu_millis("-1").is_err());
    Ok(())
}

#[test]
fn parses_memory_quantities() -> Result<(), CgroupError> {
    assert_eq!(parse_memory_bytes("1048576")?, 1_048_576);
    assert_eq!(parse_memory_bytes("128Ki")?, 128 * 1024);
    assert_eq!(parse_memory_bytes("256Mi")?, 256 * 1024 * 1024);
    assert_eq!(parse_memory_bytes("1Gi")?, 1024 * 1024 * 1024);
    assert_eq!(parse_memory_bytes("1Ti")?, 1024u64 * 1024 * 1024 * 1024);
    assert_eq!(parse_memory_bytes("512M")?, 512_000_000);
    assert_eq!(parse_memory_bytes("2G")?, 2_000_000_000);
    assert!(parse_memory_bytes("10Xb").is_err());
    assert!(parse_memory_bytes("Mi").is_err());
    Ok(())
}

#[test]
fn rejects_path_traversal_container_ids() {
    let mgr = CgroupManager::with_root("/tmp/fake", "kestrel.slice");
    assert!(mgr.container_path("../escape").is_err());
    assert!(mgr.container_path("a/b").is_err());
    assert!(mgr.container_path("..").is_err());
    assert!(mgr.container_path("").is_err());
    assert!(mgr.container_path("web-01_test.v1").is_ok());
}

#[test]
fn applies_block_io_settings() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mgr = CgroupManager::with_root(tmp.path(), "kestrel.slice");
    let device = |minor, wbps| IoDeviceLimit {
        major: 8,
        minor,
        rbps: None,
        wbps: Some(wbps),
        riops: None,
        wiops: None,
    };
    let limits = |weight| ResourceLimits {
        io_limits: vec![device(0, 1000), device(16, u64::MAX)],
        io_weight: Some(weight),
        ..ResourceLimits::default()
    };
    let dir = mgr.create("ctr-1", &limits(500))?;
    assert_eq!(
        fs::read_to_string(dir.join("io.max"))?,
        "8:0 wbps=1000\n8:16 wbps=max\n"
    );
    assert_eq!(fs::read_to_string(dir.join("io.weight"))?, "4950\n");
    for (weight, want) in [(10, "1\n"), (1000, "10000\n")] {
        mgr.apply_limits(&dir, &limits(weight))?;
        assert_eq!(fs::read_to_string(dir.join("io.weight"))?, want);
    }
    // Where the BFQ scheduler is available.
    fs::write(dir.join("io.bfq.weight"), "default 100\n")?;
    mgr.apply_limits(&dir, &limits(500))?;
    assert_eq!(fs::read_to_string(dir.join("io.bfq.weight"))?, "500\n");
    assert!(limits(9).validate().is_err());
    Ok(())
}

#[test]
fn finds_the_cgroup_that_a_process_has_moved_to() {
    let mgr = CgroupManager::with_root("/sys/fs/cgroup", "kestrel.slice");
    let dir = PathBuf::from("/sys/fs/cgroup/kestrel.slice/c1");
    let of = |text: &str| mgr.cgroup_within(&dir, text);
    assert_eq!(of("0::/kestrel.slice/c1\n"), Some(dir.clone()));
    assert_eq!(
        of("1:name=systemd:/x\n0::/kestrel.slice/c1/init.scope\n"),
        Some(dir.join("init.scope"))
    );
    for other in [
        "0::/kestrel.slice/c10",
        "0::/kestrel.slice",
        "0::/kestrel.slice/c1/../c2",
        "0::/../kestrel.slice/c1",
        "0::/",
        "",
    ] {
        assert_eq!(of(other), None, "{other}");
    }
}

#[test]
fn full_cgroup_v2_lifecycle_in_tempdir() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    fs::write(tmp.path().join("cgroup.controllers"), "cpu memory pids\n")?;

    let mgr = CgroupManager::with_root(tmp.path(), "kestrel.slice");
    let mut limits = ResourceLimits::from_k8s_spec(Some("500m"), Some("256Mi"), Some(64))?;
    limits.cpu_weight = Some(200);
    limits.memory_high_bytes = Some(200 * 1024 * 1024);
    limits.memory_swap_max_bytes = Some(0);
    limits.io_limits.push(IoDeviceLimit {
        major: 8,
        minor: 0,
        rbps: Some(10_485_760),
        wbps: Some(5_242_880),
        riops: None,
        wiops: None,
    });

    let cgroup_dir = mgr.create("ctr-1", &limits)?;
    assert_eq!(
        fs::read_to_string(tmp.path().join("cgroup.subtree_control"))?,
        "+cpu +memory +pids\n"
    );
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("cpu.max"))?,
        "50000 100000\n"
    );
    assert_eq!(fs::read_to_string(cgroup_dir.join("cpu.weight"))?, "200\n");
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("memory.max"))?,
        format!("{}\n", 256 * 1024 * 1024)
    );
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("memory.high"))?,
        format!("{}\n", 200 * 1024 * 1024)
    );
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("memory.swap.max"))?,
        "0\n"
    );
    assert_eq!(fs::read_to_string(cgroup_dir.join("pids.max"))?, "64\n");
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("io.max"))?,
        "8:0 rbps=10485760 wbps=5242880\n"
    );

    mgr.add_pid("ctr-1", 4242)?;
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("cgroup.procs"))?,
        "4242\n"
    );

    mgr.set_frozen("ctr-1", true)?;
    assert_eq!(fs::read_to_string(cgroup_dir.join("cgroup.freeze"))?, "1\n");

    mgr.kill_all("ctr-1")?;
    assert_eq!(fs::read_to_string(cgroup_dir.join("cgroup.kill"))?, "1\n");

    fs::write(
        cgroup_dir.join("cpu.stat"),
        "usage_usec 12000\nuser_usec 8000\nsystem_usec 4000\nnr_periods 10\nnr_throttled 2\nthrottled_usec 500\n",
    )?;
    fs::write(cgroup_dir.join("memory.current"), "67108864\n")?;
    fs::write(
        cgroup_dir.join("memory.events"),
        "low 0\noom 1\noom_kill 1\n",
    )?;
    fs::write(cgroup_dir.join("pids.current"), "7\n")?;

    let stats = mgr.read_stats("ctr-1")?;
    assert_eq!(stats.cpu_usage_usec, 12_000);
    assert_eq!(stats.cpu_user_usec, 8_000);
    assert_eq!(stats.cpu_system_usec, 4_000);
    assert_eq!(stats.nr_periods, 10);
    assert_eq!(stats.nr_throttled, 2);
    assert_eq!(stats.throttled_usec, 500);
    assert_eq!(stats.memory_current_bytes, 67_108_864);
    assert_eq!(stats.oom_events, 1);
    assert_eq!(stats.oom_kill_events, 1);
    assert_eq!(stats.pids_current, 7);

    mgr.destroy("ctr-1")?;
    assert!(!cgroup_dir.exists());
    Ok(())
}

#[test]
fn resolves_oci_cgroupfs_and_systemd_paths() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mgr = CgroupManager::with_root(tmp.path(), "kestrel.slice");

    // Empty falls back to default container path.
    assert_eq!(
        mgr.resolve_oci_cgroup_path("", false, "ctr-fallback")?,
        tmp.path().join("kestrel.slice").join("ctr-fallback")
    );

    // cgroupfs path.
    assert_eq!(
        mgr.resolve_oci_cgroup_path("/kubepods/burstable/pod123/ctr456", false, "fallback")?,
        tmp.path()
            .join("kubepods")
            .join("burstable")
            .join("pod123")
            .join("ctr456")
    );

    // Hierarchical systemd slice:prefix:name path.
    assert_eq!(
        mgr.resolve_oci_cgroup_path(
            "kubepods-burstable-pod123.slice:cri-containerd:ctr456",
            true,
            "fallback"
        )?,
        tmp.path()
            .join("kubepods.slice")
            .join("kubepods-burstable.slice")
            .join("kubepods-burstable-pod123.slice")
            .join("cri-containerd-ctr456.scope")
    );

    // Single-segment systemd slice.
    assert_eq!(
        mgr.resolve_oci_cgroup_path("system.slice:kestrel:abc", true, "fallback")?,
        tmp.path().join("system.slice").join("kestrel-abc.scope")
    );

    // Reject traversal attempts.
    assert!(mgr
        .resolve_oci_cgroup_path("/kubepods/../escape", false, "fallback")
        .is_err());
    assert!(mgr
        .resolve_oci_cgroup_path("kubepods.slice:cri:../bad", true, "fallback")
        .is_err());
    assert!(mgr
        .resolve_oci_cgroup_path("a\0b", false, "fallback")
        .is_err());
    Ok(())
}

#[test]
fn path_based_create_pids_and_destroy() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mgr = CgroupManager::with_root(tmp.path(), "kestrel.slice");
    let target = mgr.resolve_oci_cgroup_path("/kubepods/besteffort/pod1/c1", false, "c1")?;
    let limits = ResourceLimits::from_k8s_spec(Some("100m"), Some("32Mi"), Some(16))?;

    let created = mgr.create_at(&target, &limits)?;
    assert_eq!(created, target);
    assert!(created.join("memory.max").exists());

    mgr.add_pid_at(&created, 1234)?;
    assert_eq!(mgr.read_pids_at(&created)?, vec![1234]);

    mgr.destroy_at(&created)?;
    assert!(!created.exists());
    Ok(())
}

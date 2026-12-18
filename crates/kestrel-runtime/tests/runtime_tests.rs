use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ContainerConfig, Platform, StoredImageMetadata};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, ContainerStatus, NamespaceType, OciSpec,
    SimulatedContainerRuntime,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn sample_image(layer_dir: PathBuf) -> StoredImageMetadata {
    StoredImageMetadata {
        reference: "localhost:5000/demo/app:v1".to_string(),
        manifest_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
            .to_string(),
        config_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000002"
            .to_string(),
        layer_digests: vec![
            "sha256:0000000000000000000000000000000000000000000000000000000000000003".to_string(),
        ],
        lower_dirs: vec![layer_dir],
        total_size_bytes: 128,
        config: ContainerConfig {
            entrypoint: Some(vec!["/bin/app".to_string()]),
            cmd: Some(vec!["--serve".to_string()]),
            env: Some(vec!["MODE=prod".to_string()]),
            working_dir: Some("/app".to_string()),
            ..ContainerConfig::default()
        },
        platform: Platform::default(),
        pulled_at: "2026-12-19T00:00:00Z".to_string(),
    }
}

#[test]
fn builds_oci_spec_with_rootless_mappings() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ContainerCreateConfig {
        id: "web-01".to_string(),
        image: sample_image(PathBuf::from("/layers/l1")),
        command: None,
        args: Some(vec!["--port=9090".to_string()]),
        env: vec!["MODE=staging".to_string(), "PORT=9090".to_string()],
        cwd: None,
        hostname: Some("web-host".to_string()),
        resources: ResourceLimits::from_k8s_spec(Some("500m"), Some("128Mi"), Some(32))?,
        namespaces: ContainerCreateConfig::default_namespaces(),
        mounts: Vec::new(),
        readonly_rootfs: true,
        rootless: true,
        annotations: BTreeMap::new(),
    };

    let spec = OciSpec::from_image_and_config(&cfg, PathBuf::from("/tmp/merged"));
    assert_eq!(spec.oci_version, "1.0.2");
    assert_eq!(spec.hostname, "web-host");
    assert_eq!(spec.process.args, vec!["/bin/app", "--port=9090"]);
    assert_eq!(spec.process.cwd, "/app");
    assert!(spec.process.env.contains(&"MODE=staging".to_string()));
    assert!(!spec.process.env.contains(&"MODE=prod".to_string()));
    assert!(spec.root.readonly);
    assert!(spec
        .linux
        .namespaces
        .iter()
        .any(|n| n.ns_type == NamespaceType::User));
    assert_eq!(spec.linux.uid_mappings.len(), 1);
    assert_eq!(spec.linux.gid_mappings.len(), 1);
    Ok(())
}

#[test]
fn simulated_runtime_full_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let layer = tmp.path().join("layer0");
    fs::create_dir_all(layer.join("app"))?;
    fs::write(layer.join("app/hello.txt"), "hello-kestrel")?;

    let rt = SimulatedContainerRuntime::open(tmp.path().join("state"))?;
    let mut annotations = BTreeMap::new();
    annotations.insert("kestrel.io/workload".to_string(), "default/api".to_string());

    let state = rt.run_container(ContainerCreateConfig {
        id: "api-0".to_string(),
        image: sample_image(layer),
        command: None,
        args: None,
        env: vec!["FOO=bar".to_string()],
        cwd: None,
        hostname: Some("api-0".to_string()),
        resources: ResourceLimits::from_k8s_spec(Some("250m"), Some("64Mi"), Some(16))?,
        namespaces: ContainerCreateConfig::default_namespaces(),
        mounts: Vec::new(),
        readonly_rootfs: false,
        rootless: false,
        annotations,
    })?;

    assert_eq!(state.status, ContainerStatus::Running);
    assert!(state.pid.is_some());

    // OverlayFS merged rootfs contains image layer file.
    let merged = state.overlay_merged.as_ref().ok_or("missing overlay_merged")?;
    assert_eq!(fs::read_to_string(merged.join("app/hello.txt"))?, "hello-kestrel");

    // Cgroups v2 limit files were created.
    let cg = state.cgroup_path.as_ref().ok_or("missing cgroup_path")?;
    assert_eq!(fs::read_to_string(cg.join("cpu.max"))?, "25000 100000\n");
    assert_eq!(
        fs::read_to_string(cg.join("memory.max"))?,
        format!("{}\n", 64 * 1024 * 1024)
    );
    assert_eq!(fs::read_to_string(cg.join("pids.max"))?, "16\n");

    let stats = rt.container_stats("api-0")?;
    assert_eq!(stats.pids_current, 1);

    let logs = rt.container_logs("api-0")?;
    assert!(logs.contains("started container=api-0"));

    // Filter by annotation.
    let owned = rt
        .state_store()
        .list_by_annotation("kestrel.io/workload", "default/api")?;
    assert_eq!(owned.len(), 1);

    // Stop & delete cleans up cgroup & overlay directories.
    let stopped = rt.stop_container("api-0", 5)?;
    assert_eq!(stopped.status, ContainerStatus::Stopped);

    rt.delete_container("api-0", false)?;
    assert!(!cg.exists());
    assert!(!merged.exists());
    assert!(rt.list_containers(true)?.is_empty());
    Ok(())
}

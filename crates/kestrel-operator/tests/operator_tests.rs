use kestrel_oci::{ContainerConfig, ImageStore, MockImageFile, MockRegistry, RegistryClient};
use kestrel_operator::{
    crd_manifest_json, EnvVar, KubeClient, KubeConfig, MicroWorkload, MicroWorkloadSpec,
    MockKubeServer, NamespacePolicy, ReconcileAction, ReconcileConfig, Reconciler,
    ResourceRequirements, RestartPolicy, WorkloadPhase, FINALIZER_CLEANUP,
};
use kestrel_runtime::{ContainerRuntime, SimulatedContainerRuntime};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

#[tokio::test]
async fn end_to_end_operator_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    // Verify CRD manifest shape.
    let crd = crd_manifest_json();
    assert_eq!(crd["kind"], "CustomResourceDefinition");
    assert_eq!(crd["metadata"]["name"], "microworkloads.kestrel.io");

    // Start mock OCI registry and mock K8s API server.
    let (registry, reg_handle) = MockRegistry::start(false).await?;
    registry
        .publish_image(
            "acme/web",
            "v1",
            ContainerConfig {
                entrypoint: Some(vec!["/bin/web".to_string()]),
                ..ContainerConfig::default()
            },
            vec![vec![MockImageFile::text("app/version", "v1\n")]],
        )
        .await?;
    registry
        .publish_image(
            "acme/web",
            "v2",
            ContainerConfig {
                entrypoint: Some(vec!["/bin/web".to_string()]),
                ..ContainerConfig::default()
            },
            vec![vec![MockImageFile::text("app/version", "v2\n")]],
        )
        .await?;

    let (kube_srv, kube_handle) = MockKubeServer::start().await?;
    let kube = KubeClient::new(KubeConfig::from_url(kube_srv.base_url(), None));

    let tmp = TempDir::new()?;
    let store = ImageStore::open(tmp.path().join("images"))?;
    let runtime = Arc::new(SimulatedContainerRuntime::open(tmp.path().join("runtime"))?);
    let registry_client = RegistryClient::new().with_insecure_http(true);
    let reconciler = Reconciler::new(
        kube.clone(),
        registry_client,
        store,
        Arc::clone(&runtime),
        ReconcileConfig::default(),
    );

    // 1. Create MicroWorkload with replicas=2.
    let img_v1 = format!("{}/acme/web:v1", registry.registry_host());
    let img_v2 = format!("{}/acme/web:v2", registry.registry_host());
    let wl = MicroWorkload::new(
        "default",
        "web",
        MicroWorkloadSpec {
            image: img_v1,
            replicas: 2,
            command: None,
            args: None,
            env: vec![EnvVar {
                name: "ENV".to_string(),
                value: "dev".to_string(),
            }],
            hostname_prefix: Some("web-pod".to_string()),
            resources: ResourceRequirements {
                cpu: Some("250m".to_string()),
                memory: Some("128Mi".to_string()),
                pids_max: Some(32),
            },
            namespaces: NamespacePolicy::default(),
            restart_policy: RestartPolicy::Always,
            volumes: Vec::new(),
        },
    );
    kube.create_workload("default", &wl).await?;

    // First reconcile attaches finalizer.
    let act1 = reconciler.reconcile("default", "web").await?;
    assert_eq!(act1, ReconcileAction::RequeueImmediate);

    // Second reconcile pulls image & spawns 2 containers.
    let act2 = reconciler.reconcile("default", "web").await?;
    assert_eq!(act2, ReconcileAction::Done);

    let after_create = kube
        .get_workload("default", "web")
        .await?
        .ok_or("workload missing")?;
    assert!(after_create
        .metadata
        .finalizers
        .contains(&FINALIZER_CLEANUP.to_string()));
    let st = after_create.status.as_ref().ok_or("status missing")?;
    assert_eq!(st.phase, WorkloadPhase::Running);
    assert_eq!(st.ready_replicas, 2);
    assert_eq!(st.desired_replicas, 2);
    assert_eq!(st.observed_generation, 1);

    // Verify cgroup v2 limits & overlayfs files exist for spawned containers.
    let running = runtime.list_containers(false)?;
    assert_eq!(running.len(), 2);
    let cg_dir = running[0].cgroup_path.as_ref().ok_or("missing cgroup")?;
    assert_eq!(fs::read_to_string(cg_dir.join("cpu.max"))?, "25000 100000\n");
    let merged = running[0].overlay_merged.as_ref().ok_or("missing merged")?;
    assert_eq!(fs::read_to_string(merged.join("app/version"))?, "v1\n");

    // 2. Scale up 2 -> 3.
    let mut scaled = after_create.clone();
    scaled.spec.replicas = 3;
    kube.update_workload("default", &scaled).await?;
    reconciler.reconcile("default", "web").await?;
    assert_eq!(runtime.list_containers(false)?.len(), 3);

    // 3. Scale down 3 -> 1.
    let mut scaled_down = kube
        .get_workload("default", "web")
        .await?
        .ok_or("missing")?;
    scaled_down.spec.replicas = 1;
    kube.update_workload("default", &scaled_down).await?;
    reconciler.reconcile("default", "web").await?;
    assert_eq!(runtime.list_containers(false)?.len(), 1);

    // 4. Rolling update v1 -> v2.
    let old_id = runtime.list_containers(false)?[0].id.clone();
    let mut updated = kube
        .get_workload("default", "web")
        .await?
        .ok_or("missing")?;
    updated.spec.image = img_v2;
    kube.update_workload("default", &updated).await?;
    reconciler.reconcile("default", "web").await?;

    let after_roll = runtime.list_containers(false)?;
    assert_eq!(after_roll.len(), 1);
    assert_ne!(after_roll[0].id, old_id);
    let merged_v2 = after_roll[0].overlay_merged.as_ref().ok_or("missing merged v2")?;
    assert_eq!(fs::read_to_string(merged_v2.join("app/version"))?, "v2\n");

    // 5. Self-healing on container crash.
    let crashed_id = after_roll[0].id.clone();
    runtime.simulate_crash(&crashed_id, 137)?;
    reconciler.reconcile("default", "web").await?;
    let healed = runtime.list_containers(false)?;
    assert_eq!(healed.len(), 1);
    assert_ne!(healed[0].id, crashed_id);

    // 6. Finalizer-protected deletion cleans up containers, cgroups, overlayfs, and removes CRD object.
    kube.delete_workload("default", "web").await?;
    let pending_del = kube
        .get_workload("default", "web")
        .await?
        .ok_or("workload should still exist until finalizer runs")?;
    assert!(pending_del.metadata.deletion_timestamp.is_some());

    reconciler.reconcile("default", "web").await?;
    assert!(kube.get_workload("default", "web").await?.is_none());
    assert!(runtime.list_containers(true)?.is_empty());

    let events = kube_srv.events().await;
    assert!(events.iter().any(|e| e.reason == "CleanupComplete"));

    reg_handle.abort();
    kube_handle.abort();
    Ok(())
}

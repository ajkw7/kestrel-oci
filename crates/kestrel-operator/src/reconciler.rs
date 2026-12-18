use chrono::Utc;
use kestrel_cgroups::ResourceLimits;
use kestrel_oci::{ImageRef, ImageStore, RegistryClient};
use kestrel_runtime::{
    ContainerCreateConfig, ContainerRuntime, ContainerStatus, MountSpec, NamespaceType, OciState,
};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use uuid::Uuid;

use crate::crd::{
    Condition, ContainerInstanceStatus, KubeEvent, MicroWorkload, MicroWorkloadStatus,
    NamespacePolicy, RestartPolicy, WorkloadPhase, ANNOTATION_REPLICA_INDEX, ANNOTATION_SPEC_HASH,
    ANNOTATION_WORKLOAD, FINALIZER_CLEANUP,
};
use crate::kube_client::KubeClient;
use crate::OperatorError;

#[derive(Debug, Clone)]
pub struct ReconcileConfig {
    pub resync_interval: Duration,
    pub error_backoff: Duration,
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        Self {
            resync_interval: Duration::from_secs(10),
            error_backoff: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileAction {
    Done,
    RequeueImmediate,
    RequeueAfter(Duration),
}

/// Core level-triggered reconciliation engine for `MicroWorkload` custom resources.
pub struct Reconciler<R: ContainerRuntime> {
    kube: KubeClient,
    registry: RegistryClient,
    image_store: ImageStore,
    runtime: Arc<R>,
    config: ReconcileConfig,
}

impl<R: ContainerRuntime> Reconciler<R> {
    pub fn new(
        kube: KubeClient,
        registry: RegistryClient,
        image_store: ImageStore,
        runtime: Arc<R>,
        config: ReconcileConfig,
    ) -> Self {
        Self {
            kube,
            registry,
            image_store,
            runtime,
            config,
        }
    }

    pub async fn reconcile(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<ReconcileAction, OperatorError> {
        let Some(workload) = self.kube.get_workload(namespace, name).await? else {
            return Ok(ReconcileAction::Done);
        };

        let workload_key = format!("{namespace}/{name}");

        // 1. Deletion / Finalizer path.
        if workload.metadata.deletion_timestamp.is_some() {
            return self.reconcile_delete(&workload, &workload_key).await;
        }

        // 2. Ensure cleanup finalizer is attached before creating containers.
        if !workload
            .metadata
            .finalizers
            .iter()
            .any(|f| f == FINALIZER_CLEANUP)
        {
            let mut finalizers = workload.metadata.finalizers.clone();
            finalizers.push(FINALIZER_CLEANUP.to_string());
            let _ = self
                .kube
                .patch_finalizers(namespace, name, &finalizers)
                .await?;
            return Ok(ReconcileAction::RequeueImmediate);
        }

        // 3. Pull (or reuse cached) OCI image.
        let image_ref = ImageRef::from_str(&workload.spec.image)?;
        let image_meta = match self.registry.pull_image(&image_ref, &self.image_store).await {
            Ok(meta) => meta,
            Err(err) => {
                warn!(workload = %workload_key, error = %err, "OCI image pull failed");
                let status = MicroWorkloadStatus {
                    phase: WorkloadPhase::Failed,
                    observed_generation: workload.metadata.generation,
                    ready_replicas: 0,
                    desired_replicas: workload.spec.replicas,
                    image_digest: None,
                    containers: Vec::new(),
                    conditions: vec![Condition {
                        condition_type: "ImagePulled".to_string(),
                        status: "False".to_string(),
                        reason: "ImagePullFailed".to_string(),
                        message: err.to_string(),
                        last_transition_time: Utc::now().to_rfc3339(),
                    }],
                    last_reconcile_time: Some(Utc::now().to_rfc3339()),
                };
                let _ = self.kube.patch_status(namespace, name, &status).await;
                self.emit_event(
                    namespace,
                    name,
                    "Warning",
                    "ImagePullFailed",
                    &err.to_string(),
                )
                .await;
                return Ok(ReconcileAction::RequeueAfter(self.config.error_backoff));
            }
        };

        let desired_hash = workload.spec.spec_hash();
        let owned = self.find_owned_containers(&workload_key)?;

        // 4. Separate outdated, stopped, and healthy running containers.
        let mut healthy_running: Vec<OciState> = Vec::new();
        let mut kept_stopped: Vec<OciState> = Vec::new();

        for ctr in owned {
            let ctr_hash = ctr
                .annotations
                .get(ANNOTATION_SPEC_HASH)
                .map(String::as_str)
                .unwrap_or("");

            if ctr_hash != desired_hash {
                info!(workload = %workload_key, container = %ctr.id, "rolling update: removing outdated container");
                let _ = self.runtime.delete_container(&ctr.id, true);
                continue;
            }

            if ctr.status == ContainerStatus::Running {
                healthy_running.push(ctr);
                continue;
            }

            // Handle stopped/crashed containers according to restartPolicy.
            let should_restart = match workload.spec.restart_policy {
                RestartPolicy::Always => true,
                RestartPolicy::OnFailure => ctr.exit_code != Some(0),
                RestartPolicy::Never => false,
            };

            if should_restart {
                info!(workload = %workload_key, container = %ctr.id, "self-healing: removing crashed container for recreation");
                let _ = self.runtime.delete_container(&ctr.id, true);
                self.emit_event(
                    namespace,
                    name,
                    "Normal",
                    "ContainerRestarted",
                    &format!("recreating stopped container {}", ctr.id),
                )
                .await;
            } else {
                kept_stopped.push(ctr);
            }
        }

        // 5. Scale down excess running containers.
        let desired_replicas = workload.spec.replicas as usize;
        while healthy_running.len() > desired_replicas {
            if let Some(extra) = healthy_running.pop() {
                info!(workload = %workload_key, container = %extra.id, "scaling down: deleting extra container");
                let _ = self.runtime.delete_container(&extra.id, true);
            }
        }

        // 6. Scale up missing replicas.
        let resources = ResourceLimits::from_k8s_spec(
            workload.spec.resources.cpu.as_deref(),
            workload.spec.resources.memory.as_deref(),
            workload.spec.resources.pids_max,
        )?;

        let current_total = healthy_running.len() + kept_stopped.len();
        if current_total < desired_replicas {
            let missing = desired_replicas - current_total;
            for idx in 0..missing {
                let replica_num = healthy_running.len() + idx;
                let short_uid = &Uuid::new_v4().simple().to_string()[..6];
                let container_id = format!("{namespace}-{name}-{replica_num}-{short_uid}");
                let hostname = workload
                    .spec
                    .hostname_prefix
                    .clone()
                    .map(|p| format!("{p}-{replica_num}"))
                    .unwrap_or_else(|| format!("{name}-{replica_num}"));

                let mut annotations = BTreeMap::new();
                annotations.insert(ANNOTATION_WORKLOAD.to_string(), workload_key.clone());
                annotations.insert(ANNOTATION_SPEC_HASH.to_string(), desired_hash.clone());
                annotations.insert(
                    ANNOTATION_REPLICA_INDEX.to_string(),
                    replica_num.to_string(),
                );

                let env: Vec<String> = workload
                    .spec
                    .env
                    .iter()
                    .map(|e| format!("{}={}", e.name, e.value))
                    .collect();

                let mounts: Vec<MountSpec> = workload
                    .spec
                    .volumes
                    .iter()
                    .map(|v| MountSpec {
                        destination: v.container_path.clone(),
                        fs_type: "none".to_string(),
                        source: v.host_path.clone(),
                        options: if v.read_only {
                            vec!["bind".to_string(), "ro".to_string()]
                        } else {
                            vec!["bind".to_string()]
                        },
                    })
                    .collect();

                let create_cfg = ContainerCreateConfig {
                    id: container_id.clone(),
                    image: image_meta.clone(),
                    command: workload.spec.command.clone(),
                    args: workload.spec.args.clone(),
                    env,
                    cwd: None,
                    hostname: Some(hostname),
                    resources: resources.clone(),
                    namespaces: build_namespaces(&workload.spec.namespaces),
                    mounts,
                    readonly_rootfs: false,
                    rootless: workload.spec.namespaces.rootless,
                    annotations,
                };

                let created = self.runtime.run_container(create_cfg)?;
                info!(workload = %workload_key, container = %created.id, "started container replica");
                healthy_running.push(created);
            }
        }

        // 7. Compute and patch status.
        let ready_replicas = healthy_running.len() as u32;
        let phase = if ready_replicas == workload.spec.replicas {
            WorkloadPhase::Running
        } else if ready_replicas > 0 {
            WorkloadPhase::Degraded
        } else {
            WorkloadPhase::Pending
        };

        let mut containers: Vec<ContainerInstanceStatus> = healthy_running
            .into_iter()
            .chain(kept_stopped)
            .map(|s| ContainerInstanceStatus {
                container_id: s.id,
                status: format!("{:?}", s.status).to_lowercase(),
                pid: s.pid,
                image_digest: s.image_digest,
                spec_hash: s
                    .annotations
                    .get(ANNOTATION_SPEC_HASH)
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect();
        containers.sort_by(|a, b| a.container_id.cmp(&b.container_id));

        let now = Utc::now().to_rfc3339();
        let status = MicroWorkloadStatus {
            phase,
            observed_generation: workload.metadata.generation,
            ready_replicas,
            desired_replicas: workload.spec.replicas,
            image_digest: Some(image_meta.manifest_digest),
            containers,
            conditions: vec![
                Condition {
                    condition_type: "ImagePulled".to_string(),
                    status: "True".to_string(),
                    reason: "Pulled".to_string(),
                    message: format!("image {} ready", workload.spec.image),
                    last_transition_time: now.clone(),
                },
                Condition {
                    condition_type: "Ready".to_string(),
                    status: if phase == WorkloadPhase::Running {
                        "True"
                    } else {
                        "False"
                    }
                    .to_string(),
                    reason: format!("{phase:?}"),
                    message: format!("{ready_replicas}/{} replicas ready", workload.spec.replicas),
                    last_transition_time: now.clone(),
                },
            ],
            last_reconcile_time: Some(now),
        };

        let _ = self.kube.patch_status(namespace, name, &status).await?;
        Ok(ReconcileAction::Done)
    }

    async fn reconcile_delete(
        &self,
        workload: &MicroWorkload,
        workload_key: &str,
    ) -> Result<ReconcileAction, OperatorError> {
        let namespace = &workload.metadata.namespace;
        let name = &workload.metadata.name;
        let owned = self.find_owned_containers(workload_key)?;

        for ctr in owned {
            info!(workload = %workload_key, container = %ctr.id, "finalizer cleanup: deleting container");
            let _ = self.runtime.delete_container(&ctr.id, true);
        }

        let remaining_finalizers: Vec<String> = workload
            .metadata
            .finalizers
            .iter()
            .filter(|f| f.as_str() != FINALIZER_CLEANUP)
            .cloned()
            .collect();

        let _ = self
            .kube
            .patch_finalizers(namespace, name, &remaining_finalizers)
            .await?;

        self.emit_event(
            namespace,
            name,
            "Normal",
            "CleanupComplete",
            "all owned containers, cgroups, and overlayfs mounts removed",
        )
        .await;

        Ok(ReconcileAction::Done)
    }

    fn find_owned_containers(&self, workload_key: &str) -> Result<Vec<OciState>, OperatorError> {
        Ok(self
            .runtime
            .list_containers(true)?
            .into_iter()
            .filter(|s| {
                s.annotations
                    .get(ANNOTATION_WORKLOAD)
                    .map(String::as_str)
                    == Some(workload_key)
            })
            .collect())
    }

    async fn emit_event(
        &self,
        namespace: &str,
        name: &str,
        event_type: &str,
        reason: &str,
        message: &str,
    ) {
        let event = KubeEvent {
            event_type: event_type.to_string(),
            reason: reason.to_string(),
            message: message.to_string(),
            involved_object_name: name.to_string(),
            involved_object_namespace: namespace.to_string(),
            timestamp: Utc::now().to_rfc3339(),
        };
        let _ = self.kube.emit_event(namespace, &event).await;
    }
}

fn build_namespaces(policy: &NamespacePolicy) -> Vec<NamespaceType> {
    let mut ns = Vec::new();
    if policy.pid {
        ns.push(NamespaceType::Pid);
    }
    if policy.mount {
        ns.push(NamespaceType::Mount);
    }
    if policy.ipc {
        ns.push(NamespaceType::Ipc);
    }
    if policy.uts {
        ns.push(NamespaceType::Uts);
    }
    if policy.network {
        ns.push(NamespaceType::Network);
    }
    if policy.rootless {
        ns.push(NamespaceType::User);
    }
    ns
}

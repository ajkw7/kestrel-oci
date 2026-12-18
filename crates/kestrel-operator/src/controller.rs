use kestrel_runtime::ContainerRuntime;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::kube_client::KubeClient;
use crate::reconciler::{ReconcileAction, Reconciler};
use crate::OperatorError;

/// Event-driven Kubernetes Watch + periodic resync controller loop with backoff.
pub struct Controller<R: ContainerRuntime + 'static> {
    kube: KubeClient,
    reconciler: Arc<Reconciler<R>>,
    namespace: String,
    resync_interval: Duration,
}

impl<R: ContainerRuntime + 'static> Controller<R> {
    pub fn new(
        kube: KubeClient,
        reconciler: Arc<Reconciler<R>>,
        namespace: impl Into<String>,
        resync_interval: Duration,
    ) -> Self {
        Self {
            kube,
            reconciler,
            namespace: namespace.into(),
            resync_interval,
        }
    }

    /// Run the watch/reconcile loop until `shutdown` changes to `true`.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) -> Result<(), OperatorError> {
        info!(namespace = %self.namespace, "starting kestrel MicroWorkload controller");

        let mut queue: VecDeque<(String, String)> = VecDeque::new();
        let mut backoff_ms: u64 = 500;
        let mut last_rv: Option<String> = None;

        // Initial list + enqueue.
        if let Ok(list) = self.kube.list_workloads(&self.namespace).await {
            if !list.resource_version.is_empty() {
                last_rv = Some(list.resource_version);
            }
            for item in list.items {
                enqueue_unique(&mut queue, item.metadata.namespace, item.metadata.name);
            }
        }

        let mut watch_rx = self
            .kube
            .watch_workloads(&self.namespace, last_rv.as_deref())
            .await
            .ok();
        let mut resync_timer = tokio::time::interval(self.resync_interval);

        loop {
            while let Some((ns, name)) = queue.pop_front() {
                match self.reconciler.reconcile(&ns, &name).await {
                    Ok(ReconcileAction::Done) => {
                        backoff_ms = 500;
                    }
                    Ok(ReconcileAction::RequeueImmediate) => {
                        backoff_ms = 500;
                        enqueue_unique(&mut queue, ns, name);
                    }
                    Ok(ReconcileAction::RequeueAfter(delay)) => {
                        let reconciler = Arc::clone(&self.reconciler);
                        let ns_c = ns.clone();
                        let name_c = name.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = reconciler.reconcile(&ns_c, &name_c).await;
                        });
                    }
                    Err(err) => {
                        warn!(namespace = %ns, name = %name, error = %err, "reconcile error; backing off");
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(30_000);
                    }
                }
            }

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("kestrel controller shutting down");
                        return Ok(());
                    }
                }
                _ = resync_timer.tick() => {
                    if let Ok(list) = self.kube.list_workloads(&self.namespace).await {
                        if !list.resource_version.is_empty() {
                            last_rv = Some(list.resource_version);
                        }
                        for item in list.items {
                            enqueue_unique(&mut queue, item.metadata.namespace, item.metadata.name);
                        }
                    }
                    if watch_rx.is_none() {
                        watch_rx = self
                            .kube
                            .watch_workloads(&self.namespace, last_rv.as_deref())
                            .await
                            .ok();
                    }
                }
                event = async {
                    match watch_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match event {
                        Some(Ok(ev)) => {
                            if let Some(rv) = ev.object.metadata.resource_version {
                                last_rv = Some(rv);
                            }
                            enqueue_unique(&mut queue, ev.object.metadata.namespace, ev.object.metadata.name);
                        }
                        Some(Err(err)) => {
                            warn!(error = %err, "watch stream error; will reconnect");
                            watch_rx = None;
                        }
                        None => {
                            watch_rx = None;
                        }
                    }
                }
            }
        }
    }
}

fn enqueue_unique(queue: &mut VecDeque<(String, String)>, ns: String, name: String) {
    let pair = (ns, name);
    if !queue.iter().any(|existing| existing == &pair) {
        queue.push_back(pair);
    }
}

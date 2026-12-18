use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::Utc;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, RwLock};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use uuid::Uuid;

use crate::crd::{
    KubeEvent, MicroWorkload, MicroWorkloadList, MicroWorkloadStatus, WatchEvent, API_VERSION,
    CRD_GROUP, CRD_PLURAL, CRD_VERSION,
};

struct KubeState {
    workloads: HashMap<(String, String), MicroWorkload>,
    events: Vec<KubeEvent>,
    resource_version: u64,
    watch_tx: broadcast::Sender<WatchEvent<MicroWorkload>>,
}

impl KubeState {
    fn next_rv(&mut self) -> String {
        self.resource_version += 1;
        self.resource_version.to_string()
    }
}

/// In-memory Kubernetes API server supporting `MicroWorkload` CRUD, `/status` patch,
/// finalizers, `deletionTimestamp`, streaming `?watch=true`, and Events.
#[derive(Clone)]
pub struct MockKubeServer {
    addr: SocketAddr,
    state: Arc<RwLock<KubeState>>,
}

impl MockKubeServer {
    pub async fn start() -> Result<(Self, JoinHandle<()>), std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (watch_tx, _rx) = broadcast::channel(128);
        let state = Arc::new(RwLock::new(KubeState {
            workloads: HashMap::new(),
            events: Vec::new(),
            resource_version: 0,
            watch_tx,
        }));

        let collection_path = format!("/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{{ns}}/{CRD_PLURAL}");
        let item_path = format!("{collection_path}/{{name}}");
        let status_path = format!("{item_path}/status");

        let app = Router::new()
            .route(&collection_path, get(list_or_watch).post(create_workload))
            .route(
                &item_path,
                get(get_workload)
                    .put(update_workload)
                    .patch(patch_workload)
                    .delete(delete_workload),
            )
            .route(&status_path, patch(patch_status))
            .route("/api/v1/namespaces/{ns}/events", get(list_events).post(create_event))
            .with_state(Arc::clone(&state));

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok((Self { addr, state }, handle))
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn events(&self) -> Vec<KubeEvent> {
        self.state.read().await.events.clone()
    }
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    watch: Option<String>,
}

async fn list_or_watch(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path(ns): Path<String>,
    Query(query): Query<ListQuery>,
) -> Response {
    if query.watch.as_deref() == Some("true") {
        let rx = state.read().await.watch_tx.subscribe();
        let stream = BroadcastStream::new(rx).filter_map(move |item| {
            let Ok(ev) = item else {
                return None;
            };
            if ev.object.metadata.namespace != ns {
                return None;
            }
            let mut line = serde_json::to_string(&ev).ok()?;
            line.push('\n');
            Some(Ok::<Bytes, std::io::Error>(Bytes::from(line)))
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from_stream(stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let st = state.read().await;
    let items: Vec<MicroWorkload> = st
        .workloads
        .iter()
        .filter(|((item_ns, _), _)| item_ns == &ns)
        .map(|(_, v)| v.clone())
        .collect();

    Json(MicroWorkloadList {
        api_version: API_VERSION.to_string(),
        kind: "MicroWorkloadList".to_string(),
        resource_version: st.resource_version.to_string(),
        items,
    })
    .into_response()
}

async fn create_workload(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path(ns): Path<String>,
    Json(mut wl): Json<MicroWorkload>,
) -> Response {
    let mut st = state.write().await;
    let key = (ns.clone(), wl.metadata.name.clone());
    if st.workloads.contains_key(&key) {
        return StatusCode::CONFLICT.into_response();
    }
    wl.metadata.namespace = ns;
    wl.metadata.uid = Some(Uuid::new_v4().to_string());
    wl.metadata.generation = 1;
    wl.metadata.resource_version = Some(st.next_rv());
    st.workloads.insert(key, wl.clone());
    let _ = st.watch_tx.send(WatchEvent {
        event_type: "ADDED".to_string(),
        object: wl.clone(),
    });
    (StatusCode::CREATED, Json(wl)).into_response()
}

async fn get_workload(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    let st = state.read().await;
    match st.workloads.get(&(ns, name)) {
        Some(wl) => Json(wl.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn update_workload(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path((ns, name)): Path<(String, String)>,
    Json(mut wl): Json<MicroWorkload>,
) -> Response {
    let mut st = state.write().await;
    let key = (ns.clone(), name.clone());
    let Some(existing) = st.workloads.get(&key).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    wl.metadata.namespace = ns;
    wl.metadata.name = name;
    wl.metadata.uid = existing.metadata.uid;
    wl.metadata.generation = existing.metadata.generation + 1;
    wl.metadata.deletion_timestamp = existing.metadata.deletion_timestamp;
    if wl.status.is_none() {
        wl.status = existing.status;
    }
    wl.metadata.resource_version = Some(st.next_rv());
    st.workloads.insert(key, wl.clone());
    let _ = st.watch_tx.send(WatchEvent {
        event_type: "MODIFIED".to_string(),
        object: wl.clone(),
    });
    Json(wl).into_response()
}

async fn patch_workload(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path((ns, name)): Path<(String, String)>,
    Json(patch_val): Json<serde_json::Value>,
) -> Response {
    let mut st = state.write().await;
    let key = (ns, name);
    let Some(mut wl) = st.workloads.get(&key).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    if let Some(finalizers_val) = patch_val
        .get("metadata")
        .and_then(|m| m.get("finalizers"))
        .and_then(|f| serde_json::from_value::<Vec<String>>(f.clone()).ok())
    {
        wl.metadata.finalizers = finalizers_val;
    }

    wl.metadata.resource_version = Some(st.next_rv());

    if wl.metadata.deletion_timestamp.is_some() && wl.metadata.finalizers.is_empty() {
        st.workloads.remove(&key);
        let _ = st.watch_tx.send(WatchEvent {
            event_type: "DELETED".to_string(),
            object: wl.clone(),
        });
        return Json(wl).into_response();
    }

    st.workloads.insert(key, wl.clone());
    let _ = st.watch_tx.send(WatchEvent {
        event_type: "MODIFIED".to_string(),
        object: wl.clone(),
    });
    Json(wl).into_response()
}

async fn patch_status(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path((ns, name)): Path<(String, String)>,
    Json(patch_val): Json<serde_json::Value>,
) -> Response {
    let mut st = state.write().await;
    let key = (ns, name);
    let Some(mut wl) = st.workloads.get(&key).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    if let Some(status_val) = patch_val.get("status") {
        if let Ok(status) = serde_json::from_value::<MicroWorkloadStatus>(status_val.clone()) {
            wl.status = Some(status);
        }
    }

    // Status patches bump resourceVersion but NOT generation.
    wl.metadata.resource_version = Some(st.next_rv());
    st.workloads.insert(key, wl.clone());
    let _ = st.watch_tx.send(WatchEvent {
        event_type: "MODIFIED".to_string(),
        object: wl.clone(),
    });
    Json(wl).into_response()
}

async fn delete_workload(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    let mut st = state.write().await;
    let key = (ns, name);
    let Some(mut wl) = st.workloads.get(&key).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    if !wl.metadata.finalizers.is_empty() {
        wl.metadata.deletion_timestamp = Some(Utc::now().to_rfc3339());
        wl.metadata.resource_version = Some(st.next_rv());
        st.workloads.insert(key, wl.clone());
        let _ = st.watch_tx.send(WatchEvent {
            event_type: "MODIFIED".to_string(),
            object: wl.clone(),
        });
        return Json(wl).into_response();
    }

    st.workloads.remove(&key);
    let _ = st.watch_tx.send(WatchEvent {
        event_type: "DELETED".to_string(),
        object: wl,
    });
    StatusCode::OK.into_response()
}

async fn create_event(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path(_ns): Path<String>,
    Json(event): Json<KubeEvent>,
) -> Response {
    let mut st = state.write().await;
    st.events.push(event);
    StatusCode::CREATED.into_response()
}

async fn list_events(
    State(state): State<Arc<RwLock<KubeState>>>,
    Path(ns): Path<String>,
) -> Response {
    let st = state.read().await;
    let items: Vec<KubeEvent> = st
        .events
        .iter()
        .filter(|e| e.involved_object_namespace == ns)
        .cloned()
        .collect();
    Json(items).into_response()
}

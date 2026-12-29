use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use kestrel_runtime::log_files::skip_hole;
use kestrel_runtime::{ContainerStatus, ExecSpec, ResizeFn, RuntimeError, StreamingExecHandle};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use uuid::Uuid;

use crate::service::RuntimeBackend;

const MAX_PENDING_TOKENS: usize = 256;
const TOKEN_TTL: Duration = Duration::from_secs(60);
const CH_STDIN: u8 = 0;
const CH_STDOUT: u8 = 1;
const CH_STDERR: u8 = 2;
const CH_ERROR: u8 = 3;
const CH_RESIZE: u8 = 4;
/// Since `v5.channel.k8s.io`: the client has nothing more for the channel in the next byte.
const CH_CLOSE: u8 = 255;
const STREAM_CHUNK_SIZE: usize = 16 * 1024;
const ATTACH_POLL_INTERVAL: Duration = Duration::from_millis(50);
const ATTACH_STATUS_INTERVAL: Duration = Duration::from_millis(250);
const MAX_DRAIN_CHUNKS: usize = 256;
/// How much input may wait for a process that does not read it. Then the client has to wait as well.
const MAX_QUEUED_INPUT: usize = 1024 * 1024;
/// How often to look whether the client is still there while nothing is read from it.
const PING_INTERVAL: Duration = Duration::from_secs(10);
/// How long a process that has ended may leave its output open, for example to one it started, before
/// that counts as the end.
const POST_EXIT_IDLE: Duration = Duration::from_millis(250);
/// More than can be on its way when a process ends. Anything after that is from others.
const MAX_POST_EXIT_BYTES: usize = 4 * 1024 * 1024;
/// How long input that a client sent before it left may take to reach the container.
const LEFTOVER_INPUT_WAIT: Duration = Duration::from_secs(5);
const WS_SUBPROTOCOLS_EXEC: [&str; 2] = ["v5.channel.k8s.io", "v4.channel.k8s.io"];
const WS_SUBPROTOCOLS_PF: [&str; 2] = ["v4.channel.k8s.io", "portforward.k8s.io"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalSize {
    width: u16,
    height: u16,
}

fn parse_resize_message(payload: &[u8]) -> Option<TerminalSize> {
    #[derive(serde::Deserialize)]
    struct ResizeJson {
        #[serde(rename = "Width", alias = "width")]
        width: u16,
        #[serde(rename = "Height", alias = "height")]
        height: u16,
    }
    let parsed: ResizeJson = serde_json::from_slice(payload).ok()?;
    if parsed.width == 0 || parsed.height == 0 {
        return None;
    }
    Some(TerminalSize {
        width: parsed.width,
        height: parsed.height,
    })
}

fn base_url_for(local_addr: SocketAddr, tls: bool) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{local_addr}")
}

#[derive(Debug, Clone)]
pub enum StreamingSession {
    Exec {
        container_id: String,
        cmd: Vec<String>,
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
        created_at: Instant,
    },
    Attach {
        container_id: String,
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
        created_at: Instant,
    },
    PortForward {
        pod_sandbox_id: String,
        ports: Vec<u16>,
        created_at: Instant,
    },
}

impl StreamingSession {
    fn created_at(&self) -> Instant {
        match self {
            Self::Exec { created_at, .. }
            | Self::Attach { created_at, .. }
            | Self::PortForward { created_at, .. } => *created_at,
        }
    }
}

#[derive(Clone)]
struct StreamingState {
    backend: RuntimeBackend,
    tokens: Arc<Mutex<HashMap<String, StreamingSession>>>,
}

/// WebSocket streaming server for Kubernetes CRI `Exec`, `Attach`, and `PortForward`.
#[derive(Clone)]
pub struct StreamingServer {
    base_url: String,
    state: StreamingState,
}

impl StreamingServer {
    pub async fn start(
        backend: RuntimeBackend,
        bind_addr: SocketAddr,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let base_url = base_url_for(local_addr, false);
        let state = StreamingState {
            backend,
            tokens: Arc::new(Mutex::new(HashMap::new())),
        };

        let app = Router::new()
            .route("/exec/{token}", get(ws_exec_handler))
            .route("/attach/{token}", get(ws_attach_handler))
            .route("/portforward/{token}", get(ws_portforward_handler))
            .with_state(state.clone());

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Self { base_url, state })
    }

    pub async fn start_loopback(backend: RuntimeBackend) -> Result<Self, std::io::Error> {
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        Self::start(backend, addr).await
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn register_exec(
        &self,
        container_id: String,
        cmd: Vec<String>,
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
    ) -> String {
        let session = StreamingSession::Exec {
            container_id,
            cmd,
            tty,
            stdin,
            stdout,
            stderr,
            created_at: Instant::now(),
        };
        let token = self.insert_session(session).await;
        format!("{}/exec/{token}", self.base_url)
    }

    pub async fn register_attach(
        &self,
        container_id: String,
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
    ) -> String {
        let session = StreamingSession::Attach {
            container_id,
            tty,
            stdin,
            stdout,
            stderr,
            created_at: Instant::now(),
        };
        let token = self.insert_session(session).await;
        format!("{}/attach/{token}", self.base_url)
    }

    pub async fn register_port_forward(&self, pod_sandbox_id: String, ports: Vec<u16>) -> String {
        let session = StreamingSession::PortForward {
            pod_sandbox_id,
            ports,
            created_at: Instant::now(),
        };
        let token = self.insert_session(session).await;
        format!("{}/portforward/{token}", self.base_url)
    }

    async fn insert_session(&self, session: StreamingSession) -> String {
        let mut map = self.state.tokens.lock().await;
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at()) < TOKEN_TTL);
        while map.len() >= MAX_PENDING_TOKENS {
            let oldest = map
                .iter()
                .min_by_key(|(_, v)| v.created_at())
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                map.remove(&key);
            } else {
                break;
            }
        }
        let token = Uuid::new_v4().simple().to_string();
        map.insert(token.clone(), session);
        token
    }
}

async fn take_session(state: &StreamingState, token: &str) -> Option<StreamingSession> {
    let mut map = state.tokens.lock().await;
    let session = map.remove(token)?;
    if Instant::now().duration_since(session.created_at()) >= TOKEN_TTL {
        return None;
    }
    Some(session)
}

fn frame(channel: u8, payload: &[u8]) -> Message {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(channel);
    buf.extend_from_slice(payload);
    Message::Binary(buf.into())
}

fn status_json(exit_code: i32) -> String {
    if exit_code == 0 {
        json!({
            "metadata": {},
            "status": "Success"
        })
        .to_string()
    } else {
        json!({
            "metadata": {},
            "status": "Failure",
            "reason": "NonZeroExitCode",
            "message": format!("command terminated with non-zero exit code: {exit_code}"),
            "details": {
                "causes": [{
                    "reason": "ExitCode",
                    "message": exit_code.to_string()
                }]
            }
        })
        .to_string()
    }
}

async fn send_chunked(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    channel: u8,
    bytes: &[u8],
) -> bool {
    for chunk in bytes.chunks(STREAM_CHUNK_SIZE) {
        if sender.send(frame(channel, chunk)).await.is_err() {
            return false;
        }
    }
    true
}

async fn ws_exec_handler(
    State(state): State<StreamingState>,
    Path(token): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(session @ StreamingSession::Exec { .. }) = take_session(&state, &token).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    ws.protocols(WS_SUBPROTOCOLS_EXEC)
        .on_upgrade(move |socket| handle_exec_ws(socket, state.backend, session))
        .into_response()
}

struct ExecIo {
    /// `None` once it has ended.
    stdin: Option<mpsc::Sender<Vec<u8>>>,
    stdout: mpsc::Receiver<Vec<u8>>,
    stderr: mpsc::Receiver<Vec<u8>>,
    resize: mpsc::Sender<TerminalSize>,
    exit: oneshot::Receiver<Result<i32, String>>,
    cancel: watch::Sender<bool>,
}

fn failure_status_json(message: &str) -> String {
    json!({
        "metadata": {},
        "status": "Failure",
        "message": message
    })
    .to_string()
}

/// Input on its way from a client to a process. It is never dropped while the process may still read it,
/// and output goes on meanwhile.
struct Input {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
    has_ended: bool,
}

impl Input {
    fn new(tx: Option<mpsc::Sender<Vec<u8>>>) -> Self {
        Self {
            tx,
            queue: VecDeque::new(),
            bytes: 0,
            has_ended: false,
        }
    }

    fn has_room(&self) -> bool {
        self.bytes < MAX_QUEUED_INPUT
    }

    fn push(&mut self, data: &[u8]) {
        if self.tx.is_some() && !self.has_ended && !data.is_empty() {
            self.bytes += data.len();
            self.queue.push_back(data.to_vec());
        }
    }

    /// Let the process see the end of its input after what is queued.
    fn end(&mut self) {
        self.has_ended = true;
        if self.queue.is_empty() {
            self.tx = None;
        }
    }

    /// Pass one piece on. Nothing is lost if this is cancelled.
    async fn pass_on(&mut self) {
        let permit = match self.tx.clone() {
            Some(tx) => tx.reserve_owned().await.ok(),
            None => None,
        };
        let Some(permit) = permit else {
            // The process no longer reads.
            self.tx = None;
            self.queue.clear();
            self.bytes = 0;
            return;
        };
        if let Some(data) = self.queue.pop_front() {
            self.bytes -= data.len();
            permit.send(data);
        }
        if self.has_ended && self.queue.is_empty() {
            self.tx = None;
        }
    }
}

/// Write what arrives in `rx`, until that ends or, if `writer` cannot go on, until `is_over`. Then close
/// `writer`.
fn spawn_input_writer(
    mut writer: Box<dyn Write + Send>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    is_over: Arc<AtomicBool>,
) {
    tokio::task::spawn_blocking(move || {
        while let Some(chunk) = rx.blocking_recv() {
            let mut rest = chunk.as_slice();
            while !rest.is_empty() {
                match writer.write(rest) {
                    Ok(0) => return,
                    Ok(n) => rest = rest.get(n..).unwrap_or_default(),
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) if err.kind() == ErrorKind::TimedOut => {
                        if is_over.load(Ordering::Acquire) {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
            if writer.flush().is_err() {
                return;
            }
        }
    });
}

fn spawn_resizer(resize: ResizeFn) -> mpsc::Sender<TerminalSize> {
    let (tx, mut rx) = mpsc::channel::<TerminalSize>(16);
    tokio::task::spawn_blocking(move || {
        while let Some(size) = rx.blocking_recv() {
            let _ = resize(size.width, size.height);
        }
    });
    tx
}

fn exec_io_from_handle(handle: StreamingExecHandle) -> ExecIo {
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(64);
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(64);
    let (exit_tx, exit_rx) = oneshot::channel();
    let (cancel_tx, mut cancel_rx) = watch::channel(false);

    let cancel_fn = handle.cancel;
    let is_over = Arc::new(AtomicBool::new(false));
    let over = Arc::clone(&is_over);
    tokio::spawn(async move {
        // The sender goes away when the session ends.
        while !*cancel_rx.borrow() && cancel_rx.changed().await.is_ok() {}
        over.store(true, Ordering::Release);
        if *cancel_rx.borrow() {
            cancel_fn();
        }
    });

    let stdin = handle.stdin.map(|writer| {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        spawn_input_writer(writer, rx, is_over);
        tx
    });
    if let Some(stdout_reader) = handle.stdout {
        spawn_pipe_reader(stdout_reader, stdout_tx);
    }
    if let Some(stderr_reader) = handle.stderr {
        spawn_pipe_reader(stderr_reader, stderr_tx);
    }

    let wait_fn = handle.wait;
    tokio::task::spawn_blocking(move || {
        let result = (wait_fn)().map_err(|err| err.to_string());
        let _ = exit_tx.send(result);
    });

    ExecIo {
        stdin,
        stdout: stdout_rx,
        stderr: stderr_rx,
        resize: spawn_resizer(handle.resize),
        exit: exit_rx,
        cancel: cancel_tx,
    }
}

fn spawn_pipe_reader(mut reader: Box<dyn Read + Send>, tx: mpsc::Sender<Vec<u8>>) {
    tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; STREAM_CHUNK_SIZE];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(slice) = buf.get(..n) {
                        if tx.blocking_send(slice.to_vec()).is_err() {
                            break;
                        }
                    }
                }
                Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    // Something that the command left running may hold the other end for ever.
                    if tx.is_closed() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

fn spawn_buffered_exec_io(backend: RuntimeBackend, container_id: String, spec: ExecSpec) -> ExecIo {
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(64);
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(64);
    let (resize_tx, _resize_rx) = mpsc::channel::<TerminalSize>(1);
    let (exit_tx, exit_rx) = oneshot::channel();
    let (cancel_tx, _cancel_rx) = watch::channel(false);

    tokio::task::spawn_blocking(move || {
        match backend.as_runtime().exec_in_container(&container_id, spec) {
            Ok(out) => {
                for chunk in out.stdout.chunks(STREAM_CHUNK_SIZE) {
                    if stdout_tx.blocking_send(chunk.to_vec()).is_err() {
                        break;
                    }
                }
                for chunk in out.stderr.chunks(STREAM_CHUNK_SIZE) {
                    if stderr_tx.blocking_send(chunk.to_vec()).is_err() {
                        break;
                    }
                }
                let _ = exit_tx.send(Ok(out.exit_code));
            }
            Err(err) => {
                let _ = exit_tx.send(Err(err.to_string()));
            }
        }
    });

    ExecIo {
        stdin: None,
        stdout: stdout_rx,
        stderr: stderr_rx,
        resize: resize_tx,
        exit: exit_rx,
        cancel: cancel_tx,
    }
}

/// Pass on the output that is still on its way from a process that has ended.
async fn drain_exec_channel(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    channel: u8,
    enabled: bool,
) -> bool {
    let mut left = MAX_POST_EXIT_BYTES;
    while left > 0 {
        let Ok(Some(bytes)) = tokio::time::timeout(POST_EXIT_IDLE, rx.recv()).await else {
            break;
        };
        left = left.saturating_sub(bytes.len());
        if enabled && !bytes.is_empty() && !send_chunked(sender, channel, &bytes).await {
            return false;
        }
    }
    true
}

async fn pump_exec_ws(
    socket: WebSocket,
    mut io: ExecIo,
    tty: bool,
    stdin: bool,
    stdout: bool,
    stderr: bool,
) {
    let (mut sender, mut receiver) = socket.split();
    let stderr_ch = if tty && stdout { CH_STDOUT } else { CH_STDERR };
    let stderr_enabled = if tty && stdout { true } else { stderr };
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut client_disconnected = false;
    let mut input = Input::new(io.stdin.take().filter(|_| stdin));

    let exit_result = loop {
        tokio::select! {
            chunk = io.stdout.recv(), if stdout_open => {
                match chunk {
                    Some(bytes) => {
                        if stdout && !bytes.is_empty() && !send_chunked(&mut sender, CH_STDOUT, &bytes).await {
                            client_disconnected = true;
                            break None;
                        }
                    }
                    None => stdout_open = false,
                }
            }
            chunk = io.stderr.recv(), if stderr_open => {
                match chunk {
                    Some(bytes) => {
                        if stderr_enabled && !bytes.is_empty() && !send_chunked(&mut sender, stderr_ch, &bytes).await {
                            client_disconnected = true;
                            break None;
                        }
                    }
                    None => stderr_open = false,
                }
            }
            () = input.pass_on(), if !input.queue.is_empty() => {}
            () = tokio::time::sleep(PING_INTERVAL), if !input.has_room() => {
                if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                    client_disconnected = true;
                    break None;
                }
            }
            msg = receiver.next(), if input.has_room() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        let Some((&ch, payload)) = data.split_first() else {
                            continue;
                        };
                        match ch {
                            CH_STDIN => input.push(payload),
                            CH_CLOSE if payload == [CH_STDIN] => input.end(),
                            CH_RESIZE if tty => {
                                if let Some(size) = parse_resize_message(payload) {
                                    let _ = io.resize.try_send(size);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        client_disconnected = true;
                        break None;
                    }
                    _ => {}
                }
            }
            res = &mut io.exit => {
                break Some(res);
            }
        }
    };

    if client_disconnected {
        let _ = io.cancel.send(true);
        return;
    }

    let _ = drain_exec_channel(&mut sender, &mut io.stdout, CH_STDOUT, stdout).await;
    let _ = drain_exec_channel(&mut sender, &mut io.stderr, stderr_ch, stderr_enabled).await;

    let status = match exit_result {
        Some(Ok(Ok(code))) => status_json(code),
        Some(Ok(Err(msg))) => failure_status_json(&msg),
        Some(Err(err)) => failure_status_json(&err.to_string()),
        None => failure_status_json("exec session ended unexpectedly"),
    };
    let _ = sender.send(frame(CH_ERROR, status.as_bytes())).await;
    let _ = sender.send(Message::Close(None)).await;
}

async fn send_failure(mut socket: WebSocket, message: &str) {
    let _ = socket
        .send(frame(CH_ERROR, failure_status_json(message).as_bytes()))
        .await;
    let _ = socket.send(Message::Close(None)).await;
}

async fn handle_exec_ws(socket: WebSocket, backend: RuntimeBackend, session: StreamingSession) {
    let StreamingSession::Exec {
        container_id,
        cmd,
        tty,
        stdin,
        stdout,
        stderr,
        ..
    } = session
    else {
        return;
    };

    let spec = ExecSpec {
        args: cmd,
        terminal: tty,
        ..ExecSpec::default()
    };

    let cid = container_id.clone();
    let rt_backend = backend.clone();
    let rt_spec = spec.clone();
    let start_result = tokio::task::spawn_blocking(move || {
        rt_backend.as_runtime().start_streaming_exec(&cid, rt_spec)
    })
    .await;

    let io = match start_result {
        Ok(Ok(handle)) => exec_io_from_handle(handle),
        Ok(Err(RuntimeError::Unsupported(_))) => {
            spawn_buffered_exec_io(backend, container_id, spec)
        }
        Ok(Err(err)) => return send_failure(socket, &err.to_string()).await,
        Err(err) => return send_failure(socket, &err.to_string()).await,
    };

    pump_exec_ws(socket, io, tty, stdin, stdout, stderr).await;
}

async fn ws_attach_handler(
    State(state): State<StreamingState>,
    Path(token): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(session @ StreamingSession::Attach { .. }) = take_session(&state, &token).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    ws.protocols(WS_SUBPROTOCOLS_EXEC)
        .on_upgrade(move |socket| handle_attach_ws(socket, state.backend, session))
        .into_response()
}

fn read_log_tail(path: &FsPath, offset: &mut u64) -> Vec<u8> {
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    *offset = skip_hole(&file, *offset);
    if file.seek(SeekFrom::Start(*offset)).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut buf = [0u8; STREAM_CHUNK_SIZE];
    for _ in 0..MAX_DRAIN_CHUNKS {
        match file.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(slice) = buf.get(..n) {
                    out.extend_from_slice(slice);
                    *offset = offset.saturating_add(n as u64);
                }
                if n < buf.len() {
                    break;
                }
            }
        }
    }
    out
}

struct AttachTarget {
    stdout_path: std::path::PathBuf,
    stderr_path: std::path::PathBuf,
    /// How much of either was there before the client attached. It only gets what follows.
    skip: [u64; 2],
    stdin_tx: Option<mpsc::Sender<Vec<u8>>>,
    resize_tx: Option<mpsc::Sender<TerminalSize>>,
    tty: bool,
    stdin: bool,
    stdout: bool,
    stderr: bool,
}

async fn pump_attach_ws<F, Fut>(socket: WebSocket, target: AttachTarget, is_running: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let AttachTarget {
        stdout_path,
        stderr_path,
        skip: [mut out_offset, mut err_offset],
        stdin_tx,
        resize_tx,
        tty,
        stdin,
        stdout,
        stderr,
    } = target;
    let (mut sender, mut receiver) = socket.split();
    let stderr_ch = if tty && stdout { CH_STDOUT } else { CH_STDERR };
    let stderr_enabled = if tty && stdout { true } else { stderr };
    let mut input = Input::new(stdin_tx.filter(|_| stdin));
    let mut tick = tokio::time::interval(ATTACH_POLL_INTERVAL);
    let mut last_status_check = Instant::now();

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let out_path = stdout_path.clone();
                let err_path = stderr_path.clone();
                let (out_bytes, err_bytes, new_out, new_err) =
                    tokio::task::spawn_blocking(move || {
                        let mut o = out_offset;
                        let mut e = err_offset;
                        let ob = read_log_tail(&out_path, &mut o);
                        let eb = read_log_tail(&err_path, &mut e);
                        (ob, eb, o, e)
                    })
                    .await
                    .unwrap_or_else(|_| (Vec::new(), Vec::new(), out_offset, err_offset));
                out_offset = new_out;
                err_offset = new_err;

                if stdout && !out_bytes.is_empty() && !send_chunked(&mut sender, CH_STDOUT, &out_bytes).await {
                    break;
                }
                if stderr_enabled && !err_bytes.is_empty() && !send_chunked(&mut sender, stderr_ch, &err_bytes).await {
                    break;
                }

                if last_status_check.elapsed() >= ATTACH_STATUS_INTERVAL {
                    last_status_check = Instant::now();
                    if !is_running().await {
                        let out_path = stdout_path.clone();
                        let err_path = stderr_path.clone();
                        let (tail_out, tail_err) = tokio::task::spawn_blocking(move || {
                            let mut o = out_offset;
                            let mut e = err_offset;
                            (read_log_tail(&out_path, &mut o), read_log_tail(&err_path, &mut e))
                        })
                        .await
                        .unwrap_or_else(|_| (Vec::new(), Vec::new()));
                        if stdout && !tail_out.is_empty() {
                            let _ = send_chunked(&mut sender, CH_STDOUT, &tail_out).await;
                        }
                        if stderr_enabled && !tail_err.is_empty() {
                            let _ = send_chunked(&mut sender, stderr_ch, &tail_err).await;
                        }
                        break;
                    }
                }
            }
            () = input.pass_on(), if !input.queue.is_empty() => {}
            () = tokio::time::sleep(PING_INTERVAL), if !input.has_room() => {
                if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            msg = receiver.next(), if input.has_room() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        let Some((&ch, payload)) = data.split_first() else {
                            continue;
                        };
                        match ch {
                            CH_STDIN => input.push(payload),
                            CH_CLOSE if payload == [CH_STDIN] => input.end(),
                            CH_RESIZE if tty => {
                                if let (Some(ref tx), Some(size)) = (&resize_tx, parse_resize_message(payload)) {
                                    let _ = tx.try_send(size);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }
    let _ = sender.send(Message::Close(None)).await;
    // Some clients can only say that they are done by leaving.
    let pass_on_all = async {
        while !input.queue.is_empty() {
            input.pass_on().await;
        }
    };
    let _ = tokio::time::timeout(LEFTOVER_INPUT_WAIT, pass_on_all).await;
}

async fn handle_attach_ws(socket: WebSocket, backend: RuntimeBackend, session: StreamingSession) {
    let StreamingSession::Attach {
        container_id,
        tty,
        stdin,
        stdout,
        stderr,
        ..
    } = session
    else {
        return;
    };

    let cid = container_id.clone();
    let rt = backend.clone();
    let paths =
        tokio::task::spawn_blocking(move || rt.as_runtime().container_log_paths(&cid)).await;

    let (stdout_path, stderr_path) = match paths {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return send_failure(socket, &err.to_string()).await,
        Err(err) => return send_failure(socket, &err.to_string()).await,
    };

    // Read before attaching, so that nothing in answer to the client is missed.
    let size = |path: &FsPath| std::fs::metadata(path).map_or(0, |meta| meta.len());
    let skip = [size(&stdout_path), size(&stderr_path)];
    let cid = container_id.clone();
    let rt = backend.clone();
    let attached =
        tokio::task::spawn_blocking(move || rt.as_runtime().attach_container(&cid)).await;
    let handle = match attached {
        Ok(Ok(handle)) => handle,
        Ok(Err(err)) => return send_failure(socket, &err.to_string()).await,
        Err(err) => return send_failure(socket, &err.to_string()).await,
    };
    let is_over = Arc::new(AtomicBool::new(false));
    // Without input, the container's stdin is none of this client's business.
    let stdin_tx = handle.stdin.filter(|_| stdin).map(|writer| {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        spawn_input_writer(writer, rx, Arc::clone(&is_over));
        tx
    });
    let resize_tx = handle.resize.map(spawn_resizer);

    let is_running = move || {
        let backend = backend.clone();
        let container_id = container_id.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                backend
                    .as_runtime()
                    .inspect_container(&container_id)
                    .is_ok_and(|s| s.status == ContainerStatus::Running)
            })
            .await
            .unwrap_or(false)
        }
    };

    pump_attach_ws(
        socket,
        AttachTarget {
            stdout_path,
            stderr_path,
            skip,
            stdin_tx,
            resize_tx,
            tty,
            stdin,
            stdout,
            stderr,
        },
        is_running,
    )
    .await;
    tokio::time::sleep(LEFTOVER_INPUT_WAIT).await;
    is_over.store(true, Ordering::Release);
}

async fn ws_portforward_handler(
    State(state): State<StreamingState>,
    Path(token): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(StreamingSession::PortForward {
        pod_sandbox_id,
        ports,
        ..
    }) = take_session(&state, &token).await
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let connect = move |port| {
        let backend = state.backend.clone();
        let pod_sandbox_id = pod_sandbox_id.clone();
        async move {
            let stream = tokio::task::spawn_blocking(move || {
                backend
                    .as_runtime()
                    .connect_to_sandbox(&pod_sandbox_id, port)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            stream
                .set_nonblocking(true)
                .and_then(|()| TcpStream::from_std(stream))
                .map_err(|e| e.to_string())
        }
    };
    ws.protocols(WS_SUBPROTOCOLS_PF)
        .on_upgrade(move |socket| handle_portforward_ws(socket, ports, connect))
        .into_response()
}

async fn handle_portforward_ws<F, Fut>(socket: WebSocket, ports: Vec<u16>, connect: F)
where
    F: Fn(u16) -> Fut,
    Fut: Future<Output = Result<TcpStream, String>>,
{
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(64);

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
        let _ = ws_tx.send(Message::Close(None)).await;
    });

    let mut tcp_writers = HashMap::new();
    let mut relay_tasks = Vec::new();

    for (idx, &port) in ports.iter().enumerate() {
        let Ok(idx_u8) = u8::try_from(idx) else {
            break;
        };
        let Some(data_ch) = idx_u8.checked_mul(2) else {
            break;
        };
        let Some(err_ch) = data_ch.checked_add(1) else {
            break;
        };
        let port_bytes = port.to_le_bytes();
        if out_tx.send(frame(data_ch, &port_bytes)).await.is_err()
            || out_tx.send(frame(err_ch, &port_bytes)).await.is_err()
        {
            break;
        }

        match connect(port).await {
            Ok(stream) => {
                let (mut tcp_read, tcp_write) = stream.into_split();
                tcp_writers.insert(data_ch, tcp_write);
                let tx = out_tx.clone();
                relay_tasks.push(tokio::spawn(async move {
                    let mut buf = [0u8; STREAM_CHUNK_SIZE];
                    loop {
                        match tcp_read.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Some(slice) = buf.get(..n) {
                                    if tx.send(frame(data_ch, slice)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
            Err(err) => {
                let _ = out_tx.send(frame(err_ch, err.as_bytes())).await;
            }
        }
    }

    while let Some(msg) = ws_rx.next().await {
        match msg {
            Ok(Message::Binary(data)) => {
                let Some((&ch, payload)) = data.split_first() else {
                    continue;
                };
                if payload.is_empty() {
                    continue;
                }
                if let Some(writer) = tcp_writers.get_mut(&ch) {
                    if writer.write_all(payload).await.is_err() {
                        tcp_writers.remove(&ch);
                    }
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            _ => {}
        }
    }

    drop(tcp_writers);
    for task in relay_tasks {
        task.abort();
    }
    drop(out_tx);
    let _ = writer_task.await;
}

#[cfg(test)]
mod tests {
    use super::{
        base_url_for, get, handle_portforward_ws, parse_resize_message, pump_attach_ws,
        pump_exec_ws, AttachTarget, ExecIo, Router, TcpListener, TcpStream, TerminalSize,
        WebSocketUpgrade, CH_CLOSE, CH_ERROR, CH_RESIZE, CH_STDERR, CH_STDIN, CH_STDOUT,
    };
    use futures_util::{SinkExt, StreamExt};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn base_url_uses_http_or_https_scheme() {
        let addr: SocketAddr = "127.0.0.1:8080"
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8080)));
        assert_eq!(base_url_for(addr, false), "http://127.0.0.1:8080");
        assert_eq!(base_url_for(addr, true), "https://127.0.0.1:8080");
    }

    #[test]
    fn parse_resize_message_accepts_k8s_json() {
        assert_eq!(
            parse_resize_message(br#"{"Width":120,"Height":40}"#),
            Some(TerminalSize {
                width: 120,
                height: 40
            })
        );
        assert_eq!(
            parse_resize_message(br#"{"width":80,"height":24}"#),
            Some(TerminalSize {
                width: 80,
                height: 24
            })
        );
        assert_eq!(parse_resize_message(br#"{"Width":0,"Height":24}"#), None);
        assert_eq!(parse_resize_message(b"not-json"), None);
    }

    #[tokio::test]
    async fn exec_streams_stdin_stdout_stderr_and_resize_live(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(8);
        let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(8);
        let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(8);
        let (resize_tx, mut resize_rx) = mpsc::channel::<TerminalSize>(8);
        let (exit_tx, exit_rx) = oneshot::channel();
        let (cancel_tx, _cancel_rx) = watch::channel(false);

        let io = ExecIo {
            stdin: Some(stdin_tx),
            stdout: stdout_rx,
            stderr: stderr_rx,
            resize: resize_tx,
            exit: exit_rx,
            cancel: cancel_tx,
        };
        let io_cell = Arc::new(tokio::sync::Mutex::new(Some(io)));
        let app = Router::new().route(
            "/",
            get(move |ws: WebSocketUpgrade| {
                let io_cell = Arc::clone(&io_cell);
                async move {
                    ws.on_upgrade(move |socket| async move {
                        if let Some(io) = io_cell.lock().await.take() {
                            pump_exec_ws(socket, io, false, true, true, true).await;
                        }
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}/", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, app).await });

        let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
        let mut stdin_frame = vec![CH_STDIN];
        stdin_frame.extend_from_slice(b"hello");
        ws.send(Message::Binary(stdin_frame.into())).await?;

        let mut resize_frame = vec![CH_RESIZE];
        resize_frame.extend_from_slice(br#"{"Width":100,"Height":30}"#);
        ws.send(Message::Binary(resize_frame.into())).await?;

        assert_eq!(stdin_rx.recv().await, Some(b"hello".to_vec()));
        // Resize is ignored when tty=false; verify stdin arrived while process is still running.
        stdout_tx.send(b"live-out".to_vec()).await?;
        stderr_tx.send(b"live-err".to_vec()).await?;

        let mut saw_out = false;
        let mut saw_err = false;
        while !saw_out || !saw_err {
            let Some(Message::Binary(data)) = ws.next().await.transpose()? else {
                return Err("closed early".into());
            };
            let (&ch, body) = data.split_first().ok_or("empty frame")?;
            if ch == CH_STDOUT {
                assert_eq!(body, b"live-out");
                saw_out = true;
            } else if ch == CH_STDERR {
                assert_eq!(body, b"live-err");
                saw_err = true;
            }
        }
        assert!(resize_rx.try_recv().is_err());

        let _ = exit_tx.send(Ok(0));
        let Some(Message::Binary(data)) = ws.next().await.transpose()? else {
            return Err("missing status frame".into());
        };
        assert_eq!(data.first(), Some(&CH_ERROR));
        Ok(())
    }

    type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

    /// Serve one exec session of `io` without a terminal.
    async fn exec_client(io: ExecIo) -> Result<Client, Box<dyn std::error::Error>> {
        let io = Arc::new(tokio::sync::Mutex::new(Some(io)));
        let serve = move |ws: WebSocketUpgrade| async move {
            ws.on_upgrade(move |socket| async move {
                if let Some(io) = io.lock().await.take() {
                    pump_exec_ws(socket, io, false, true, true, true).await;
                }
            })
        };
        let app = Router::new().route("/", get(serve));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}/", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, app).await });
        Ok(tokio_tungstenite::connect_async(url).await?.0)
    }

    #[tokio::test]
    async fn exec_passes_on_all_input_and_its_end_to_a_slow_reader(
    ) -> Result<(), Box<dyn std::error::Error>> {
        const CHUNKS: usize = 300;
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(2);
        let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(8);
        let (_stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(8);
        let (resize_tx, _resize_rx) = mpsc::channel::<TerminalSize>(8);
        let (_exit_tx, exit_rx) = oneshot::channel();
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let ws = exec_client(ExecIo {
            stdin: Some(stdin_tx),
            stdout: stdout_rx,
            stderr: stderr_rx,
            resize: resize_tx,
            exit: exit_rx,
            cancel: cancel_tx,
        })
        .await?;

        // More than is queued for a command that reads nothing yet. Output still gets through.
        let (mut to_server, mut from_server) = ws.split();
        let sending = tokio::spawn(async move {
            for i in 0..CHUNKS {
                let mut data = vec![u8::try_from(i % 251).unwrap_or(0); 10_001];
                data[0] = CH_STDIN;
                to_server.send(Message::Binary(data.into())).await?;
            }
            to_server
                .send(Message::Binary(vec![CH_CLOSE, CH_STDIN].into()))
                .await?;
            Ok::<_, tokio_tungstenite::tungstenite::Error>(to_server)
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        stdout_tx.send(b"busy".to_vec()).await?;
        let output = async {
            while let Some(message) = from_server.next().await.transpose()? {
                if message == Message::Binary(b"\x01busy".to_vec().into()) {
                    return Ok(());
                }
            }
            Err::<(), Box<dyn std::error::Error>>("closed early".into())
        };
        tokio::time::timeout(Duration::from_secs(10), output).await??;

        let read_all = async {
            let mut chunks = Vec::new();
            while let Some(chunk) = stdin_rx.recv().await {
                chunks.push(chunk);
            }
            chunks
        };
        let chunks = tokio::time::timeout(Duration::from_secs(20), read_all).await?;
        assert_eq!(chunks.len(), CHUNKS);
        for (i, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk, &vec![u8::try_from(i % 251)?; 10_000]);
        }
        let _ = sending.await??;
        Ok(())
    }

    #[tokio::test]
    async fn exec_sends_the_output_that_is_still_on_its_way_at_the_exit(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (stdin_tx, _stdin_rx) = mpsc::channel::<Vec<u8>>(8);
        let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(1);
        let (_stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(8);
        let (resize_tx, _resize_rx) = mpsc::channel::<TerminalSize>(8);
        let (exit_tx, exit_rx) = oneshot::channel();
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let mut ws = exec_client(ExecIo {
            stdin: Some(stdin_tx),
            stdout: stdout_rx,
            stderr: stderr_rx,
            resize: resize_tx,
            exit: exit_rx,
            cancel: cancel_tx,
        })
        .await?;
        let _ = exit_tx.send(Ok(3));
        tokio::spawn(async move {
            for _ in 0..50 {
                let _ = stdout_tx.send(vec![b'x'; 1000]).await;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let mut output = 0;
        let mut status = Vec::new();
        while let Some(message) = ws.next().await.transpose()? {
            match message {
                Message::Binary(data) if data.first() == Some(&CH_STDOUT) => {
                    output += data.len() - 1
                }
                Message::Binary(data) if data.first() == Some(&CH_ERROR) => status = data.to_vec(),
                Message::Close(_) => break,
                _ => {}
            }
        }
        assert_eq!(output, 50_000);
        assert!(String::from_utf8_lossy(&status).contains("\"3\""));
        Ok(())
    }

    #[tokio::test]
    async fn exec_cancels_process_when_client_disconnects() -> Result<(), Box<dyn std::error::Error>>
    {
        let (stdin_tx, _stdin_rx) = mpsc::channel::<Vec<u8>>(8);
        let (_stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(8);
        let (_stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(8);
        let (resize_tx, mut resize_rx) = mpsc::channel::<TerminalSize>(8);
        let (_exit_tx, exit_rx) = oneshot::channel();
        let (cancel_tx, mut cancel_rx) = watch::channel(false);

        let io = ExecIo {
            stdin: Some(stdin_tx),
            stdout: stdout_rx,
            stderr: stderr_rx,
            resize: resize_tx,
            exit: exit_rx,
            cancel: cancel_tx,
        };
        let io_cell = Arc::new(tokio::sync::Mutex::new(Some(io)));
        let app = Router::new().route(
            "/",
            get(move |ws: WebSocketUpgrade| {
                let io_cell = Arc::clone(&io_cell);
                async move {
                    ws.on_upgrade(move |socket| async move {
                        if let Some(io) = io_cell.lock().await.take() {
                            pump_exec_ws(socket, io, true, true, true, true).await;
                        }
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}/", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, app).await });

        let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
        let mut resize_frame = vec![CH_RESIZE];
        resize_frame.extend_from_slice(br#"{"Width":90,"Height":25}"#);
        ws.send(Message::Binary(resize_frame.into())).await?;
        assert_eq!(
            resize_rx.recv().await,
            Some(TerminalSize {
                width: 90,
                height: 25
            })
        );

        ws.close(None).await?;
        let cancelled = tokio::time::timeout(Duration::from_secs(2), cancel_rx.changed()).await;
        assert!(cancelled.is_ok());
        assert!(*cancel_rx.borrow());
        Ok(())
    }

    #[tokio::test]
    async fn attach_streams_live_stdout_stderr_and_stdin() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let out_path = dir.path().join("stdout.log");
        let err_path = dir.path().join("stderr.log");
        std::fs::write(&out_path, b"initial-out\n")?;
        std::fs::write(&err_path, b"initial-err\n")?;

        let running = Arc::new(AtomicBool::new(true));
        let running_flag = Arc::clone(&running);
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(8);
        let out_clone = out_path.clone();
        let err_clone = err_path.clone();
        let stdin_cell = Arc::new(tokio::sync::Mutex::new(Some(stdin_tx)));

        let app = Router::new().route(
            "/",
            get(move |ws: WebSocketUpgrade| {
                let out_path = out_clone.clone();
                let err_path = err_clone.clone();
                let running_flag = Arc::clone(&running_flag);
                let stdin_cell = Arc::clone(&stdin_cell);
                async move {
                    ws.on_upgrade(move |socket| async move {
                        let tx = stdin_cell.lock().await.take();
                        let is_running = move || {
                            let flag = Arc::clone(&running_flag);
                            async move { flag.load(Ordering::Acquire) }
                        };
                        pump_attach_ws(
                            socket,
                            AttachTarget {
                                stdout_path: out_path,
                                stderr_path: err_path,
                                skip: [8, 0],
                                stdin_tx: tx,
                                resize_tx: None,
                                tty: false,
                                stdin: true,
                                stdout: true,
                                stderr: true,
                            },
                            is_running,
                        )
                        .await;
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}/", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, app).await });

        let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
        let mut stdin_frame = vec![CH_STDIN];
        stdin_frame.extend_from_slice(b"typed");
        ws.send(Message::Binary(stdin_frame.into())).await?;
        assert_eq!(stdin_rx.recv().await, Some(b"typed".to_vec()));

        // Append non-UTF-8 bytes live to both logs while running, then stop container.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&out_path)?;
            f.write_all(b"live-\xff-out")?;
            let mut e = std::fs::OpenOptions::new().append(true).open(&err_path)?;
            e.write_all(b"live-err")?;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        running.store(false, Ordering::Release);

        let mut out_collected = Vec::new();
        let mut err_collected = Vec::new();
        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Binary(data) => {
                    if let Some((&ch, body)) = data.split_first() {
                        if ch == CH_STDOUT {
                            out_collected.extend_from_slice(body);
                        } else if ch == CH_STDERR {
                            err_collected.extend_from_slice(body);
                        }
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        assert_eq!(out_collected, b"out\nlive-\xff-out");
        assert_eq!(err_collected, b"initial-err\nlive-err");
        Ok(())
    }

    #[tokio::test]
    async fn port_forward_relays_bytes_and_connect_errors() -> Result<(), Box<dyn std::error::Error>>
    {
        let echo = TcpListener::bind("127.0.0.1:0").await?;
        let echo_addr = echo.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo.accept().await {
                let mut buf = [0u8; 7];
                if sock.read_exact(&mut buf).await.is_ok() {
                    let _ = sock.write_all(&buf).await;
                }
            }
        });
        let connect = move |port| async move {
            if port == 80 {
                TcpStream::connect(echo_addr)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                Err("refused".to_string())
            }
        };
        let app = Router::new().route(
            "/",
            get(move |ws: WebSocketUpgrade| async move {
                ws.on_upgrade(move |socket| handle_portforward_ws(socket, vec![80, 81], connect))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}/", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, app).await });

        let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
        ws.send(Message::Binary(b"\0ping-pf".to_vec().into()))
            .await?;
        let mut channels = vec![Vec::new(); 4];
        while channels[0].len() < 9 || channels[3].len() < 9 {
            let Some(Message::Binary(data)) = ws.next().await.transpose()? else {
                return Err("closed early".into());
            };
            let (&channel, body) = data.split_first().ok_or("empty frame")?;
            channels[usize::from(channel)].extend_from_slice(body);
        }
        // Each channel starts with its port number.
        assert_eq!(channels[0], b"\x50\0ping-pf");
        assert_eq!(channels[1], b"\x50\0");
        assert_eq!(channels[3], b"\x51\0refused");
        Ok(())
    }
}

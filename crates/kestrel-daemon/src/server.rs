use std::fmt;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

use crate::cri::KestrelCriService;
use crate::proto::cri_v1::image_service_server::ImageServiceServer as CriImageServiceServer;
use crate::proto::cri_v1::runtime_service_server::RuntimeServiceServer as CriRuntimeServiceServer;
use crate::proto::v1::runtime_service_server::RuntimeServiceServer;
use crate::service::KestrelRuntimeService;
use crate::DaemonError;

#[derive(Debug, Clone)]
pub enum ListenEndpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl ListenEndpoint {
    pub fn parse(raw: &str) -> Result<Self, DaemonError> {
        if let Some(rest) = raw.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                if rest.is_empty() {
                    return Err(DaemonError::InvalidListenEndpoint(
                        raw.to_string(),
                        "empty unix socket path".to_string(),
                    ));
                }
                return Ok(Self::Unix(PathBuf::from(rest)));
            }
            #[cfg(not(unix))]
            {
                let _ = rest;
                return Err(DaemonError::UnsupportedTransport(raw.to_string()));
            }
        }

        let tcp_str = raw.strip_prefix("tcp://").unwrap_or(raw);
        let addr = tcp_str.parse::<SocketAddr>().map_err(|e| {
            DaemonError::InvalidListenEndpoint(raw.to_string(), format!("invalid TCP address: {e}"))
        })?;
        Ok(Self::Tcp(addr))
    }
}

#[derive(Debug, Clone)]
pub enum BoundEndpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl fmt::Display for BoundEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "tcp://{addr}"),
            #[cfg(unix)]
            Self::Unix(path) => write!(f, "unix://{}", path.display()),
        }
    }
}

pub async fn start_server(
    listen: ListenEndpoint,
    svc: KestrelRuntimeService,
    shutdown: watch::Receiver<bool>,
) -> Result<(BoundEndpoint, JoinHandle<Result<(), DaemonError>>), DaemonError> {
    start_server_with_cri(listen, svc, None, shutdown).await
}

pub async fn start_server_with_cri(
    listen: ListenEndpoint,
    svc: KestrelRuntimeService,
    cri_svc: Option<KestrelCriService>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(BoundEndpoint, JoinHandle<Result<(), DaemonError>>), DaemonError> {
    let cri_rt = cri_svc
        .as_ref()
        .map(|c| CriRuntimeServiceServer::new(c.clone()));
    let cri_img = cri_svc.map(CriImageServiceServer::new);

    match listen {
        ListenEndpoint::Tcp(addr) => {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|source| DaemonError::Io {
                    path: addr.to_string(),
                    source,
                })?;
            let bound = listener.local_addr().map_err(|source| DaemonError::Io {
                path: addr.to_string(),
                source,
            })?;
            let incoming = TcpListenerStream::new(listener);

            let handle = tokio::spawn(async move {
                Server::builder()
                    .add_service(RuntimeServiceServer::new(svc))
                    .add_optional_service(cri_rt)
                    .add_optional_service(cri_img)
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = shutdown.wait_for(|v| *v).await;
                    })
                    .await
                    .map_err(DaemonError::Transport)
            });

            Ok((BoundEndpoint::Tcp(bound), handle))
        }
        #[cfg(unix)]
        ListenEndpoint::Unix(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|source| DaemonError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
            }
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            let listener =
                tokio::net::UnixListener::bind(&path).map_err(|source| DaemonError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
            let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
            let cleanup_path = path.clone();

            let handle = tokio::spawn(async move {
                let result = Server::builder()
                    .add_service(RuntimeServiceServer::new(svc))
                    .add_optional_service(cri_rt)
                    .add_optional_service(cri_img)
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = shutdown.wait_for(|v| *v).await;
                    })
                    .await
                    .map_err(DaemonError::Transport);
                let _ = std::fs::remove_file(&cleanup_path);
                result
            });

            Ok((BoundEndpoint::Unix(path), handle))
        }
    }
}

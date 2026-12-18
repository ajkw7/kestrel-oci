use futures_util::StreamExt;
use std::env;
use std::fs;
use tokio::sync::mpsc;

use crate::crd::{
    KubeEvent, MicroWorkload, MicroWorkloadList, MicroWorkloadStatus, WatchEvent, CRD_GROUP,
    CRD_PLURAL, CRD_VERSION,
};
use crate::OperatorError;

#[derive(Debug, Clone)]
pub struct KubeConfig {
    pub base_url: String,
    pub bearer_token: Option<String>,
}

impl KubeConfig {
    pub fn from_url(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token,
        }
    }

    /// Load in-cluster configuration from standard Kubernetes pod environment variables and service account token.
    pub fn from_in_cluster() -> Result<Self, OperatorError> {
        let host = env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| OperatorError::KubeConfig("KUBERNETES_SERVICE_HOST not set".to_string()))?;
        let port = env::var("KUBERNETES_SERVICE_PORT")
            .map_err(|_| OperatorError::KubeConfig("KUBERNETES_SERVICE_PORT not set".to_string()))?;
        let token = fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token")
            .ok()
            .map(|t| t.trim().to_string());
        Ok(Self {
            base_url: format!("https://{host}:{port}"),
            bearer_token: token,
        })
    }
}

/// Lightweight Kubernetes API client targeting `kestrel.io/v1alpha1` `MicroWorkload` resources.
#[derive(Debug, Clone)]
pub struct KubeClient {
    config: KubeConfig,
    http: reqwest::Client,
}

impl KubeClient {
    pub fn new(config: KubeConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    fn collection_url(&self, namespace: &str) -> String {
        format!(
            "{}/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{namespace}/{CRD_PLURAL}",
            self.config.base_url
        )
    }

    fn item_url(&self, namespace: &str, name: &str) -> String {
        format!("{}/{name}", self.collection_url(namespace))
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(token) = &self.config.bearer_token {
            req.bearer_auth(token)
        } else {
            req
        }
    }

    pub async fn list_workloads(&self, namespace: &str) -> Result<MicroWorkloadList, OperatorError> {
        let url = self.collection_url(namespace);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        check_json_response(url, resp).await
    }

    pub async fn get_workload(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<MicroWorkload>, OperatorError> {
        let url = self.item_url(namespace, name);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(check_json_response(url, resp).await?))
    }

    pub async fn create_workload(
        &self,
        namespace: &str,
        workload: &MicroWorkload,
    ) -> Result<MicroWorkload, OperatorError> {
        let url = self.collection_url(namespace);
        let resp = self
            .apply_auth(self.http.post(&url).json(workload))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        check_json_response(url, resp).await
    }

    pub async fn update_workload(
        &self,
        namespace: &str,
        workload: &MicroWorkload,
    ) -> Result<MicroWorkload, OperatorError> {
        let url = self.item_url(namespace, &workload.metadata.name);
        let resp = self
            .apply_auth(self.http.put(&url).json(workload))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        check_json_response(url, resp).await
    }

    pub async fn delete_workload(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<(), OperatorError> {
        let url = self.item_url(namespace, name);
        let resp = self
            .apply_auth(self.http.delete(&url))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(OperatorError::KubeStatus {
            url,
            status: status.as_u16(),
            body,
        })
    }

    pub async fn patch_status(
        &self,
        namespace: &str,
        name: &str,
        status: &MicroWorkloadStatus,
    ) -> Result<MicroWorkload, OperatorError> {
        let url = format!("{}/status", self.item_url(namespace, name));
        let payload = serde_json::json!({ "status": status });
        let resp = self
            .apply_auth(
                self.http
                    .patch(&url)
                    .header(reqwest::header::CONTENT_TYPE, "application/merge-patch+json")
                    .json(&payload),
            )
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        check_json_response(url, resp).await
    }

    pub async fn patch_finalizers(
        &self,
        namespace: &str,
        name: &str,
        finalizers: &[String],
    ) -> Result<Option<MicroWorkload>, OperatorError> {
        let url = self.item_url(namespace, name);
        let payload = serde_json::json!({
            "metadata": {
                "finalizers": finalizers
            }
        });
        let resp = self
            .apply_auth(
                self.http
                    .patch(&url)
                    .header(reqwest::header::CONTENT_TYPE, "application/merge-patch+json")
                    .json(&payload),
            )
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(check_json_response(url, resp).await?))
    }

    pub async fn emit_event(&self, namespace: &str, event: &KubeEvent) -> Result<(), OperatorError> {
        let url = format!("{}/api/v1/namespaces/{namespace}/events", self.config.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(event))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(OperatorError::KubeStatus { url, status, body });
        }
        Ok(())
    }

    /// Open a streaming `?watch=true` NDJSON connection and forward events over a channel.
    pub async fn watch_workloads(
        &self,
        namespace: &str,
        resource_version: Option<&str>,
    ) -> Result<mpsc::Receiver<Result<WatchEvent<MicroWorkload>, OperatorError>>, OperatorError> {
        let mut url = format!("{}?watch=true", self.collection_url(namespace));
        if let Some(rv) = resource_version {
            url.push_str(&format!("&resourceVersion={rv}"));
        }

        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|source| OperatorError::Http {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OperatorError::KubeStatus {
                url,
                status: status.as_u16(),
                body,
            });
        }

        let (tx, rx) = mpsc::channel(64);
        let mut stream = resp.bytes_stream();

        tokio::spawn(async move {
            let mut buffer = String::new();
            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(bytes) => {
                        buffer.push_str(&String::from_utf8_lossy(&bytes));
                        while let Some(nl_idx) = buffer.find('\n') {
                            let line = buffer[..nl_idx].trim().to_string();
                            buffer.drain(..=nl_idx);
                            if line.is_empty() {
                                continue;
                            }
                            let parsed = serde_json::from_str::<WatchEvent<MicroWorkload>>(&line)
                                .map_err(OperatorError::Json);
                            if tx.send(parsed).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(source) => {
                        let _ = tx
                            .send(Err(OperatorError::Http {
                                url: url.clone(),
                                source,
                            }))
                            .await;
                        return;
                    }
                }
            }
        });

        Ok(rx)
    }
}

async fn check_json_response<T: serde::de::DeserializeOwned>(
    url: String,
    resp: reqwest::Response,
) -> Result<T, OperatorError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(OperatorError::KubeStatus {
            url,
            status: status.as_u16(),
            body,
        });
    }
    resp.json::<T>().await.map_err(|source| OperatorError::Http { url, source })
}

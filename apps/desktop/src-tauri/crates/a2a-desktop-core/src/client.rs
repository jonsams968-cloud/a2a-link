use crate::security::{ControlToken, ValidatedControlUrl};
use crate::sse::{SseEvent, SseParser};
use futures_util::StreamExt;
use reqwest::{header, redirect::Policy, Client, Method, StatusCode};
use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::watch;

const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Error)]
#[error("HTTP {status}: {message}")]
pub struct HttpApiError {
    pub status: u16,
    pub message: String,
}

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("not connected to local a2a-node control plane")]
    NotConnected,
    #[error("HTTP client build error: {0}")]
    ClientInit(String),
    #[error("request error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error(transparent)]
    Api(#[from] HttpApiError),
    #[error("response body exceeds maximum allowed size")]
    ResponseTooLarge,
    #[error("invalid JSON response: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone)]
pub struct ControlClient {
    base_url: ValidatedControlUrl,
    token: ControlToken,
    rpc_client: Client,
    stream_client: Client,
}

impl ControlClient {
    pub fn new(base_url: ValidatedControlUrl, token: ControlToken) -> Result<Self, ControlError> {
        // Hardening:
        // 1. `no_proxy()` guarantees HTTP_PROXY/ALL_PROXY env vars never intercept loopback calls
        //    and never receive the local Bearer token.
        // 2. `redirect(Policy::none())` guarantees a 30x response can never forward Authorization
        //    headers elsewhere.
        let rpc_client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| ControlError::ClientInit(e.to_string()))?;

        let stream_client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| ControlError::ClientInit(e.to_string()))?;

        Ok(Self {
            base_url,
            token,
            rpc_client,
            stream_client,
        })
    }

    pub fn base_url(&self) -> &ValidatedControlUrl {
        &self.base_url
    }

    async fn request_json(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Value>,
    ) -> Result<Value, ControlError> {
        let endpoint = self.base_url.endpoint(path_and_query);
        let auth_val = self.token.bearer_header_value();

        let mut req = self
            .rpc_client
            .request(method, endpoint)
            .header(header::HOST, self.base_url.host_header())
            .header(header::AUTHORIZATION, auth_val.as_str())
            .header(header::CACHE_CONTROL, "no-store");

        if let Some(payload) = body {
            req = req.json(&payload);
        }

        let resp = req.send().await?;
        let status = resp.status();
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_JSON_RESPONSE_BYTES {
                return Err(ControlError::ResponseTooLarge);
            }
        }
        let mut body_bytes = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if body_bytes.len().saturating_add(chunk.len()) > MAX_JSON_RESPONSE_BYTES {
                return Err(ControlError::ResponseTooLarge);
            }
            body_bytes.extend_from_slice(&chunk);
        }
        let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| {
            json!({
                "error": format!("HTTP {}", status.as_u16())
            })
        });

        if !status.is_success() {
            let msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
            return Err(ControlError::Api(HttpApiError {
                status: status.as_u16(),
                message: msg,
            }));
        }

        Ok(parsed)
    }

    pub async fn get_status(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/status", None).await
    }

    pub async fn kill_switch(&self, reason: Option<&str>) -> Result<Value, ControlError> {
        let body = match reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => json!({ "reason": r }),
            None => json!({}),
        };
        self.request_json(Method::POST, "/api/v1/control/kill", Some(body))
            .await
    }

    pub async fn resume_node(&self) -> Result<Value, ControlError> {
        self.request_json(Method::POST, "/api/v1/control/resume", Some(json!({})))
            .await
    }

    pub async fn list_peers(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/peers", None).await
    }

    pub async fn revoke_peer(&self, org_id: &str) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/peers/revoke",
            Some(json!({ "org_id": org_id })),
        )
        .await
    }

    pub async fn update_peer_policy(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/peers/policy", Some(payload))
            .await
    }

    pub async fn create_scoped_pairing(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::POST, "/api/v1/pairings/create", Some(payload))
            .await
    }

    pub async fn get_knocks(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/knocks", None).await
    }

    pub async fn decide_knock(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::POST, "/api/v1/knocks/decide", Some(payload))
            .await
    }

    pub async fn get_doorbell(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/doorbell", None)
            .await
    }

    pub async fn put_doorbell(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/doorbell", Some(payload))
            .await
    }

    pub async fn get_controlled_agents(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/controlled-agents", None)
            .await
    }

    pub async fn put_controlled_agents(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/controlled-agents", Some(payload))
            .await
    }

    pub async fn get_transfer(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/transfer", None)
            .await
    }

    pub async fn put_transfer(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/transfer", Some(payload))
            .await
    }

    pub async fn get_storage_drop(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/storage-drop", None)
            .await
    }

    pub async fn put_storage_drop(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/storage-drop", Some(payload))
            .await
    }

    pub async fn get_jobs(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/jobs", None).await
    }

    pub async fn cancel_job(&self, job_id: &str) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/jobs/cancel",
            Some(json!({ "job_id": job_id })),
        )
        .await
    }

    pub async fn list_pairings(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/pairings", None)
            .await
    }

    pub async fn create_pairing(
        &self,
        ttl: &str,
        allow_insecure_loopback: bool,
    ) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/create",
            Some(json!({
                "ttl": ttl,
                "allow_insecure_loopback": allow_insecure_loopback,
            })),
        )
        .await
    }

    pub async fn start_pairing(
        &self,
        ttl: &str,
        allow_insecure_loopback: bool,
    ) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/start",
            Some(json!({
                "ttl": ttl,
                "allow_insecure_loopback": allow_insecure_loopback,
            })),
        )
        .await
    }

    pub async fn poll_pairing(&self, pairing_id: &str) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/poll",
            Some(json!({ "pairing_id": pairing_id })),
        )
        .await
    }

    pub async fn confirm_pairing(&self, pairing_id: &str) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/confirm",
            Some(json!({ "pairing_id": pairing_id })),
        )
        .await
    }

    pub async fn lookup_pairing(
        &self,
        short_code: &str,
        allow_insecure_loopback: bool,
    ) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/lookup",
            Some(json!({
                "short_code": short_code,
                "allow_insecure_loopback": allow_insecure_loopback,
            })),
        )
        .await
    }

    pub async fn respond_pairing(&self, pairing_id: &str) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/respond",
            Some(json!({ "pairing_id": pairing_id })),
        )
        .await
    }

    pub async fn accept_pairing(
        &self,
        code: &str,
        allow_insecure_loopback: bool,
    ) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/accept",
            Some(json!({
                "code": code,
                "allow_insecure_loopback": allow_insecure_loopback,
            })),
        )
        .await
    }

    pub async fn revoke_pairing(&self, pairing_id: &str) -> Result<Value, ControlError> {
        self.request_json(
            Method::POST,
            "/api/v1/pairings/revoke",
            Some(json!({ "pairing_id": pairing_id })),
        )
        .await
    }

    pub async fn list_agents(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/agents", None).await
    }

    pub async fn put_agents(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/agents", Some(payload))
            .await
    }

    pub async fn select_agents(&self, payload: Value) -> Result<Value, ControlError> {
        self.put_agents(payload).await
    }

    pub async fn get_surfaces(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/surfaces", None)
            .await
    }

    pub async fn put_surfaces(&self, payload: Value) -> Result<Value, ControlError> {
        self.request_json(Method::PUT, "/api/v1/surfaces", Some(payload))
            .await
    }

    pub async fn get_compute(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/compute", None)
            .await
    }

    pub async fn get_approvals(&self) -> Result<Value, ControlError> {
        self.request_json(Method::GET, "/api/v1/approvals", None)
            .await
    }

    pub async fn decide_approval(
        &self,
        approval_id: &str,
        decision: &str,
        reason: Option<&str>,
    ) -> Result<Value, ControlError> {
        let mut body = json!({
            "approval_id": approval_id,
            "decision": decision,
        });
        if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
            body["reason"] = Value::String(r.to_owned());
        }
        self.request_json(Method::POST, "/api/v1/approvals/decide", Some(body))
            .await
    }

    pub async fn get_audit(&self, limit: usize) -> Result<Value, ControlError> {
        let clamped = limit.clamp(1, 1000);
        self.request_json(
            Method::GET,
            &format!("/api/v1/audit?verify=true&limit={clamped}&order=desc"),
            None,
        )
        .await
    }

    /// Streams live `audit` and `approval` SSE events until cancelled via `cancel_rx`
    /// or the server closes the connection. Invokes `on_connected` only after HTTP 2xx.
    pub async fn stream_events<FConn, F>(
        &self,
        after_seq: usize,
        mut cancel_rx: watch::Receiver<bool>,
        on_connected: FConn,
        mut on_event: F,
    ) -> Result<(), ControlError>
    where
        FConn: FnOnce(),
        F: FnMut(SseEvent),
    {
        let endpoint = self
            .base_url
            .endpoint(&format!("/api/v1/audit/stream?after_seq={after_seq}"));
        let auth_val = self.token.bearer_header_value();

        let resp = self
            .stream_client
            .get(endpoint)
            .header(header::HOST, self.base_url.host_header())
            .header(header::AUTHORIZATION, auth_val.as_str())
            .header(header::CACHE_CONTROL, "no-store")
            .send()
            .await?;

        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(ControlError::Api(HttpApiError {
                status: 401,
                message: "unauthorized".to_owned(),
            }));
        }
        if !status.is_success() {
            return Err(ControlError::Api(HttpApiError {
                status: status.as_u16(),
                message: format!("SSE HTTP {}", status.as_u16()),
            }));
        }

        on_connected();

        let mut parser = SseParser::new();
        let mut stream = resp.bytes_stream();

        loop {
            tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        return Ok(());
                    }
                }
                maybe_chunk = stream.next() => {
                    match maybe_chunk {
                        Some(Ok(bytes)) => {
                            for ev in parser.push_bytes(&bytes) {
                                on_event(ev);
                            }
                        }
                        Some(Err(err)) => return Err(ControlError::Transport(err)),
                        None => return Ok(()),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::validate_loopback_control_url;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn client_sends_host_and_bearer_without_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let url = validate_loopback_control_url(&format!("http://{addr}")).unwrap();
        let tok = ControlToken::parse("test-secret-token-123").unwrap();
        let client = ControlClient::new(url, tok).unwrap();
        let val = client.get_status().await.unwrap();
        assert_eq!(val["ok"], true);

        let raw_req = server.await.unwrap();
        let lower = raw_req.to_ascii_lowercase();
        assert!(lower.contains(&format!("host: {addr}")));
        assert!(lower.contains("authorization: bearer test-secret-token-123"));
        assert!(raw_req.contains("Bearer test-secret-token-123"));
        assert!(!lower.contains("origin:"));
    }

    #[tokio::test]
    async fn client_refuses_to_follow_redirect_to_external_host() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let url = validate_loopback_control_url(&format!("http://{addr}")).unwrap();
        let tok = ControlToken::parse("secret-token").unwrap();
        let client = ControlClient::new(url, tok).unwrap();
        let err = client.get_status().await.unwrap_err();
        match err {
            ControlError::Api(api_err) => assert_eq!(api_err.status, 302),
            other => panic!("expected 302 Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sse_stream_reports_connected_after_200_and_handles_split_utf8() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                .await
                .unwrap();
            let frame =
                "event: audit\ndata: {\"sequence\":42,\"note\":\"跨分片中文\"}\n\n".as_bytes();
            let split_at = frame.len() - 6;
            sock.write_all(&frame[..split_at]).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            sock.write_all(&frame[split_at..]).await.unwrap();
            sock.flush().await.unwrap();
        });

        let url = validate_loopback_control_url(&format!("http://{addr}")).unwrap();
        let tok = ControlToken::parse("stream-token-123").unwrap();
        let client = ControlClient::new(url, tok).unwrap();
        let (_tx, rx) = watch::channel(false);
        let mut connected_fired = false;
        let mut received = Vec::new();
        client
            .stream_events(10, rx, || connected_fired = true, |ev| received.push(ev))
            .await
            .unwrap();
        assert!(connected_fired);
        assert_eq!(received.len(), 1);
        match &received[0] {
            SseEvent::Audit(v) => {
                assert_eq!(v["sequence"], 42);
                assert_eq!(v["note"], "跨分片中文");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn put_agents_sends_put_method_and_forwards_execution_modes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 29\r\n\r\n{\"ok\":true,\"live_reloaded\":1}";
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let url = validate_loopback_control_url(&format!("http://{addr}")).unwrap();
        let tok = ControlToken::parse("agents-token-123").unwrap();
        let client = ControlClient::new(url, tok).unwrap();
        let val = client
            .put_agents(json!({
                "selected_agents": ["agy"],
                "agent_execution_modes": { "agy": "auto_tools" }
            }))
            .await
            .unwrap();
        assert_eq!(val["ok"], true);

        let raw_req = server.await.unwrap();
        assert!(raw_req.starts_with("PUT /api/v1/agents HTTP/1.1"));
        assert!(raw_req.contains("\"agent_execution_modes\""));
        assert!(raw_req.contains("\"auto_tools\""));
    }
}

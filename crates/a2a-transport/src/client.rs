use crate::outbox::EncryptedOutbox;
use a2a_protocol::ErrorCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::stream::FuturesUnordered;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;

pub const DEFAULT_RELAY_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
pub const DEFAULT_WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_WS_IO_TIMEOUT: Duration = Duration::from_secs(150);
pub const DEFAULT_WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
pub const DEFAULT_POOL_IDLE_TTL: Duration = Duration::from_secs(45);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

#[allow(deprecated)]
fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
tokio::task_local! {
    static TEST_TLS_ROOTS: std::sync::Arc<rustls::RootCertStore>;
}

fn ws_error_to_io(err: tokio_tungstenite::tungstenite::Error) -> io::Error {
    use tokio_tungstenite::tungstenite::Error as WsError;
    match err {
        WsError::Io(inner) => inner,
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            io::Error::new(io::ErrorKind::UnexpectedEof, err)
        }
        other => io::Error::other(other),
    }
}

async fn connect_ws(url: &str) -> io::Result<PooledSocket> {
    connect_ws_with_timeout(url, DEFAULT_WS_CONNECT_TIMEOUT).await
}

async fn connect_ws_with_timeout(url: &str, timeout: Duration) -> io::Result<PooledSocket> {
    ensure_rustls_provider();
    let connect_fut = async {
        #[cfg(test)]
        if let Ok(roots) = TEST_TLS_ROOTS.try_with(std::sync::Arc::clone) {
            let config = rustls::ClientConfig::builder()
                .with_root_certificates((*roots).clone())
                .with_no_client_auth();
            let (socket, _) = tokio_tungstenite::connect_async_tls_with_config(
                url,
                None,
                false,
                Some(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(
                    config,
                ))),
            )
            .await
            .map_err(ws_error_to_io)?;
            return Ok(socket);
        }
        let (socket, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(ws_error_to_io)?;
        Ok(socket)
    };
    tokio::time::timeout(timeout, connect_fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "websocket connect timed out"))?
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ClientConfig {
    pub allow_insecure_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct WireReceipt {
    message_id: String,
}

/// Magic prefix for an optional lightweight routing header placed in front of
/// an envelope frame. `blind_relay` routes on this header alone without parsing
/// the envelope body; frames without the prefix fall back to full parsing.
pub const ROUTE_HEADER_MAGIC: &[u8; 4] = b"A2RH";
pub const MAX_ROUTE_ORG_ID_BYTES: usize = 256;

/// Encode a caller frame carrying only a lightweight routing header
/// (`magic || u16 BE len || org_id || envelope wire`).
pub fn encode_routed_frame(org_id: &str, wire: &[u8]) -> io::Result<Vec<u8>> {
    let org = org_id.as_bytes();
    if org.is_empty() || org.len() > MAX_ROUTE_ORG_ID_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route header org_id must be 1..=256 bytes",
        ));
    }
    if wire.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route header wire must not be empty",
        ));
    }
    let mut frame = Vec::with_capacity(4 + 2 + org.len() + wire.len());
    frame.extend_from_slice(ROUTE_HEADER_MAGIC);
    frame.extend_from_slice(&(org.len() as u16).to_be_bytes());
    frame.extend_from_slice(org);
    frame.extend_from_slice(wire);
    Ok(frame)
}

/// Decode an optional lightweight routing header. Returns `Ok(None)` when the
/// frame has no routing header and must be parsed as a full envelope.
pub fn decode_routed_frame(frame: &[u8]) -> Result<Option<(String, &[u8])>, ErrorCode> {
    if !frame.starts_with(ROUTE_HEADER_MAGIC) {
        return Ok(None);
    }
    if frame.len() < 6 {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    let len = u16::from_be_bytes([frame[4], frame[5]]) as usize;
    if len == 0 || len > MAX_ROUTE_ORG_ID_BYTES || frame.len() < 6 + len {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    let org = std::str::from_utf8(&frame[6..6 + len]).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if org.trim().is_empty() {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    let wire = &frame[6 + len..];
    if wire.is_empty() {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    Ok(Some((org.to_string(), wire)))
}

type PooledSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct IdleSocket {
    socket: PooledSocket,
    last_active: Instant,
}

/// Reusable client WebSocket connections to one gateway/relay URL.
///
/// Connections are kept open across requests (so the WS handshake and TLS
/// setup happen once per connection, not per request), handed out
/// exclusively to one in-flight request at a time, automatically evicted
/// once idle beyond `idle_ttl`, and transparently re-established when the
/// peer closed or a recycled connection fails/times out mid-flight.
pub struct ConnectionPool {
    url: String,
    config: ClientConfig,
    max_idle: usize,
    idle_ttl: Duration,
    connect_timeout: Duration,
    io_timeout: Duration,
    idle: Mutex<Vec<IdleSocket>>,
}

impl ConnectionPool {
    pub fn new(url: &str, config: ClientConfig, max_idle: usize) -> io::Result<Self> {
        validate_gateway_url(url, config)?;
        Ok(Self {
            url: url.to_string(),
            config,
            max_idle: max_idle.max(1),
            idle_ttl: DEFAULT_POOL_IDLE_TTL,
            connect_timeout: DEFAULT_WS_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_WS_IO_TIMEOUT,
            idle: Mutex::new(Vec::new()),
        })
    }

    pub fn with_idle_ttl(mut self, idle_ttl: Duration) -> Self {
        self.idle_ttl = idle_ttl;
        self
    }

    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    async fn connect_fresh(&self) -> io::Result<PooledSocket> {
        connect_ws_with_timeout(&self.url, self.connect_timeout).await
    }

    /// Returns the socket plus whether it came from the idle pool (recycled).
    /// Idle sockets older than `idle_ttl` are evicted automatically.
    async fn take_or_connect(&self) -> io::Result<(PooledSocket, bool)> {
        let candidate = {
            let mut idle = self.idle.lock().expect("pool lock");
            let mut chosen = None;
            while let Some(entry) = idle.pop() {
                if !self.idle_ttl.is_zero() && entry.last_active.elapsed() >= self.idle_ttl {
                    drop(entry.socket);
                    continue;
                }
                chosen = Some(entry.socket);
                break;
            }
            chosen
        };
        if let Some(socket) = candidate {
            return Ok((socket, true));
        }
        Ok((self.connect_fresh().await?, false))
    }

    fn recycle(&self, socket: PooledSocket) {
        let now = Instant::now();
        let mut idle = self.idle.lock().expect("pool lock");
        if !self.idle_ttl.is_zero() {
            idle.retain(|entry| now.saturating_duration_since(entry.last_active) < self.idle_ttl);
        }
        if idle.len() < self.max_idle {
            idle.push(IdleSocket {
                socket,
                last_active: now,
            });
        }
    }

    pub fn idle_count(&self) -> usize {
        let mut idle = self.idle.lock().expect("pool lock");
        if !self.idle_ttl.is_zero() {
            idle.retain(|entry| entry.last_active.elapsed() < self.idle_ttl);
        }
        idle.len()
    }

    /// Send one request frame and wait for its response. Reuses an idle
    /// connection when available and retries exactly once on a brand-new
    /// connection only if a *recycled* connection failed. A freshly opened
    /// connection that fails is reported directly without a duplicate send.
    pub async fn send(&self, frame: Vec<u8>) -> io::Result<Vec<u8>> {
        self.send_with_timeout(frame, self.io_timeout).await
    }

    pub async fn send_with_timeout(
        &self,
        frame: Vec<u8>,
        io_timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        let _ = self.config;
        let (mut socket, recycled) = self.take_or_connect().await?;
        match request_once_with_timeout(&mut socket, frame.clone(), io_timeout).await {
            Ok(response) => {
                self.recycle(socket);
                Ok(response)
            }
            Err(error) => {
                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, socket.close(None)).await;
                if !recycled {
                    return Err(error);
                }
                let mut fresh = self.connect_fresh().await?;
                match request_once_with_timeout(&mut fresh, frame, io_timeout).await {
                    Ok(response) => {
                        self.recycle(fresh);
                        Ok(response)
                    }
                    Err(error) => {
                        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, fresh.close(None)).await;
                        Err(error)
                    }
                }
            }
        }
    }

    /// Send an envelope carrying a lightweight routing header.
    pub async fn send_routed(&self, org_id: &str, wire: Vec<u8>) -> io::Result<Vec<u8>> {
        self.send_routed_with_timeout(org_id, wire, self.io_timeout)
            .await
    }

    pub async fn send_routed_with_timeout(
        &self,
        org_id: &str,
        wire: Vec<u8>,
        io_timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        let frame = encode_routed_frame(org_id, &wire)?;
        self.send_with_timeout(frame, io_timeout).await
    }
}

async fn request_once_with_timeout(
    socket: &mut PooledSocket,
    frame: Vec<u8>,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    tokio::time::timeout(timeout, request_once(socket, frame))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "websocket request timed out"))?
}

async fn request_once(socket: &mut PooledSocket, frame: Vec<u8>) -> io::Result<Vec<u8>> {
    socket
        .send(Message::Binary(frame.into()))
        .await
        .map_err(ws_error_to_io)?;
    loop {
        let response = socket
            .next()
            .await
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "gateway closed connection")
            })?
            .map_err(ws_error_to_io)?;
        match response {
            Message::Binary(bytes) => return Ok(bytes.to_vec()),
            Message::Text(text) => return Ok(text.as_bytes().to_vec()),
            Message::Ping(payload) => {
                socket
                    .send(Message::Pong(payload))
                    .await
                    .map_err(ws_error_to_io)?;
            }
            Message::Pong(_) | Message::Frame(_) => {}
            Message::Close(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "gateway closed connection",
                ))
            }
        }
    }
}

pub async fn send_envelope(url: &str, wire: Vec<u8>) -> io::Result<Vec<u8>> {
    send_envelope_with_config(url, wire, ClientConfig::default()).await
}

pub async fn send_envelope_with_config(
    url: &str,
    wire: Vec<u8>,
    config: ClientConfig,
) -> io::Result<Vec<u8>> {
    send_envelope_with_timeout(url, wire, config, DEFAULT_WS_IO_TIMEOUT).await
}

pub async fn send_envelope_with_timeout(
    url: &str,
    wire: Vec<u8>,
    config: ClientConfig,
    io_timeout: Duration,
) -> io::Result<Vec<u8>> {
    validate_gateway_url(url, config)?;
    let mut socket = connect_ws_with_timeout(url, DEFAULT_WS_CONNECT_TIMEOUT).await?;
    let response = request_once_with_timeout(&mut socket, wire, io_timeout).await;
    let close_res = tokio::time::timeout(WS_CLOSE_TIMEOUT, socket.close(None))
        .await
        .ok()
        .transpose()
        .map_err(ws_error_to_io);
    let response = response?;
    let _ = close_res?;
    Ok(response)
}

pub async fn flush_outbox(url: &str, outbox: &mut EncryptedOutbox) -> io::Result<usize> {
    flush_outbox_with_config(url, outbox, ClientConfig::default()).await
}

pub async fn flush_outbox_with_config(
    url: &str,
    outbox: &mut EncryptedOutbox,
    config: ClientConfig,
) -> io::Result<usize> {
    let pending = outbox
        .pending()
        .map_err(|error| io::Error::other(format!("outbox decryption failed: {error:?}")))?;
    let mut delivered = 0;
    for pending_envelope in pending {
        let response = send_envelope_with_config(url, pending_envelope.wire, config).await?;
        let receipt: WireReceipt = serde_json::from_slice(&response).map_err(io::Error::other)?;
        if receipt.message_id != pending_envelope.message_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gateway acknowledged a different message",
            ));
        }
        outbox.acknowledge(&receipt.message_id);
        delivered += 1;
    }
    Ok(delivered)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegisterMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub org_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegisteredMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub org_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RelayChallengeMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub org_id: String,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegisterProofMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub org_id: String,
    pub nonce: String,
    pub key_id: String,
    pub org_public_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PresenceQueryMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub org_id: String,
    pub nonce: String,
    pub key_id: String,
    pub org_public_key: String,
    pub signature: String,
    pub org_ids: Vec<String>,
}

pub const RELAY_REGISTER_DOMAIN: &str = "a2a-relay-register-v1";
pub const RELAY_PRESENCE_DOMAIN: &str = "a2a-relay-presence-v1";

pub fn relay_register_message(org_id: &str, nonce: &str) -> String {
    format!("{RELAY_REGISTER_DOMAIN}\n{org_id}\n{nonce}\n")
}

pub fn relay_presence_message(org_id: &str, nonce: &str) -> String {
    format!("{RELAY_PRESENCE_DOMAIN}\n{org_id}\n{nonce}\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPairingPutRequest {
    pub mailbox_id: String,
    pub ttl_seconds: u64,
    pub owner_hash: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPairingStored {
    pub mailbox_id: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPairingOfferBox {
    pub mailbox_id: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
    pub expires_at: String,
    pub acked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayPairingPollResult {
    Waiting {
        mailbox_id: String,
        expires_at: String,
    },
    AckReady {
        mailbox_id: String,
        expires_at: String,
        nonce: String,
        ciphertext: String,
    },
}

async fn relay_text_rpc(
    url: &str,
    request: &serde_json::Value,
    config: ClientConfig,
    timeout: Duration,
) -> io::Result<serde_json::Value> {
    validate_gateway_url(url, config)?;
    let text = serde_json::to_string(request).map_err(io::Error::other)?;
    let fut = async {
        let mut socket = connect_ws_with_timeout(url, timeout).await?;
        socket
            .send(Message::Text(text.into()))
            .await
            .map_err(ws_error_to_io)?;
        let reply = loop {
            let msg = socket
                .next()
                .await
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "relay closed connection")
                })?
                .map_err(ws_error_to_io)?;
            match msg {
                Message::Text(t) => break t,
                Message::Ping(p) => {
                    socket
                        .send(Message::Pong(p))
                        .await
                        .map_err(ws_error_to_io)?;
                }
                Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "relay closed connection",
                    ))
                }
                Message::Binary(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected binary frame in relay text RPC",
                    ))
                }
            }
        };
        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, socket.close(None)).await;
        let parsed: serde_json::Value = serde_json::from_str(&reply).map_err(io::Error::other)?;
        if let Some(code) = parsed.get("error").and_then(serde_json::Value::as_str) {
            let msg = parsed
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let kind = match code {
                "PAIRING_NOT_FOUND" => io::ErrorKind::NotFound,
                "MAILBOX_EXISTS" | "PAIRING_ALREADY_ACKED" => io::ErrorKind::AlreadyExists,
                "PAIRING_UNAUTHORIZED" | "UNTRUSTED_ORG_KEY" | "UNAUTHENTICATED_ORG" => {
                    io::ErrorKind::PermissionDenied
                }
                "INVALID_REGISTRATION" => io::ErrorKind::Unsupported,
                _ => io::ErrorKind::InvalidData,
            };
            return Err(io::Error::new(kind, format!("{code}: {msg}")));
        }
        Ok(parsed)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay RPC timed out"))?
}

pub async fn relay_pairing_put(
    url: &str,
    req: &RelayPairingPutRequest,
    config: ClientConfig,
) -> io::Result<RelayPairingStored> {
    let payload = serde_json::json!({
        "type": "pair_put",
        "mailbox_id": req.mailbox_id,
        "ttl_seconds": req.ttl_seconds,
        "owner_hash": req.owner_hash,
        "salt": req.salt,
        "nonce": req.nonce,
        "ciphertext": req.ciphertext,
    });
    let resp = relay_text_rpc(url, &payload, config, DEFAULT_WS_HANDSHAKE_TIMEOUT).await?;
    Ok(RelayPairingStored {
        mailbox_id: resp
            .get("mailbox_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&req.mailbox_id)
            .to_string(),
        expires_at: resp
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

pub async fn relay_pairing_get(
    url: &str,
    mailbox_id: &str,
    config: ClientConfig,
) -> io::Result<RelayPairingOfferBox> {
    let payload = serde_json::json!({
        "type": "pair_get",
        "mailbox_id": mailbox_id,
    });
    let resp = relay_text_rpc(url, &payload, config, DEFAULT_WS_HANDSHAKE_TIMEOUT).await?;
    let salt = resp
        .get("salt")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing salt"))?
        .to_string();
    let nonce = resp
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing nonce"))?
        .to_string();
    let ciphertext = resp
        .get("ciphertext")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing ciphertext"))?
        .to_string();
    let expires_at = resp
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let acked = resp
        .get("acked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Ok(RelayPairingOfferBox {
        mailbox_id: mailbox_id.to_string(),
        salt,
        nonce,
        ciphertext,
        expires_at,
        acked,
    })
}

pub async fn relay_pairing_ack(
    url: &str,
    mailbox_id: &str,
    nonce: &str,
    ciphertext: &str,
    config: ClientConfig,
) -> io::Result<()> {
    let payload = serde_json::json!({
        "type": "pair_ack",
        "mailbox_id": mailbox_id,
        "nonce": nonce,
        "ciphertext": ciphertext,
    });
    let _ = relay_text_rpc(url, &payload, config, DEFAULT_WS_HANDSHAKE_TIMEOUT).await?;
    Ok(())
}

pub async fn relay_pairing_poll(
    url: &str,
    mailbox_id: &str,
    owner_secret: &str,
    config: ClientConfig,
) -> io::Result<RelayPairingPollResult> {
    let payload = serde_json::json!({
        "type": "pair_poll",
        "mailbox_id": mailbox_id,
        "owner_secret": owner_secret,
    });
    let resp = relay_text_rpc(url, &payload, config, DEFAULT_WS_HANDSHAKE_TIMEOUT).await?;
    let status = resp
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("waiting");
    let expires_at = resp
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    if status == "ack_ready" {
        let nonce = resp
            .get("nonce")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing ack nonce"))?
            .to_string();
        let ciphertext = resp
            .get("ciphertext")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing ack ciphertext"))?
            .to_string();
        Ok(RelayPairingPollResult::AckReady {
            mailbox_id: mailbox_id.to_string(),
            expires_at,
            nonce,
            ciphertext,
        })
    } else {
        Ok(RelayPairingPollResult::Waiting {
            mailbox_id: mailbox_id.to_string(),
            expires_at,
        })
    }
}

pub async fn relay_pairing_delete(
    url: &str,
    mailbox_id: &str,
    owner_secret: &str,
    config: ClientConfig,
) -> io::Result<()> {
    let payload = serde_json::json!({
        "type": "pair_delete",
        "mailbox_id": mailbox_id,
        "owner_secret": owner_secret,
    });
    let _ = relay_text_rpc(url, &payload, config, DEFAULT_WS_HANDSHAKE_TIMEOUT).await?;
    Ok(())
}

/// Authenticated peer presence query against a blind relay.
///
/// Authenticates `registration.org_id` via an Ed25519 challenge-response proof
/// and queries ONLY the explicitly listed `peer_org_ids`.
pub async fn query_relay_peer_presence(
    url: &str,
    registration: RelayRegistration<'_>,
    peer_org_ids: &[String],
    config: ClientConfig,
    timeout: Duration,
) -> io::Result<std::collections::BTreeMap<String, bool>> {
    validate_gateway_url(url, config)?;
    if registration.org_id.trim().is_empty() || registration.key_id.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "org_id and key_id must not be empty",
        ));
    }
    if peer_org_ids.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let fut = async {
        let mut socket = connect_ws_with_timeout(url, timeout).await?;
        let auth_req = serde_json::json!({
            "type": "presence_auth",
            "org_id": registration.org_id,
        })
        .to_string();
        socket
            .send(Message::Text(auth_req.into()))
            .await
            .map_err(ws_error_to_io)?;
        let challenge_frame = socket
            .next()
            .await
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay closed before presence challenge",
                )
            })?
            .map_err(ws_error_to_io)?;
        let Message::Text(challenge_text) = challenge_frame else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay returned non-text presence challenge",
            ));
        };
        if let Ok(err_val) = serde_json::from_str::<serde_json::Value>(&challenge_text) {
            if let Some(code) = err_val.get("error").and_then(serde_json::Value::as_str) {
                let kind = if code == "INVALID_REGISTRATION" {
                    io::ErrorKind::Unsupported
                } else {
                    io::ErrorKind::PermissionDenied
                };
                return Err(io::Error::new(
                    kind,
                    format!(
                        "{code}: {}",
                        err_val
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                    ),
                ));
            }
        }
        let challenge: RelayChallengeMessage =
            serde_json::from_str(&challenge_text).map_err(io::Error::other)?;
        if challenge.kind != "challenge"
            || challenge.org_id != registration.org_id
            || challenge.nonce.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected relay presence challenge",
            ));
        }
        let message = relay_presence_message(registration.org_id, &challenge.nonce);
        let signature = registration.signing_key.sign(message.as_bytes());
        let query = PresenceQueryMessage {
            kind: "presence_query".into(),
            org_id: registration.org_id.to_string(),
            nonce: challenge.nonce,
            key_id: registration.key_id.to_string(),
            org_public_key: registration
                .signing_key
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            org_ids: peer_org_ids.to_vec(),
        };
        socket
            .send(Message::Text(
                serde_json::to_string(&query)
                    .map_err(io::Error::other)?
                    .into(),
            ))
            .await
            .map_err(ws_error_to_io)?;
        let result_frame = socket
            .next()
            .await
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay closed before presence result",
                )
            })?
            .map_err(ws_error_to_io)?;
        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, socket.close(None)).await;
        let Message::Text(result_text) = result_frame else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay returned non-text presence result",
            ));
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&result_text).map_err(io::Error::other)?;
        if let Some(code) = parsed.get("error").and_then(serde_json::Value::as_str) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{code}: {}",
                    parsed
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                ),
            ));
        }
        let online_obj = parsed
            .get("online")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing presence online map")
            })?;
        let mut out = std::collections::BTreeMap::new();
        for (org, val) in online_obj {
            if let Some(b) = val.as_bool() {
                out.insert(org.clone(), b);
            }
        }
        Ok(out)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay presence query timed out"))?
}

pub struct RelayRegistration<'a> {
    pub org_id: &'a str,
    pub key_id: &'a str,
    pub signing_key: &'a SigningKey,
}

/// Connect outbound to a blind relay, register `org_id`, and serve forwarded
/// encrypted envelope frames until `max_requests` are processed or the socket
/// closes.
pub async fn serve_outbound_relay<R, F, Fut>(
    url: &str,
    registration: RelayRegistration<'_>,
    config: ClientConfig,
    max_requests: Option<usize>,
    on_ready: R,
    handler: F,
) -> io::Result<()>
where
    R: FnOnce(),
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Vec<u8>> + Send,
{
    serve_outbound_relay_with_heartbeat(
        url,
        registration,
        config,
        max_requests,
        Some(DEFAULT_RELAY_HEARTBEAT_INTERVAL),
        on_ready,
        handler,
    )
    .await
}

/// Connect outbound to a blind relay, register `org_id`, send periodic
/// WebSocket Ping frames at `heartbeat_interval` (detecting missed Pong
/// timeouts), and serve forwarded encrypted envelope frames until
/// `max_requests` are processed or the socket closes.
pub async fn serve_outbound_relay_with_heartbeat<R, F, Fut>(
    url: &str,
    registration: RelayRegistration<'_>,
    config: ClientConfig,
    max_requests: Option<usize>,
    heartbeat_interval: Option<Duration>,
    on_ready: R,
    handler: F,
) -> io::Result<()>
where
    R: FnOnce(),
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Vec<u8>> + Send,
{
    serve_outbound_relay_with_shutdown(
        url,
        registration,
        config,
        max_requests,
        heartbeat_interval,
        None,
        on_ready,
        handler,
    )
    .await
}

async fn wait_for_shutdown(shutdown: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    if let Some(rx) = shutdown.as_mut() {
        loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    } else {
        std::future::pending::<()>().await;
    }
}

/// Connect outbound to a blind relay, register `org_id`, send periodic
/// WebSocket Ping frames at `heartbeat_interval`, and serve forwarded frames
/// until `max_requests` are processed, the socket closes, or `shutdown` flips
/// to `true` (e.g. local Kill Switch).
#[allow(clippy::too_many_arguments)]
pub async fn serve_outbound_relay_with_shutdown<R, F, Fut>(
    url: &str,
    registration: RelayRegistration<'_>,
    config: ClientConfig,
    max_requests: Option<usize>,
    heartbeat_interval: Option<Duration>,
    mut shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    on_ready: R,
    mut handler: F,
) -> io::Result<()>
where
    R: FnOnce(),
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Vec<u8>> + Send,
{
    if shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Ok(());
    }
    validate_gateway_url(url, config)?;
    let org_id = registration.org_id;
    if org_id.trim().is_empty() || registration.key_id.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "org_id and key_id must not be empty",
        ));
    }

    let connect_and_register = async {
        let mut socket = connect_ws(url).await?;
        let register = serde_json::to_string(&RegisterMessage {
            kind: "register".into(),
            org_id: org_id.to_string(),
        })
        .map_err(io::Error::other)?;
        socket
            .send(Message::Text(register.into()))
            .await
            .map_err(ws_error_to_io)?;
        let challenge_frame = socket
            .next()
            .await
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay closed before challenge",
                )
            })?
            .map_err(ws_error_to_io)?;
        let Message::Text(challenge_text) = challenge_frame else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay returned non-text registration challenge",
            ));
        };
        let challenge: RelayChallengeMessage =
            serde_json::from_str(&challenge_text).map_err(io::Error::other)?;
        if challenge.kind != "challenge" || challenge.org_id != org_id || challenge.nonce.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected relay registration challenge",
            ));
        }
        let message = relay_register_message(org_id, &challenge.nonce);
        let signature = registration.signing_key.sign(message.as_bytes());
        let proof = RegisterProofMessage {
            kind: "register-proof".into(),
            org_id: org_id.to_string(),
            nonce: challenge.nonce,
            key_id: registration.key_id.to_string(),
            org_public_key: registration
                .signing_key
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        };
        socket
            .send(Message::Text(
                serde_json::to_string(&proof)
                    .map_err(io::Error::other)?
                    .into(),
            ))
            .await
            .map_err(ws_error_to_io)?;
        let ack = socket
            .next()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "relay closed before ack"))?
            .map_err(ws_error_to_io)?;
        match ack {
            Message::Text(text) => {
                if let Ok(error) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(code) = error.get("error").and_then(serde_json::Value::as_str) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "relay rejected registration: {code}: {}",
                                error
                                    .get("message")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("")
                            ),
                        ));
                    }
                }
                let parsed: RegisteredMessage =
                    serde_json::from_str(&text).map_err(io::Error::other)?;
                if parsed.kind != "registered" || parsed.org_id != org_id {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected relay registration ack",
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "relay returned non-text registration ack",
                ));
            }
        }
        Ok(socket)
    };

    let mut socket = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown) => {
            return Ok(());
        }
        res = tokio::time::timeout(DEFAULT_WS_HANDSHAKE_TIMEOUT, connect_and_register) => {
            res.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay registration handshake timed out",
                )
            })??
        }
    };
    if shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
        let _ = socket.close(None).await;
        return Ok(());
    }
    on_ready();

    let mut handled = 0usize;
    let mut dispatched = 0usize;
    let mut socket_closed = false;
    const MAX_INFLIGHT_RELAY_REQUESTS: usize = 128;
    type InflightRelayFuture<'a> =
        std::pin::Pin<Box<dyn Future<Output = (Vec<u8>, Vec<u8>)> + Send + 'a>>;
    let mut inflight: FuturesUnordered<InflightRelayFuture<'_>> = FuturesUnordered::new();
    let heartbeat_period = heartbeat_interval.filter(|period| !period.is_zero());
    let mut heartbeat = heartbeat_period.map(|period| {
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval
    });
    let mut awaiting_pong = false;

    loop {
        if shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
            inflight.clear();
            break;
        }
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => {
                inflight.clear();
                let _ = socket.close(None).await;
                return Ok(());
            }
            Some((request_id, response)) = inflight.next(), if !inflight.is_empty() => {
                if shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
                    inflight.clear();
                    break;
                }
                let mut reply = Vec::with_capacity(8 + response.len());
                reply.extend_from_slice(&request_id);
                reply.extend_from_slice(&response);
                let send_res = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown) => {
                        inflight.clear();
                        let _ = socket.close(None).await;
                        return Ok(());
                    }
                    sent = socket.send(Message::Binary(reply.into())) => sent,
                };
                send_res.map_err(ws_error_to_io)?;
                handled += 1;
                if max_requests.is_some_and(|limit| handled >= limit) {
                    break;
                }
                if socket_closed && inflight.is_empty() {
                    break;
                }
            }
            incoming = socket.next(), if !socket_closed => {
                let Some(frame) = incoming else {
                    socket_closed = true;
                    if inflight.is_empty() {
                        break;
                    }
                    continue;
                };
                let message = frame.map_err(ws_error_to_io)?;
                awaiting_pong = false;
                match message {
                    Message::Binary(bytes) => {
                        if bytes.len() < 8 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "relay frame missing request correlation prefix",
                            ));
                        }
                        if max_requests.is_some_and(|limit| dispatched >= limit) {
                            // Limit already reached; ignore excess binary frames while
                            // continuing to pump Ping/Pong/Close until inflight finishes.
                            continue;
                        }
                        let request_id = bytes[..8].to_vec();
                        if inflight.len() >= MAX_INFLIGHT_RELAY_REQUESTS {
                            let err_payload =
                                br#"{"error":"EnvRateLimited","message":"provider inflight capacity exceeded"}"#;
                            let mut reply = Vec::with_capacity(8 + err_payload.len());
                            reply.extend_from_slice(&request_id);
                            reply.extend_from_slice(err_payload);
                            let send_res = tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut shutdown) => {
                                    inflight.clear();
                                    let _ = socket.close(None).await;
                                    return Ok(());
                                }
                                sent = socket.send(Message::Binary(reply.into())) => sent,
                            };
                            send_res.map_err(ws_error_to_io)?;
                            continue;
                        }
                        let wire = bytes[8..].to_vec();
                        dispatched += 1;
                        let fut = handler(wire);
                        inflight.push(Box::pin(async move {
                            let response = fut.await;
                            (request_id, response)
                        }));
                    }
                    Message::Ping(payload) => {
                        socket
                            .send(Message::Pong(payload))
                            .await
                            .map_err(ws_error_to_io)?;
                    }
                    Message::Close(_) => {
                        socket_closed = true;
                        if inflight.is_empty() {
                            break;
                        }
                    }
                    Message::Pong(_) | Message::Text(_) | Message::Frame(_) => {}
                }
            }
            _ = async {
                if let Some(interval) = heartbeat.as_mut() {
                    interval.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if awaiting_pong {
                    inflight.clear();
                    let _ = socket.close(None).await;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "relay websocket heartbeat pong timeout",
                    ));
                }
                socket
                    .send(Message::Ping(Default::default()))
                    .await
                    .map_err(ws_error_to_io)?;
                awaiting_pong = true;
            }
        }
    }
    inflight.clear();
    let _ = socket.close(None).await;
    Ok(())
}

pub fn validate_gateway_url(value: &str, config: ClientConfig) -> io::Result<()> {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway URL must not be empty or contain whitespace or control characters",
        ));
    }
    let (scheme, after_scheme) = value.split_once("://").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway must use wss:// (ws:// is limited to explicit loopback testing)",
        )
    })?;
    if !scheme.eq_ignore_ascii_case("wss") && !scheme.eq_ignore_ascii_case("ws") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway must use wss:// (ws:// is limited to explicit loopback testing)",
        ));
    }
    if after_scheme.is_empty() || after_scheme.starts_with(['/', '?', '#']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway URL must include a host",
        ));
    }
    let url =
        Url::parse(value).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway URL must not contain userinfo credentials",
        ));
    }
    if url.fragment().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway URL must not contain a fragment",
        ));
    }
    let Some(host) = url.host() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway URL must include a host",
        ));
    };
    if is_disallowed_ip_host(&host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway URL host IP literal is non-routable or link-local",
        ));
    }
    if url.scheme() == "wss" {
        return Ok(());
    }
    if config.allow_insecure_loopback && url.scheme() == "ws" && is_loopback(&url) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "gateway must use wss:// (ws:// is limited to explicit loopback testing)",
    ))
}

fn is_disallowed_ipv4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_link_local() || ip.is_broadcast() || ip.is_multicast()
}

fn is_disallowed_ip_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(ip) => is_disallowed_ipv4(*ip),
        url::Host::Ipv6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_disallowed_ipv4(mapped);
            }
            let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
            ip.is_unspecified() || is_link_local || ip.is_multicast()
        }
        url::Host::Domain(_) => false,
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    }
}

/// Returns `true` when `value` parses as a URL targeting an IPv4 or IPv6
/// loopback literal (`127.0.0.1` / `[::1]`).
pub fn is_loopback_url(value: &str) -> bool {
    Url::parse(value.trim()).is_ok_and(|url| is_loopback(&url))
}

/// Returns `true` when `value` parses as an `https://` URL pointing to a
/// non-loopback host (suitable for cross-device pairing endpoints).
pub fn is_external_https_url(value: &str) -> bool {
    Url::parse(value.trim())
        .is_ok_and(|url| url.scheme() == "https" && url.host().is_some() && !is_loopback(&url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // Test Root CA + signed end-entity ECDSA P-256 cert (SAN=IP:127.0.0.1,
    // BasicConstraints CA=false, EKU=serverAuth, valid 2025..2124) for local wss:// tests.
    const TEST_CA_CERT_DER: &[u8] = &[
        48, 130, 1, 63, 48, 129, 230, 160, 3, 2, 1, 2, 2, 1, 1, 48, 10, 6, 8, 42, 134, 72, 206, 61,
        4, 3, 2, 48, 22, 49, 20, 48, 18, 6, 3, 85, 4, 3, 12, 11, 65, 50, 65, 32, 84, 101, 115, 116,
        32, 67, 65, 48, 32, 23, 13, 50, 53, 48, 49, 48, 49, 48, 48, 48, 48, 48, 48, 90, 24, 15, 50,
        49, 50, 52, 49, 50, 48, 56, 48, 48, 48, 48, 48, 48, 90, 48, 22, 49, 20, 48, 18, 6, 3, 85,
        4, 3, 12, 11, 65, 50, 65, 32, 84, 101, 115, 116, 32, 67, 65, 48, 89, 48, 19, 6, 7, 42, 134,
        72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 155, 40, 197, 25, 80,
        26, 115, 96, 16, 199, 199, 88, 93, 196, 63, 71, 204, 180, 6, 171, 2, 32, 162, 178, 128, 86,
        133, 8, 7, 213, 150, 29, 218, 170, 56, 93, 96, 225, 4, 57, 177, 37, 137, 16, 91, 14, 234,
        61, 244, 161, 14, 5, 185, 12, 191, 167, 238, 75, 190, 31, 216, 115, 28, 99, 163, 35, 48,
        33, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29, 15,
        1, 1, 255, 4, 4, 3, 2, 2, 132, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48,
        69, 2, 33, 0, 188, 0, 104, 38, 13, 199, 216, 55, 191, 230, 211, 240, 201, 60, 113, 119,
        120, 189, 221, 29, 181, 193, 74, 188, 28, 217, 211, 32, 226, 11, 65, 81, 2, 32, 80, 177,
        121, 47, 210, 28, 204, 251, 4, 206, 184, 18, 141, 74, 132, 129, 148, 63, 231, 218, 173,
        205, 215, 89, 200, 89, 102, 230, 63, 114, 124, 108,
    ];
    const TEST_LEAF_CERT_DER: &[u8] = &[
        48, 130, 1, 81, 48, 129, 247, 160, 3, 2, 1, 2, 2, 1, 2, 48, 10, 6, 8, 42, 134, 72, 206, 61,
        4, 3, 2, 48, 22, 49, 20, 48, 18, 6, 3, 85, 4, 3, 12, 11, 65, 50, 65, 32, 84, 101, 115, 116,
        32, 67, 65, 48, 32, 23, 13, 50, 53, 48, 49, 48, 49, 48, 48, 48, 48, 48, 48, 90, 24, 15, 50,
        49, 50, 52, 49, 50, 48, 56, 48, 48, 48, 48, 48, 48, 90, 48, 20, 49, 18, 48, 16, 6, 3, 85,
        4, 3, 12, 9, 49, 50, 55, 46, 48, 46, 48, 46, 49, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206,
        61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 142, 215, 202, 235, 144, 161,
        96, 145, 112, 166, 73, 213, 243, 42, 35, 101, 25, 202, 92, 180, 194, 123, 171, 49, 249,
        105, 173, 132, 96, 36, 52, 212, 9, 228, 142, 105, 176, 165, 215, 133, 238, 212, 85, 173,
        167, 135, 164, 44, 133, 39, 127, 101, 125, 74, 102, 57, 134, 237, 157, 120, 150, 64, 167,
        93, 163, 54, 48, 52, 48, 12, 6, 3, 85, 29, 19, 1, 1, 255, 4, 2, 48, 0, 48, 15, 6, 3, 85,
        29, 17, 4, 8, 48, 6, 135, 4, 127, 0, 0, 1, 48, 19, 6, 3, 85, 29, 37, 4, 12, 48, 10, 6, 8,
        43, 6, 1, 5, 5, 7, 3, 1, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 73, 0, 48, 70, 2,
        33, 0, 138, 63, 33, 51, 63, 224, 212, 180, 32, 19, 184, 228, 92, 213, 155, 190, 174, 2, 78,
        47, 210, 75, 84, 92, 140, 6, 244, 3, 156, 224, 132, 247, 2, 33, 0, 201, 166, 163, 35, 72,
        104, 196, 50, 149, 149, 88, 190, 81, 26, 131, 45, 251, 89, 99, 64, 190, 0, 227, 78, 30,
        203, 120, 126, 75, 180, 6, 114,
    ];
    const TEST_LEAF_KEY_DER: &[u8] = &[
        48, 129, 135, 2, 1, 0, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206,
        61, 3, 1, 7, 4, 109, 48, 107, 2, 1, 1, 4, 32, 50, 50, 78, 159, 67, 93, 133, 196, 137, 220,
        109, 148, 124, 24, 94, 75, 223, 161, 238, 210, 176, 250, 64, 5, 19, 159, 25, 217, 54, 79,
        16, 250, 161, 68, 3, 66, 0, 4, 142, 215, 202, 235, 144, 161, 96, 145, 112, 166, 73, 213,
        243, 42, 35, 101, 25, 202, 92, 180, 194, 123, 171, 49, 249, 105, 173, 132, 96, 36, 52, 212,
        9, 228, 142, 105, 176, 165, 215, 133, 238, 212, 85, 173, 167, 135, 164, 44, 133, 39, 127,
        101, 125, 74, 102, 57, 134, 237, 157, 120, 150, 64, 167, 93,
    ];

    fn test_tls_acceptor() -> TlsAcceptor {
        ensure_rustls_provider();
        let leaf = CertificateDer::from(TEST_LEAF_CERT_DER.to_vec());
        let ca = CertificateDer::from(TEST_CA_CERT_DER.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_DER.to_vec()));
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf, ca], key)
            .expect("valid test TLS config");
        TlsAcceptor::from(Arc::new(config))
    }

    fn test_root_store() -> Arc<rustls::RootCertStore> {
        ensure_rustls_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(TEST_CA_CERT_DER.to_vec()))
            .expect("add test CA cert");
        Arc::new(roots)
    }

    #[tokio::test]
    async fn wss_production_connect_enforces_tls_without_missing_tls_error() {
        let acceptor = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_attempted = Arc::new(AtomicBool::new(false));
        let server_flag = Arc::clone(&tls_attempted);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            server_flag.store(true, Ordering::SeqCst);
            let _ = acceptor.accept(tcp).await;
        });

        let err = send_envelope_with_config(
            &format!("wss://{addr}"),
            b"ping".to_vec(),
            ClientConfig::default(),
        )
        .await
        .unwrap_err();
        server.await.unwrap();
        assert!(tls_attempted.load(Ordering::SeqCst));
        assert!(
            !err.to_string().contains("TLS support not compiled in"),
            "unexpected missing TLS error: {err}"
        );
    }

    #[tokio::test]
    async fn wss_roundtrip_works_for_send_pool_and_outbound_relay() {
        let acceptor = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wss_url = format!("wss://{addr}");
        let signing = SigningKey::from_bytes(&[17u8; 32]);

        let server = tokio::spawn(async move {
            // Connection 1: send_envelope_with_config
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
            let frame = match ws.next().await.unwrap().unwrap() {
                Message::Binary(bytes) => bytes.to_vec(),
                other => panic!("unexpected frame: {other:?}"),
            };
            assert_eq!(frame, b"hello-wss");
            ws.send(Message::Binary(b"ack-wss".to_vec().into()))
                .await
                .unwrap();
            let _ = ws.close(None).await;

            // Connection 2: ConnectionPool reuses one wss:// connection for 2 requests
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
            for expected in [b"pool-1".as_slice(), b"pool-2".as_slice()] {
                let frame = match ws.next().await.unwrap().unwrap() {
                    Message::Binary(bytes) => bytes.to_vec(),
                    other => panic!("unexpected frame: {other:?}"),
                };
                assert_eq!(frame, expected);
                ws.send(Message::Binary(frame.into())).await.unwrap();
            }

            // Connection 3: serve_outbound_relay over wss://
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
            let reg = match ws.next().await.unwrap().unwrap() {
                Message::Text(text) => serde_json::from_str::<RegisterMessage>(&text).unwrap(),
                other => panic!("expected register text, got {other:?}"),
            };
            assert_eq!(reg.org_id, "org-wss");
            ws.send(Message::Text(
                serde_json::to_string(&RelayChallengeMessage {
                    kind: "challenge".into(),
                    org_id: "org-wss".into(),
                    nonce: "nonce-wss".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let proof = match ws.next().await.unwrap().unwrap() {
                Message::Text(text) => serde_json::from_str::<RegisterProofMessage>(&text).unwrap(),
                other => panic!("expected proof text, got {other:?}"),
            };
            assert_eq!(proof.nonce, "nonce-wss");
            ws.send(Message::Text(
                serde_json::to_string(&RegisteredMessage {
                    kind: "registered".into(),
                    org_id: "org-wss".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let mut forwarded = 1u64.to_be_bytes().to_vec();
            forwarded.extend_from_slice(b"req-over-wss");
            ws.send(Message::Binary(forwarded.into())).await.unwrap();
            let reply = match ws.next().await.unwrap().unwrap() {
                Message::Binary(bytes) => bytes.to_vec(),
                other => panic!("expected reply binary, got {other:?}"),
            };
            assert_eq!(&reply[..8], &1u64.to_be_bytes());
            assert_eq!(&reply[8..], b"resp-over-wss");
        });

        TEST_TLS_ROOTS
            .scope(test_root_store(), async move {
                let strict = ClientConfig {
                    allow_insecure_loopback: false,
                };
                let reply = send_envelope_with_config(&wss_url, b"hello-wss".to_vec(), strict)
                    .await
                    .unwrap();
                assert_eq!(reply, b"ack-wss");

                let pool = ConnectionPool::new(&wss_url, strict, 2).unwrap();
                assert_eq!(pool.send(b"pool-1".to_vec()).await.unwrap(), b"pool-1");
                assert_eq!(pool.send(b"pool-2".to_vec()).await.unwrap(), b"pool-2");
                assert_eq!(pool.idle_count(), 1);
                drop(pool);

                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let mut ready_tx = Some(ready_tx);
                let serve_task = tokio::spawn({
                    let wss_url = wss_url.clone();
                    let roots = test_root_store();
                    async move {
                        TEST_TLS_ROOTS
                            .scope(roots, async move {
                                serve_outbound_relay_with_heartbeat(
                                    &wss_url,
                                    RelayRegistration {
                                        org_id: "org-wss",
                                        key_id: "org-wss-root",
                                        signing_key: &signing,
                                    },
                                    strict,
                                    Some(1),
                                    Some(Duration::from_secs(5)),
                                    move || {
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(());
                                        }
                                    },
                                    |wire| async move {
                                        assert_eq!(wire, b"req-over-wss");
                                        b"resp-over-wss".to_vec()
                                    },
                                )
                                .await
                            })
                            .await
                    }
                });
                ready_rx.await.unwrap();
                serve_task.await.unwrap().unwrap();
            })
            .await;

        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_outbound_relay_sends_periodic_pings_and_times_out_missing_pong() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let signing = SigningKey::from_bytes(&[19u8; 32]);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&RelayChallengeMessage {
                    kind: "challenge".into(),
                    org_id: "org-hb".into(),
                    nonce: "nonce-hb".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let _ = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&RegisteredMessage {
                    kind: "registered".into(),
                    org_id: "org-hb".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();

            // Receive 2 periodic Pings (tungstenite auto-flushes Pong while
            // polled), then stop reading `ws` while holding the socket open so
            // the client hits its heartbeat Pong timeout instead of EOF.
            let mut pings_seen = 0usize;
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Ping(_)) {
                    pings_seen += 1;
                    if pings_seen >= 2 {
                        break;
                    }
                }
            }
            let _ = done_rx.await;
            drop(ws);
            pings_seen
        });

        let err = serve_outbound_relay_with_heartbeat(
            &url,
            RelayRegistration {
                org_id: "org-hb",
                key_id: "org-hb-root",
                signing_key: &signing,
            },
            ClientConfig {
                allow_insecure_loopback: true,
            },
            None,
            Some(Duration::from_millis(35)),
            || {},
            |wire| async move { wire },
        )
        .await
        .unwrap_err();
        let _ = done_tx.send(());
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("heartbeat pong timeout"));
        let pings = server.await.unwrap();
        assert!(pings >= 2, "expected at least 2 pings, got {pings}");
    }

    #[tokio::test]
    async fn serve_outbound_relay_shutdown_cancels_inflight_handler_and_drops_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let signing = SigningKey::from_bytes(&[23u8; 32]);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (inflight_started_tx, inflight_started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(inflight_started_tx)));

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&RelayChallengeMessage {
                    kind: "challenge".into(),
                    org_id: "org-ks".into(),
                    nonce: "nonce-ks".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let _ = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&RegisteredMessage {
                    kind: "registered".into(),
                    org_id: "org-ks".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();

            // Send a binary request frame that triggers a slow 60s handler.
            let mut frame = vec![1, 2, 3, 4, 5, 6, 7, 8];
            frame.extend_from_slice(b"slow-request");
            ws.send(Message::Binary(frame.into())).await.unwrap();

            // Expect close/EOF without receiving any binary reply for the aborted request.
            let mut saw_binary_reply = false;
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Binary(_) => {
                        saw_binary_reply = true;
                        break;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            assert!(
                !saw_binary_reply,
                "aborted in-flight request must never send a reply"
            );
        });

        let serve_task = tokio::spawn(async move {
            serve_outbound_relay_with_shutdown(
                &url,
                RelayRegistration {
                    org_id: "org-ks",
                    key_id: "org-ks-root",
                    signing_key: &signing,
                },
                ClientConfig {
                    allow_insecure_loopback: true,
                },
                None,
                None,
                Some(shutdown_rx),
                || {},
                move |_wire| {
                    let started_tx = std::sync::Arc::clone(&started_tx);
                    async move {
                        if let Some(tx) = started_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        b"should-never-be-sent".to_vec()
                    }
                },
            )
            .await
        });

        inflight_started_rx.await.unwrap();
        let start = std::time::Instant::now();
        let _ = shutdown_tx.send(true);
        serve_task.await.unwrap().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "kill switch took too long to abort in-flight handler"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_outbound_relay_keeps_heartbeat_alive_during_slow_handler_at_max_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let signing = SigningKey::from_bytes(&[29u8; 32]);

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&RelayChallengeMessage {
                    kind: "challenge".into(),
                    org_id: "org-slow-hb".into(),
                    nonce: "nonce-slow-hb".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let _ = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&RegisteredMessage {
                    kind: "registered".into(),
                    org_id: "org-slow-hb".into(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();

            // Send 1 binary request when max_requests = Some(1). While the slow
            // handler runs for 220ms, client sends Pings every 40ms and must
            // read our Pong replies instead of starving `socket.next()`.
            let mut frame = vec![7, 7, 7, 7, 7, 7, 7, 7];
            frame.extend_from_slice(b"slow-hb-req");
            ws.send(Message::Binary(frame.into())).await.unwrap();

            let mut pings_seen = 0usize;
            let mut got_reply = false;
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Ping(p) => {
                        pings_seen += 1;
                        ws.send(Message::Pong(p)).await.unwrap();
                    }
                    Message::Binary(reply) => {
                        assert_eq!(&reply[..8], &[7, 7, 7, 7, 7, 7, 7, 7]);
                        assert_eq!(&reply[8..], b"slow-hb-ok");
                        got_reply = true;
                        break;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            assert!(got_reply, "expected reply after slow handler");
            assert!(
                pings_seen >= 2,
                "expected multiple heartbeat pings during slow handler, saw {pings_seen}"
            );
        });

        serve_outbound_relay_with_shutdown(
            &url,
            RelayRegistration {
                org_id: "org-slow-hb",
                key_id: "org-slow-hb-root",
                signing_key: &signing,
            },
            ClientConfig {
                allow_insecure_loopback: true,
            },
            Some(1),
            Some(Duration::from_millis(40)),
            None,
            || {},
            |wire| async move {
                assert_eq!(wire, b"slow-hb-req");
                tokio::time::sleep(Duration::from_millis(220)).await;
                b"slow-hb-ok".to_vec()
            },
        )
        .await
        .expect("heartbeat must not time out during slow max_requests=1 handler");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn connection_pool_evicts_expired_idle_connections() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let accepted_srv = std::sync::Arc::clone(&accepted);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                    while let Some(Ok(msg)) = ws.next().await {
                        match msg {
                            Message::Binary(b) => {
                                let _ = ws.send(Message::Binary(b)).await;
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                });
            }
        });

        let pool = ConnectionPool::new(
            &format!("ws://{addr}"),
            ClientConfig {
                allow_insecure_loopback: true,
            },
            2,
        )
        .unwrap()
        .with_idle_ttl(Duration::from_millis(60));

        let r1 = pool.send(b"ping-1".to_vec()).await.unwrap();
        assert_eq!(r1, b"ping-1");
        assert_eq!(pool.idle_count(), 1);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(pool.idle_count(), 0);

        let r2 = pool.send(b"ping-2".to_vec()).await.unwrap();
        assert_eq!(r2, b"ping-2");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn connection_pool_times_out_half_open_socket_and_retries_fresh_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conn_idx = std::sync::Arc::new(AtomicUsize::new(0));
        let conn_idx_srv = std::sync::Arc::clone(&conn_idx);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let idx = conn_idx_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                    let mut req_num = 0usize;
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Binary(b) = msg {
                            req_num += 1;
                            if idx == 0 && req_num == 2 {
                                // Simulate a half-open / blackholed proxy socket: never reply.
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                break;
                            }
                            let _ = ws.send(Message::Binary(b)).await;
                        }
                    }
                });
            }
        });

        let pool = ConnectionPool::new(
            &format!("ws://{addr}"),
            ClientConfig {
                allow_insecure_loopback: true,
            },
            2,
        )
        .unwrap()
        .with_idle_ttl(Duration::from_secs(60))
        .with_io_timeout(Duration::from_millis(120));

        // 1. First request succeeds and leaves socket #0 in the pool.
        let r1 = pool.send(b"first".to_vec()).await.unwrap();
        assert_eq!(r1, b"first");
        assert_eq!(conn_idx.load(Ordering::SeqCst), 1);

        // 2. Second request reuses socket #0 which blackholes; must time out quickly
        //    and transparently reconnect on socket #1 without hanging.
        let started = Instant::now();
        let r2 = pool.send(b"second".to_vec()).await.unwrap();
        assert_eq!(r2, b"second");
        assert_eq!(conn_idx.load(Ordering::SeqCst), 2);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "expected bounded timeout + retry, took {:?}",
            started.elapsed()
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn connection_pool_fresh_unresponsive_socket_fails_with_timed_out() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let pool = ConnectionPool::new(
            &format!("ws://{addr}"),
            ClientConfig {
                allow_insecure_loopback: true,
            },
            2,
        )
        .unwrap()
        .with_io_timeout(Duration::from_millis(100));

        let err = pool.send(b"never-replied".to_vec()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        server.abort();
    }
}

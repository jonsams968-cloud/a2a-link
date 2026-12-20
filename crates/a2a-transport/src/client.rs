use crate::outbox::EncryptedOutbox;
use a2a_protocol::ErrorCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::sync::Mutex;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;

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

/// Reusable client WebSocket connections to one gateway/relay URL.
///
/// Connections are kept open across requests (so the WS handshake and TLS
/// setup happen once per connection, not per request), handed out
/// exclusively to one in-flight request at a time, and transparently
/// re-established when the peer closed or a request fails mid-flight.
pub struct ConnectionPool {
    url: String,
    config: ClientConfig,
    max_idle: usize,
    idle: Mutex<Vec<PooledSocket>>,
}

impl ConnectionPool {
    pub fn new(url: &str, config: ClientConfig, max_idle: usize) -> io::Result<Self> {
        validate_gateway_url(url, config)?;
        Ok(Self {
            url: url.to_string(),
            config,
            max_idle: max_idle.max(1),
            idle: Mutex::new(Vec::new()),
        })
    }

    async fn connect_fresh(&self) -> io::Result<PooledSocket> {
        let (socket, _) = tokio_tungstenite::connect_async(&self.url)
            .await
            .map_err(io::Error::other)?;
        Ok(socket)
    }

    /// Returns the socket plus whether it came from the idle pool (recycled).
    async fn take_or_connect(&self) -> io::Result<(PooledSocket, bool)> {
        if let Some(socket) = self.idle.lock().expect("pool lock").pop() {
            return Ok((socket, true));
        }
        Ok((self.connect_fresh().await?, false))
    }

    fn recycle(&self, socket: PooledSocket) {
        let mut idle = self.idle.lock().expect("pool lock");
        if idle.len() < self.max_idle {
            idle.push(socket);
        }
    }

    pub fn idle_count(&self) -> usize {
        self.idle.lock().expect("pool lock").len()
    }

    /// Send one request frame and wait for its response. Reuses an idle
    /// connection when available and retries exactly once on a brand-new
    /// connection only if a *recycled* connection failed. A freshly opened
    /// connection that fails is reported directly without a duplicate send.
    pub async fn send(&self, frame: Vec<u8>) -> io::Result<Vec<u8>> {
        let _ = self.config;
        let (mut socket, recycled) = self.take_or_connect().await?;
        match request_once(&mut socket, frame.clone()).await {
            Ok(response) => {
                self.recycle(socket);
                Ok(response)
            }
            Err(error) => {
                let _ = socket.close(None).await;
                if !recycled {
                    return Err(error);
                }
                let (mut fresh, _) = (self.connect_fresh().await?, false);
                match request_once(&mut fresh, frame).await {
                    Ok(response) => {
                        self.recycle(fresh);
                        Ok(response)
                    }
                    Err(error) => {
                        let _ = fresh.close(None).await;
                        Err(error)
                    }
                }
            }
        }
    }

    /// Send an envelope carrying a lightweight routing header.
    pub async fn send_routed(&self, org_id: &str, wire: Vec<u8>) -> io::Result<Vec<u8>> {
        let frame = encode_routed_frame(org_id, &wire)?;
        self.send(frame).await
    }
}

async fn request_once(socket: &mut PooledSocket, frame: Vec<u8>) -> io::Result<Vec<u8>> {
    socket
        .send(Message::Binary(frame.into()))
        .await
        .map_err(io::Error::other)?;
    loop {
        let response = socket
            .next()
            .await
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "gateway closed connection")
            })?
            .map_err(io::Error::other)?;
        match response {
            Message::Binary(bytes) => return Ok(bytes.to_vec()),
            Message::Text(text) => return Ok(text.as_bytes().to_vec()),
            Message::Ping(payload) => {
                socket
                    .send(Message::Pong(payload))
                    .await
                    .map_err(io::Error::other)?;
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
    validate_gateway_url(url, config)?;
    let (mut socket, _) = tokio_tungstenite::connect_async(url)
        .await
        .map_err(io::Error::other)?;
    socket
        .send(Message::Binary(wire.into()))
        .await
        .map_err(io::Error::other)?;
    let response = socket
        .next()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "gateway closed connection"))?
        .map_err(io::Error::other)?;
    socket.close(None).await.map_err(io::Error::other)?;
    match response {
        Message::Binary(bytes) => Ok(bytes.to_vec()),
        Message::Text(text) => Ok(text.as_bytes().to_vec()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gateway returned a non-data receipt",
        )),
    }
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

pub const RELAY_REGISTER_DOMAIN: &str = "a2a-relay-register-v1";

pub fn relay_register_message(org_id: &str, nonce: &str) -> String {
    format!("{RELAY_REGISTER_DOMAIN}\n{org_id}\n{nonce}\n")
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
    mut handler: F,
) -> io::Result<()>
where
    R: FnOnce(),
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Vec<u8>>,
{
    validate_gateway_url(url, config)?;
    let org_id = registration.org_id;
    if org_id.trim().is_empty() || registration.key_id.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "org_id and key_id must not be empty",
        ));
    }
    let (mut socket, _) = tokio_tungstenite::connect_async(url)
        .await
        .map_err(io::Error::other)?;
    let register = serde_json::to_string(&RegisterMessage {
        kind: "register".into(),
        org_id: org_id.to_string(),
    })
    .map_err(io::Error::other)?;
    socket
        .send(Message::Text(register.into()))
        .await
        .map_err(io::Error::other)?;
    let challenge_frame = socket
        .next()
        .await
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "relay closed before challenge",
            )
        })?
        .map_err(io::Error::other)?;
    let Message::Text(challenge_text) = challenge_frame else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "relay returned non-text registration challenge",
        ));
    };
    let challenge: RelayChallengeMessage =
        serde_json::from_str(&challenge_text).map_err(io::Error::other)?;
    if challenge.kind != "challenge" || challenge.org_id != org_id || challenge.nonce.is_empty() {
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
        .map_err(io::Error::other)?;
    let ack = socket
        .next()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "relay closed before ack"))?
        .map_err(io::Error::other)?;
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
    on_ready();

    let mut handled = 0usize;
    while let Some(frame) = socket.next().await {
        let message = frame.map_err(io::Error::other)?;
        match message {
            Message::Binary(bytes) => {
                if bytes.len() < 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "relay frame missing request correlation prefix",
                    ));
                }
                let request_id = &bytes[..8];
                let wire = bytes[8..].to_vec();
                let response = handler(wire).await;
                let mut reply = Vec::with_capacity(8 + response.len());
                reply.extend_from_slice(request_id);
                reply.extend_from_slice(&response);
                socket
                    .send(Message::Binary(reply.into()))
                    .await
                    .map_err(io::Error::other)?;
                handled += 1;
                if max_requests.is_some_and(|limit| handled >= limit) {
                    break;
                }
            }
            Message::Ping(payload) => {
                socket
                    .send(Message::Pong(payload))
                    .await
                    .map_err(io::Error::other)?;
            }
            Message::Close(_) => break,
            Message::Pong(_) | Message::Text(_) | Message::Frame(_) => {}
        }
    }
    let _ = socket.close(None).await;
    Ok(())
}

pub fn validate_gateway_url(value: &str, config: ClientConfig) -> io::Result<()> {
    let url =
        Url::parse(value).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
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

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    }
}

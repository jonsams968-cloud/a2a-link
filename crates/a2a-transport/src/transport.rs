//! Unified caller and provider transport abstractions over blind relays,
//! pooled long-lived WebSocket connections, `a2a-session-aead-v1`, and
//! `EncryptedOutbox` idempotent retry.

use crate::client::{
    send_envelope_with_config, send_envelope_with_timeout, serve_outbound_relay_with_heartbeat,
    serve_outbound_relay_with_shutdown, ClientConfig, ConnectionPool, RelayRegistration,
    DEFAULT_RELAY_HEARTBEAT_INTERVAL, DEFAULT_WS_HANDSHAKE_TIMEOUT,
};
use crate::outbox::EncryptedOutbox;
use crate::session::{
    decode_session_error, decode_session_handshake_response, decode_session_record,
    encode_session_handshake_request, encode_session_record, session_record_aad, SessionCipher,
    SessionId, SessionInitiator, SESSION_CONFIRM_AAD, SESSION_ERROR_MAGIC,
};
use a2a_protocol::ErrorCode;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct WireReceipt {
    message_id: String,
}

/// Caller-side transport abstraction over single-packet or pooled relay links.
#[async_trait::async_trait]
pub trait RelayClient: Send + Sync {
    /// Send a frame intended for `recipient_org_id` and await its reply bytes.
    async fn send_frame(&self, recipient_org_id: &str, frame: Vec<u8>) -> io::Result<Vec<u8>>;

    /// Send a frame with an explicit per-request I/O timeout (e.g. tighter
    /// timeout for session handshake frames). Defaults to [`Self::send_frame`].
    async fn send_frame_with_timeout(
        &self,
        recipient_org_id: &str,
        frame: Vec<u8>,
        _timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        self.send_frame(recipient_org_id, frame).await
    }
}

/// Single-shot HPKE-compatible caller transport using a fresh WebSocket per call.
#[derive(Debug, Clone)]
pub struct SinglePacketRelayClient {
    url: String,
    config: ClientConfig,
    use_route_header: bool,
}

impl SinglePacketRelayClient {
    pub fn new(url: impl Into<String>, config: ClientConfig, use_route_header: bool) -> Self {
        Self {
            url: url.into(),
            config,
            use_route_header,
        }
    }
}

#[async_trait::async_trait]
impl RelayClient for SinglePacketRelayClient {
    async fn send_frame(&self, recipient_org_id: &str, frame: Vec<u8>) -> io::Result<Vec<u8>> {
        let outbound = if self.use_route_header {
            crate::client::encode_routed_frame(recipient_org_id, &frame)?
        } else {
            frame
        };
        send_envelope_with_config(&self.url, outbound, self.config).await
    }

    async fn send_frame_with_timeout(
        &self,
        recipient_org_id: &str,
        frame: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        let outbound = if self.use_route_header {
            crate::client::encode_routed_frame(recipient_org_id, &frame)?
        } else {
            frame
        };
        send_envelope_with_timeout(&self.url, outbound, self.config, timeout).await
    }
}

/// Pooled caller transport reusing long-lived WebSocket connections and `A2RH`
/// light routing headers across concurrent requests.
pub struct PooledRelayClient {
    pool: ConnectionPool,
}

impl PooledRelayClient {
    pub fn new(url: &str, config: ClientConfig, max_idle: usize) -> io::Result<Self> {
        Ok(Self {
            pool: ConnectionPool::new(url, config, max_idle)?,
        })
    }

    pub fn pool(&self) -> &ConnectionPool {
        &self.pool
    }

    pub fn idle_count(&self) -> usize {
        self.pool.idle_count()
    }
}

#[async_trait::async_trait]
impl RelayClient for PooledRelayClient {
    async fn send_frame(&self, recipient_org_id: &str, frame: Vec<u8>) -> io::Result<Vec<u8>> {
        self.pool.send_routed(recipient_org_id, frame).await
    }

    async fn send_frame_with_timeout(
        &self,
        recipient_org_id: &str,
        frame: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        self.pool
            .send_routed_with_timeout(recipient_org_id, frame, timeout)
            .await
    }
}

pub type ProviderReadyCallback = Box<dyn FnOnce() + Send>;
pub type ProviderRequestHandler =
    Arc<dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send>> + Send + Sync>;

/// Provider-side transport abstraction for accepting forwarded frames from a
/// relay and returning response bytes.
#[async_trait::async_trait]
pub trait ProviderTransport: Send + Sync {
    async fn serve(
        &self,
        max_requests: Option<usize>,
        on_ready: ProviderReadyCallback,
        handler: ProviderRequestHandler,
    ) -> io::Result<()>;
}

/// Outbound WebSocket relay provider transport with challenge-response
/// authentication and periodic Ping/Pong keepalive.
#[derive(Clone)]
pub struct OutboundRelayTransport {
    url: String,
    org_id: String,
    key_id: String,
    signing_key: SigningKey,
    config: ClientConfig,
    heartbeat_interval: Option<Duration>,
}

impl OutboundRelayTransport {
    pub fn new(
        url: impl Into<String>,
        org_id: impl Into<String>,
        key_id: impl Into<String>,
        signing_key: SigningKey,
        config: ClientConfig,
    ) -> Self {
        Self {
            url: url.into(),
            org_id: org_id.into(),
            key_id: key_id.into(),
            signing_key,
            config,
            heartbeat_interval: Some(DEFAULT_RELAY_HEARTBEAT_INTERVAL),
        }
    }

    pub fn with_heartbeat_interval(mut self, interval: Option<Duration>) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    pub async fn serve_with_shutdown(
        &self,
        max_requests: Option<usize>,
        shutdown: tokio::sync::watch::Receiver<bool>,
        on_ready: ProviderReadyCallback,
        handler: ProviderRequestHandler,
    ) -> io::Result<()> {
        serve_outbound_relay_with_shutdown(
            &self.url,
            RelayRegistration {
                org_id: &self.org_id,
                key_id: &self.key_id,
                signing_key: &self.signing_key,
            },
            self.config,
            max_requests,
            self.heartbeat_interval,
            Some(shutdown),
            on_ready,
            move |wire| {
                let handler = Arc::clone(&handler);
                handler(wire)
            },
        )
        .await
    }
}

#[async_trait::async_trait]
impl ProviderTransport for OutboundRelayTransport {
    async fn serve(
        &self,
        max_requests: Option<usize>,
        on_ready: ProviderReadyCallback,
        handler: ProviderRequestHandler,
    ) -> io::Result<()> {
        serve_outbound_relay_with_heartbeat(
            &self.url,
            RelayRegistration {
                org_id: &self.org_id,
                key_id: &self.key_id,
                signing_key: &self.signing_key,
            },
            self.config,
            max_requests,
            self.heartbeat_interval,
            on_ready,
            move |wire| {
                let handler = Arc::clone(&handler);
                handler(wire)
            },
        )
        .await
    }
}

/// Flush all pending envelopes in `outbox` through any [`RelayClient`].
pub async fn flush_outbox_with_client(
    client: &dyn RelayClient,
    recipient_org_id: &str,
    outbox: &mut EncryptedOutbox,
) -> io::Result<usize> {
    let pending = outbox
        .pending()
        .map_err(|error| io::Error::other(format!("outbox decryption failed: {error:?}")))?;
    let mut delivered = 0;
    for pending_envelope in pending {
        let response = client
            .send_frame(recipient_org_id, pending_envelope.wire)
            .await?;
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

/// Pinned peer identity for mutually authenticated `a2a-session-aead-v1` sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPeer {
    pub org_id: String,
    pub verifying_key: VerifyingKey,
}

struct EstablishedSession {
    session_id: SessionId,
    peer_verifying_key: VerifyingKey,
    aad: Vec<u8>,
    cipher: SessionCipher,
}

/// Mutually authenticated `a2a-session-aead-v1` caller client layered over any
/// [`RelayClient`] (typically [`PooledRelayClient`] with `ConnectionPool` + `A2RH`).
///
/// Each concurrent request checks out an exclusive [`EstablishedSession`] from
/// the per-peer idle pool, performs a fresh Ed25519+X25519 handshake on miss,
/// and enforces strict anti-downgrade validation (refusing unauthenticated,
/// plain-JSON, or single-packet HPKE responses on session calls).
pub struct SessionRelayClient {
    transport: Arc<dyn RelayClient>,
    local_org_id: String,
    local_signing_key: SigningKey,
    max_idle_sessions: usize,
    sessions: Mutex<HashMap<String, Vec<EstablishedSession>>>,
}

impl SessionRelayClient {
    pub fn new(
        transport: Arc<dyn RelayClient>,
        local_org_id: impl Into<String>,
        local_signing_key: SigningKey,
        max_idle_sessions: usize,
    ) -> Self {
        Self {
            transport,
            local_org_id: local_org_id.into(),
            local_signing_key,
            max_idle_sessions: max_idle_sessions.max(1),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_pool(
        url: &str,
        config: ClientConfig,
        max_idle: usize,
        local_org_id: impl Into<String>,
        local_signing_key: SigningKey,
    ) -> io::Result<Self> {
        let pool = Arc::new(PooledRelayClient::new(url, config, max_idle)?);
        Ok(Self::new(pool, local_org_id, local_signing_key, max_idle))
    }

    pub fn transport(&self) -> &Arc<dyn RelayClient> {
        &self.transport
    }

    pub fn idle_session_count(&self, peer_org_id: &str) -> usize {
        self.sessions
            .lock()
            .expect("session pool lock")
            .get(peer_org_id)
            .map_or(0, Vec::len)
    }

    pub fn clear_sessions(&self) {
        self.sessions.lock().expect("session pool lock").clear();
    }

    /// Immediately invalidate and drop all idle sessions for `peer_org_id`
    /// (e.g. upon peer trust revocation).
    pub fn clear_peer_sessions(&self, peer_org_id: &str) -> usize {
        self.sessions
            .lock()
            .expect("session pool lock")
            .remove(peer_org_id)
            .map_or(0, |list| list.len())
    }

    fn take_idle_session(&self, peer: &SessionPeer) -> Option<EstablishedSession> {
        let mut sessions = self.sessions.lock().expect("session pool lock");
        let list = sessions.get_mut(&peer.org_id)?;
        while let Some(candidate) = list.pop() {
            if candidate.peer_verifying_key == peer.verifying_key {
                return Some(candidate);
            }
        }
        None
    }

    fn recycle_session(&self, peer_org_id: &str, session: EstablishedSession) {
        let mut sessions = self.sessions.lock().expect("session pool lock");
        let list = sessions.entry(peer_org_id.to_string()).or_default();
        if list.len() < self.max_idle_sessions {
            list.push(session);
        }
    }

    async fn handshake(&self, peer: &SessionPeer) -> io::Result<EstablishedSession> {
        let initiator = SessionInitiator::new(&self.local_org_id);
        let hello = initiator
            .hello(&self.local_signing_key)
            .map_err(|code| session_protocol_error("failed to sign SessionHello", code))?;
        let request_frame = encode_session_handshake_request(&hello)
            .map_err(|code| session_protocol_error("failed to encode SessionHello", code))?;

        let response = self
            .transport
            .send_frame_with_timeout(&peer.org_id, request_frame, DEFAULT_WS_HANDSHAKE_TIMEOUT)
            .await?;

        if let Some((code, message)) = decode_session_error(&response) {
            return Err(classify_remote_session_error(&code, &message));
        }
        if let Some((code, message)) = decode_plain_relay_error(&response) {
            return Err(classify_remote_session_error(&code, &message));
        }

        // Strict anti-downgrade: handshake MUST receive an authenticated A2SH
        // response carrying responder hello + AEAD confirmation frame.
        let decoded = decode_session_handshake_response(&response).map_err(|code| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("session downgrade or malformed handshake response ({code:?})"),
            )
        })?;
        let session_id = decoded.session_id;

        let mut cipher = initiator
            .establish(&decoded.hello, &peer.verifying_key, &peer.org_id)
            .map_err(|code| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("session handshake authentication failed ({code:?})"),
                )
            })?;

        let confirmed = cipher
            .open(SESSION_CONFIRM_AAD, decoded.confirm_frame)
            .map_err(|code| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("session key confirmation failed ({code:?})"),
                )
            })?;
        if confirmed.as_slice() != session_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "session key confirmation mismatched session_id",
            ));
        }

        let aad = session_record_aad(&session_id, &self.local_org_id, &peer.org_id);
        Ok(EstablishedSession {
            session_id,
            peer_verifying_key: peer.verifying_key,
            aad,
            cipher,
        })
    }

    async fn exchange_once(
        &self,
        peer: &SessionPeer,
        session: &mut EstablishedSession,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ExchangeFailure> {
        let sealed = session
            .cipher
            .seal(&session.aad, plaintext)
            .map_err(|code| {
                ExchangeFailure::Fatal(session_protocol_error("session seal failed", code))
            })?;
        let record_frame = encode_session_record(&session.session_id, &sealed);
        let response = self
            .transport
            .send_frame(&peer.org_id, record_frame)
            .await
            .map_err(ExchangeFailure::Transport)?;

        if response.starts_with(SESSION_ERROR_MAGIC) {
            if let Some((code, message)) = decode_session_error(&response) {
                if code == "SESSION_UNKNOWN" {
                    return Err(ExchangeFailure::UnknownSession(message));
                }
                return Err(ExchangeFailure::Fatal(classify_remote_session_error(
                    &code, &message,
                )));
            }
            return Err(ExchangeFailure::Fatal(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed A2SE session error frame",
            )));
        }
        if let Some((code, message)) = decode_plain_relay_error(&response) {
            return Err(ExchangeFailure::Transport(classify_remote_session_error(
                &code, &message,
            )));
        }

        // Strict anti-downgrade: never accept HPKE envelopes or plain JSON in
        // place of an authenticated A2SR session record.
        let (resp_session_id, resp_sealed) = decode_session_record(&response).map_err(|code| {
            ExchangeFailure::Fatal(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("session downgrade or unframed response rejected ({code:?})"),
            ))
        })?;
        if resp_session_id != session.session_id {
            return Err(ExchangeFailure::Fatal(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "session response session_id mismatch",
            )));
        }
        let opened = session
            .cipher
            .open(&session.aad, resp_sealed)
            .map_err(|code| {
                ExchangeFailure::Fatal(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("session response AEAD authentication failed ({code:?})"),
                ))
            })?;
        Ok(opened)
    }

    /// Send one plaintext payload over an authenticated `a2a-session-aead-v1`
    /// session and return the authenticated response plaintext.
    ///
    /// Reuses an idle session when available and re-handshakes once ONLY when
    /// a *recycled* session encounters a stale/unknown session or dropped socket.
    pub async fn send_session(&self, peer: &SessionPeer, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let (mut session, recycled) = match self.take_idle_session(peer) {
            Some(session) => (session, true),
            None => (self.handshake(peer).await?, false),
        };

        match self.exchange_once(peer, &mut session, plaintext).await {
            Ok(reply) => {
                self.recycle_session(&peer.org_id, session);
                Ok(reply)
            }
            Err(ExchangeFailure::Fatal(err)) => Err(err),
            Err(ExchangeFailure::UnknownSession(msg)) if recycled => {
                drop(msg);
                let mut fresh = self.handshake(peer).await?;
                match self.exchange_once(peer, &mut fresh, plaintext).await {
                    Ok(reply) => {
                        self.recycle_session(&peer.org_id, fresh);
                        Ok(reply)
                    }
                    Err(err) => Err(err.into_io_error()),
                }
            }
            Err(ExchangeFailure::Transport(err)) if recycled && is_transient_io_error(&err) => {
                drop(err);
                let mut fresh = self.handshake(peer).await?;
                match self.exchange_once(peer, &mut fresh, plaintext).await {
                    Ok(reply) => {
                        self.recycle_session(&peer.org_id, fresh);
                        Ok(reply)
                    }
                    Err(err) => Err(err.into_io_error()),
                }
            }
            Err(other) => Err(other.into_io_error()),
        }
    }

    /// Flush all pending encrypted entries in `outbox` over `a2a-session-aead-v1`,
    /// acknowledging each entry only after receiving its authenticated reply.
    pub async fn flush_session_outbox(
        &self,
        peer: &SessionPeer,
        outbox: &mut EncryptedOutbox,
    ) -> io::Result<Vec<(String, Vec<u8>)>> {
        let pending = outbox
            .pending()
            .map_err(|error| io::Error::other(format!("outbox decryption failed: {error:?}")))?;
        let mut results = Vec::with_capacity(pending.len());
        for entry in pending {
            let reply = self.send_session(peer, &entry.wire).await?;
            outbox.acknowledge(&entry.message_id);
            results.push((entry.message_id, reply));
        }
        Ok(results)
    }

    /// Seal `plaintext` into an `EncryptedOutbox` and deliver it over
    /// `a2a-session-aead-v1` with bounded reconnect/re-handshake retries on
    /// transient transport failures. Security/auth/downgrade failures fail closed
    /// immediately without retrying.
    pub async fn send_session_with_outbox(
        &self,
        peer: &SessionPeer,
        message_id: &str,
        plaintext: &[u8],
        max_attempts: usize,
        initial_backoff: Duration,
    ) -> io::Result<Vec<u8>> {
        let mut outbox = EncryptedOutbox::new();
        outbox
            .enqueue_raw(message_id, plaintext)
            .map_err(|code| session_protocol_error("failed to seal request into outbox", code))?;
        let attempts = max_attempts.max(1);
        let mut backoff = initial_backoff;
        let mut last_error: Option<io::Error> = None;

        for attempt in 0..attempts {
            match self.flush_session_outbox(peer, &mut outbox).await {
                Ok(mut replies) => {
                    if let Some((_id, reply)) = replies.pop() {
                        return Ok(reply);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "outbox flush returned no reply",
                    ));
                }
                Err(error) => {
                    if !is_transient_io_error(&error) || attempt + 1 >= attempts {
                        return Err(error);
                    }
                    last_error = Some(error);
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(Duration::from_secs(5));
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("outbox delivery failed")))
    }
}

enum ExchangeFailure {
    UnknownSession(String),
    Transport(io::Error),
    Fatal(io::Error),
}

impl ExchangeFailure {
    fn into_io_error(self) -> io::Error {
        match self {
            Self::UnknownSession(msg) => io::Error::new(io::ErrorKind::ConnectionReset, msg),
            Self::Transport(err) | Self::Fatal(err) => err,
        }
    }
}

fn session_protocol_error(context: &str, code: ErrorCode) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{context}: {code:?}"))
}

fn decode_plain_relay_error(response: &[u8]) -> Option<(String, String)> {
    let value: serde_json::Value = serde_json::from_slice(response).ok()?;
    let code = value.get("error")?.as_str()?.to_string();
    // Distinguish relay JSON error (`{"error":..., "message":...}`) from an
    // A2A Envelope (`spec_version` present).
    if value.get("spec_version").is_some() {
        return None;
    }
    let message = value
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    Some((code, message))
}

fn classify_remote_session_error(code: &str, message: &str) -> io::Error {
    let kind = match code {
        "ORG_UNREACHABLE" | "RELAY_FORWARD_FAILED" | "SESSION_UNKNOWN" => {
            io::ErrorKind::ConnectionReset
        }
        "EnvInvalidSignature"
        | "IdOwnershipChainInvalid"
        | "EnvReplayDetected"
        | "UNTRUSTED_ORG_KEY" => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, format!("{code}: {message}"))
}

fn is_transient_io_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::TimedOut
            | io::ErrorKind::BrokenPipe
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{
        decode_session_handshake_request, encode_session_handshake_response, SessionResponder,
    };
    use a2a_crypto::ed25519_generate_keypair;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ScriptedRelayClient {
        replies: Mutex<Vec<io::Result<Vec<u8>>>>,
        calls: AtomicUsize,
    }

    impl ScriptedRelayClient {
        fn new(mut replies: Vec<io::Result<Vec<u8>>>) -> Self {
            replies.reverse();
            Self {
                replies: Mutex::new(replies),
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl RelayClient for ScriptedRelayClient {
        async fn send_frame(
            &self,
            _recipient_org_id: &str,
            _frame: Vec<u8>,
        ) -> io::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.replies
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::UnexpectedEof, "exhausted")))
        }
    }

    #[tokio::test]
    async fn session_relay_client_rejects_downgrade_and_wrong_pinned_key() {
        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, re_ver) = ed25519_generate_keypair();
        let (_other_sig, other_ver) = ed25519_generate_keypair();

        // 1. Plain JSON / HPKE-like response instead of A2SH handshake response must fail closed (anti-downgrade).
        let downgrade_client = SessionRelayClient::new(
            Arc::new(ScriptedRelayClient::new(vec![Ok(
                br#"{"spec_version":"a2a-protocol/v0.2.1","message_type":"task.result"}"#.to_vec(),
            )])),
            "org-a",
            in_sig.clone(),
            2,
        );
        let peer = SessionPeer {
            org_id: "org-b".into(),
            verifying_key: re_ver,
        };
        let err = downgrade_client
            .send_session(&peer, b"hello")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("downgrade"), "{err}");

        // 2. Handshake signed by wrong key (MITM) is rejected on establish.
        let responder = SessionResponder::new("org-b");
        let initiator = SessionInitiator::new("org-a");
        let init_hello = initiator.hello(&in_sig).unwrap();
        let (resp_hello, mut resp_cipher) = responder
            .accept(&re_sig, &init_hello, &in_ver, "org-a")
            .unwrap();
        let session_id = [42u8; 16];
        let confirm = resp_cipher.seal(SESSION_CONFIRM_AAD, &session_id).unwrap();
        let valid_resp =
            encode_session_handshake_response(&session_id, &resp_hello, &confirm).unwrap();

        let mitm_client = SessionRelayClient::new(
            Arc::new(ScriptedRelayClient::new(vec![Ok(valid_resp)])),
            "org-a",
            in_sig.clone(),
            2,
        );
        let wrong_pin_peer = SessionPeer {
            org_id: "org-b".into(),
            verifying_key: other_ver,
        };
        let err = mitm_client
            .send_session(&wrong_pin_peer, b"hello")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 3. Valid handshake followed by non-A2SR (downgrade) response on record exchange is rejected.
        struct HandshakeThenDowngrade {
            in_ver: VerifyingKey,
            re_sig: SigningKey,
            step: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl RelayClient for HandshakeThenDowngrade {
            async fn send_frame(
                &self,
                _recipient_org_id: &str,
                frame: Vec<u8>,
            ) -> io::Result<Vec<u8>> {
                let idx = self.step.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    let (_, hello) = decode_session_handshake_request(&frame).unwrap();
                    let responder = SessionResponder::new("org-b");
                    let (resp_hello, mut cipher) = responder
                        .accept(&self.re_sig, &hello, &self.in_ver, "org-a")
                        .unwrap();
                    let sid = [7u8; 16];
                    let confirm = cipher.seal(SESSION_CONFIRM_AAD, &sid).unwrap();
                    return Ok(
                        encode_session_handshake_response(&sid, &resp_hello, &confirm).unwrap(),
                    );
                }
                Ok(br#"{"spec_version":"a2a-protocol/v0.2.1"}"#.to_vec())
            }
        }
        let record_downgrade = SessionRelayClient::new(
            Arc::new(HandshakeThenDowngrade {
                in_ver,
                re_sig,
                step: AtomicUsize::new(0),
            }),
            "org-a",
            in_sig,
            2,
        );
        let err = record_downgrade
            .send_session(&peer, b"hello")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("downgrade"), "{err}");
    }

    #[tokio::test]
    async fn session_relay_client_retries_outbox_across_disconnect_and_rehandshakes() {
        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, re_ver) = ed25519_generate_keypair();

        struct ReconnectingMock {
            in_ver: VerifyingKey,
            re_sig: SigningKey,
            calls: AtomicUsize,
            ciphers: Mutex<HashMap<SessionId, (SessionCipher, Vec<u8>)>>,
        }

        #[async_trait::async_trait]
        impl RelayClient for ReconnectingMock {
            async fn send_frame(
                &self,
                _recipient_org_id: &str,
                frame: Vec<u8>,
            ) -> io::Result<Vec<u8>> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if frame.starts_with(crate::session::SESSION_HANDSHAKE_MAGIC) {
                    let (_, hello) = decode_session_handshake_request(&frame).unwrap();
                    let responder = SessionResponder::new("org-b");
                    let (resp_hello, mut cipher) = responder
                        .accept(&self.re_sig, &hello, &self.in_ver, "org-a")
                        .unwrap();
                    let mut sid = [0u8; 16];
                    sid[0] = (n + 1) as u8;
                    let confirm = cipher.seal(SESSION_CONFIRM_AAD, &sid).unwrap();
                    let aad = session_record_aad(&sid, "org-a", "org-b");
                    self.ciphers.lock().unwrap().insert(sid, (cipher, aad));
                    return Ok(
                        encode_session_handshake_response(&sid, &resp_hello, &confirm).unwrap(),
                    );
                }
                // Drop the very first record send to simulate transient disconnect.
                if n == 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "simulated disconnect",
                    ));
                }
                let (sid, sealed) = decode_session_record(&frame).unwrap();
                let mut map = self.ciphers.lock().unwrap();
                let (cipher, aad) = map.get_mut(&sid).unwrap();
                let plain = cipher.open(aad, sealed).unwrap();
                let mut reply = b"ack:".to_vec();
                reply.extend_from_slice(&plain);
                let reply_sealed = cipher.seal(aad, &reply).unwrap();
                Ok(encode_session_record(&sid, &reply_sealed))
            }
        }

        let client = SessionRelayClient::new(
            Arc::new(ReconnectingMock {
                in_ver,
                re_sig,
                calls: AtomicUsize::new(0),
                ciphers: Mutex::new(HashMap::new()),
            }),
            "org-a",
            in_sig,
            2,
        );
        let peer = SessionPeer {
            org_id: "org-b".into(),
            verifying_key: re_ver,
        };
        let reply = client
            .send_session_with_outbox(
                &peer,
                "msg-retry-1",
                b"payload-1",
                3,
                Duration::from_millis(5),
            )
            .await
            .unwrap();
        assert_eq!(reply, b"ack:payload-1");
        assert_eq!(client.idle_session_count("org-b"), 1);
    }

    #[tokio::test]
    async fn real_connection_pool_preserves_tcp_refused_and_disconnect_for_outbox_retry() {
        use crate::client::decode_routed_frame;
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, re_ver) = ed25519_generate_keypair();

        // Reserve an ephemeral port and close it immediately so the first
        // real TCP connect hits `ErrorKind::ConnectionRefused`.
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = reserved.local_addr().unwrap();
        drop(reserved);

        let url = format!("ws://{addr}");
        let client = Arc::new(
            SessionRelayClient::with_pool(
                &url,
                ClientConfig {
                    allow_insecure_loopback: true,
                },
                2,
                "org-a",
                in_sig,
            )
            .unwrap(),
        );
        let peer = SessionPeer {
            org_id: "org-b".into(),
            verifying_key: re_ver,
        };

        // Spawn the real WebSocket server slightly after the client starts so
        // attempt 1 gets ConnectionRefused and attempt 2+ succeeds.
        let server = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let listener = TcpListener::bind(addr).await.unwrap();
            let ciphers = Arc::new(Mutex::new(
                HashMap::<SessionId, (SessionCipher, Vec<u8>)>::new(),
            ));
            let mut served_sessions = 0usize;
            while served_sessions < 2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let re_sig = re_sig.clone();
                let ciphers = Arc::clone(&ciphers);
                let idx = served_sessions;
                served_sessions += 1;
                tokio::spawn(async move {
                    let mut requests_on_conn = 0usize;
                    while let Some(Ok(msg)) = ws.next().await {
                        let Message::Binary(bytes) = msg else {
                            continue;
                        };
                        let (_, payload) = decode_routed_frame(&bytes).unwrap().unwrap();
                        if payload.starts_with(crate::session::SESSION_HANDSHAKE_MAGIC) {
                            let (_, hello) = decode_session_handshake_request(payload).unwrap();
                            let responder = SessionResponder::new("org-b");
                            let (resp_hello, mut cipher) =
                                responder.accept(&re_sig, &hello, &in_ver, "org-a").unwrap();
                            let sid = [9u8; 16];
                            let confirm = cipher.seal(SESSION_CONFIRM_AAD, &sid).unwrap();
                            let aad = session_record_aad(&sid, "org-a", "org-b");
                            ciphers.lock().unwrap().insert(sid, (cipher, aad));
                            let reply =
                                encode_session_handshake_response(&sid, &resp_hello, &confirm)
                                    .unwrap();
                            ws.send(Message::Binary(reply.into())).await.unwrap();
                        } else {
                            requests_on_conn += 1;
                            if idx == 0 && requests_on_conn == 1 {
                                // Abruptly drop TCP without WS Close frame so the pooled
                                // connection experiences an unexpected EOF / reset on read.
                                drop(ws);
                                return;
                            }
                            let (sid, sealed) = decode_session_record(payload).unwrap();
                            let framed = {
                                let mut map = ciphers.lock().unwrap();
                                let (cipher, aad) = map.get_mut(&sid).unwrap();
                                let plain = cipher.open(aad, sealed).unwrap();
                                let mut out = b"real:".to_vec();
                                out.extend_from_slice(&plain);
                                let sealed_reply = cipher.seal(aad, &out).unwrap();
                                encode_session_record(&sid, &sealed_reply)
                            };
                            ws.send(Message::Binary(framed.into())).await.unwrap();
                        }
                    }
                });
            }
        });

        // 1. Real ConnectionRefused -> outbox retries and establishes session.
        let reply1 = client
            .send_session_with_outbox(&peer, "real-1", b"hello-1", 6, Duration::from_millis(40))
            .await
            .unwrap();
        assert_eq!(reply1, b"real:hello-1");

        // 2. Next call uses recycled socket on server conn #0 which drops TCP
        //    abruptly without Close; ConnectionPool/SessionRelayClient recovers
        //    and completes the call cleanly!
        let reply2 = client
            .send_session_with_outbox(&peer, "real-2", b"hello-2", 4, Duration::from_millis(20))
            .await
            .unwrap();
        assert_eq!(reply2, b"real:hello-2");
        server.await.unwrap();
    }
}

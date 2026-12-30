use crate::client::{
    decode_routed_frame, relay_presence_message, relay_register_message, PresenceQueryMessage,
    RegisterMessage, RegisterProofMessage, RegisteredMessage, RelayChallengeMessage,
};
use crate::codec::MAX_ENVELOPE_BYTES;
use a2a_protocol::{parse_strict_ijson, Envelope, ErrorCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

pub const MIN_PAIRING_MAILBOX_TTL_SECS: u64 = 10;
pub const MAX_PAIRING_MAILBOX_TTL_SECS: u64 = 900;
pub const MAX_PAIRING_MAILBOX_ENTRIES: usize = 256;
pub const MAX_PAIRING_MAILBOX_CIPHERTEXT_BYTES: usize = 192 * 1024;
pub const MAX_PAIRING_MAILBOX_GETS: u32 = 8;
pub const MAX_PAIRING_OPS_PER_IP_PER_MINUTE: usize = 30;
pub const MAX_PAIRING_POLL_OPS_PER_IP_PER_MINUTE: usize = 120;
pub const MAX_PAIRING_MAILBOXES_PER_IP: usize = 8;
pub const MAX_PRESENCE_QUERY_ORGS: usize = 128;
pub const MAX_PRESENCE_OPS_PER_IP_PER_MINUTE: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket {
    pub destination_org_id: String,
    pub wire: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct BlindRelay;

impl BlindRelay {
    pub fn route(&self, wire: &[u8]) -> Result<RelayPacket, ErrorCode> {
        if wire.len() > MAX_ENVELOPE_BYTES {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }
        let value = parse_strict_ijson(wire).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let envelope: Envelope =
            serde_json::from_value(value).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        Ok(RelayPacket {
            destination_org_id: envelope.recipient.org_id,
            wire: wire.to_vec(),
        })
    }

    /// Route a caller frame. If the frame carries a lightweight routing header
    /// (`A2RH || len || recipient.org_id || wire`), route on that header alone
    /// and never parse the envelope body; otherwise fall back to `route`.
    pub fn route_frame(&self, frame: &[u8]) -> Result<RelayPacket, ErrorCode> {
        match decode_routed_frame(frame) {
            Ok(Some((destination_org_id, wire))) => {
                if wire.len() > MAX_ENVELOPE_BYTES {
                    return Err(ErrorCode::EnvPayloadTooLarge);
                }
                Ok(RelayPacket {
                    destination_org_id,
                    wire: wire.to_vec(),
                })
            }
            Ok(None) => self.route(frame),
            Err(code) => Err(code),
        }
    }
}

struct RelayForward {
    wire: Vec<u8>,
    reply_tx: oneshot::Sender<Result<Vec<u8>, String>>,
}

#[derive(Clone)]
struct RegisteredOrg {
    connection_id: u64,
    tx: mpsc::Sender<RelayForward>,
}

struct PairingMailboxEntry {
    owner_ip: IpAddr,
    owner_hash: String,
    salt: String,
    offer_nonce: String,
    offer_ciphertext: String,
    ack_nonce: Option<String>,
    ack_ciphertext: Option<String>,
    expires_at: Instant,
    expires_at_rfc3339: String,
    get_count: u32,
}

#[derive(Default)]
struct PairingMailboxTable {
    entries: HashMap<String, PairingMailboxEntry>,
}

impl PairingMailboxTable {
    fn purge_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    fn count_for_ip(&self, ip: IpAddr) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.owner_ip == ip)
            .count()
    }
}

#[derive(Default)]
struct IpRateLimiter {
    windows: HashMap<IpAddr, VecDeque<Instant>>,
}

impl IpRateLimiter {
    fn allow(&mut self, ip: IpAddr, limit: usize, window: Duration, now: Instant) -> bool {
        if self.windows.len() > 2048 {
            self.windows.retain(|_, queue| {
                queue
                    .back()
                    .is_some_and(|last| now.saturating_duration_since(*last) < window)
            });
        }
        let queue = self.windows.entry(ip).or_default();
        while queue
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= window)
        {
            queue.pop_front();
        }
        if queue.len() >= limit {
            return false;
        }
        queue.push_back(now);
        true
    }
}

struct RelayState {
    orgs: Mutex<HashMap<String, RegisteredOrg>>,
    next_id: AtomicU64,
    trusted_org_keys: HashMap<String, String>,
    pinned_org_keys: Mutex<HashMap<String, VerifyingKey>>,
    pin_write: Mutex<()>,
    pin_path: Option<PathBuf>,
    pairing_mailboxes: Mutex<PairingMailboxTable>,
    pairing_rate: Mutex<IpRateLimiter>,
    pairing_poll_rate: Mutex<IpRateLimiter>,
    presence_rate: Mutex<IpRateLimiter>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRelayPins {
    version: u32,
    pins: BTreeMap<String, String>,
}

/// A bound TCP/WebSocket blind relay server that routes encrypted envelopes
/// solely by inspecting `recipient.org_id`.
pub struct BoundRelay {
    listener: TcpListener,
    local_addr: SocketAddr,
    trusted_org_keys: HashMap<String, String>,
    pin_path: Option<PathBuf>,
}

impl BoundRelay {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) -> io::Result<()> {
        let loaded_pins = match &self.pin_path {
            Some(path) => load_relay_pins(path)?,
            None => HashMap::new(),
        };
        let state = Arc::new(RelayState {
            orgs: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            trusted_org_keys: self.trusted_org_keys,
            pinned_org_keys: Mutex::new(loaded_pins),
            pin_write: Mutex::new(()),
            pin_path: self.pin_path,
            pairing_mailboxes: Mutex::new(PairingMailboxTable::default()),
            pairing_rate: Mutex::new(IpRateLimiter::default()),
            pairing_poll_rate: Mutex::new(IpRateLimiter::default()),
            presence_rate: Mutex::new(IpRateLimiter::default()),
        });
        loop {
            let (stream, peer_addr) = self.listener.accept().await?;
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_connection(stream, peer_addr.ip(), state).await;
            });
        }
    }
}

/// Bind a blind WebSocket relay server on `addr` (e.g. `127.0.0.1:0`).
pub async fn bind_blind_relay(addr: &str) -> io::Result<BoundRelay> {
    bind_blind_relay_with_pins(addr, HashMap::new(), None).await
}

/// Bind a relay with an expected Ed25519 registration public key per org.
/// Orgs without a configured key are trust-on-first-use pinned by org_id.
pub async fn bind_blind_relay_with_trust(
    addr: &str,
    trusted_org_keys: HashMap<String, String>,
) -> io::Result<BoundRelay> {
    bind_blind_relay_with_pins(addr, trusted_org_keys, None).await
}

/// Bind a relay with trusted keys and an optional persistent TOFU pin file.
pub async fn bind_blind_relay_with_pins(
    addr: &str,
    trusted_org_keys: HashMap<String, String>,
    pin_path: Option<PathBuf>,
) -> io::Result<BoundRelay> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    Ok(BoundRelay {
        listener,
        local_addr,
        trusted_org_keys,
        pin_path,
    })
}

fn random_nonce_hex() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 {
        return Err("hex length must be even".into());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().chunks(2) {
        let text = std::str::from_utf8(chunk).map_err(|_| "invalid hex")?;
        out.push(u8::from_str_radix(text, 16).map_err(|_| "invalid hex")?);
    }
    Ok(out)
}

fn parse_org_key_hex(value: &str) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] = decode_hex(value)?
        .try_into()
        .map_err(|_| "org public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid Ed25519 org public key".to_string())
}

fn encode_org_key_hex(key: &VerifyingKey) -> String {
    key.to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn load_relay_pins(path: &Path) -> io::Result<HashMap<String, VerifyingKey>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw = std::fs::read_to_string(path)?;
    let persisted: PersistedRelayPins = serde_json::from_str(&raw)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if persisted.version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported relay pin file version",
        ));
    }
    let mut pins = HashMap::new();
    for (org_id, key_hex) in persisted.pins {
        if org_id.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay pin file contains empty org_id",
            ));
        }
        let key = parse_org_key_hex(&key_hex)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
        pins.insert(org_id, key);
    }
    Ok(pins)
}

fn persist_relay_pins(path: &Path, pins: &HashMap<String, VerifyingKey>) -> Result<(), String> {
    let mut encoded = BTreeMap::new();
    for (org_id, key) in pins {
        encoded.insert(org_id.clone(), encode_org_key_hex(key));
    }
    let persisted = PersistedRelayPins {
        version: 1,
        pins: encoded,
    };
    let bytes = serde_json::to_vec(&persisted).map_err(|error| error.to_string())?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
    }
    write_atomic_file(path, &bytes).map_err(|error| error.to_string())?;
    Ok(())
}

fn write_atomic_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let temporary = parent.join(format!(
        ".{name}.{}.{:016x}.tmp",
        std::process::id(),
        rand08::random::<u64>()
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        replace_file(&temporary, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn replace_file(source: &Path, target: &Path) -> std::io::Result<()> {
    match std::fs::rename(source, target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !std::fs::metadata(target).is_ok_and(|metadata| metadata.is_file()) {
                return Err(error);
            }
            replace_file_with_backup(source, target)
        }
        #[cfg(windows)]
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            let mut last_error = error;
            for attempt in 1..=20u64 {
                std::thread::sleep(std::time::Duration::from_millis(5 * attempt));
                match std::fs::rename(source, target) {
                    Ok(()) => return Ok(()),
                    Err(retry_error)
                        if retry_error.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        last_error = retry_error;
                    }
                    Err(retry_error) => return Err(retry_error),
                }
            }
            Err(last_error)
        }
        Err(error) => Err(error),
    }
}

fn replace_file_with_backup(source: &Path, target: &Path) -> std::io::Result<()> {
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let backup = parent.join(format!(
        ".{name}.{}.{:016x}.bak",
        std::process::id(),
        rand08::random::<u64>()
    ));
    std::fs::rename(target, &backup)?;
    match std::fs::rename(source, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(&backup);
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::rename(&backup, target);
            Err(error)
        }
    }
}

fn verify_registration_proof(
    state: &RelayState,
    proof: &RegisterProofMessage,
    expected_org: &str,
    expected_nonce: &str,
) -> Result<(), (&'static str, String)> {
    if proof.kind != "register-proof"
        || proof.org_id != expected_org
        || proof.nonce != expected_nonce
        || proof.key_id.trim().is_empty()
    {
        return Err((
            "INVALID_REGISTRATION_PROOF",
            "registration proof fields do not match the challenge".into(),
        ));
    }
    let key = parse_org_key_hex(&proof.org_public_key)
        .map_err(|message| ("INVALID_REGISTRATION_PROOF", message))?;
    let signature_bytes = URL_SAFE_NO_PAD.decode(&proof.signature).map_err(|_| {
        (
            "INVALID_REGISTRATION_PROOF",
            "invalid base64 signature".to_string(),
        )
    })?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        (
            "INVALID_REGISTRATION_PROOF",
            "invalid signature length".to_string(),
        )
    })?;
    let message = relay_register_message(expected_org, expected_nonce);
    key.verify_strict(message.as_bytes(), &signature)
        .map_err(|_| {
            (
                "INVALID_REGISTRATION_PROOF",
                "registration signature verification failed".to_string(),
            )
        })?;
    if let Some(expected_hex) = state.trusted_org_keys.get(expected_org) {
        let expected = parse_org_key_hex(expected_hex).map_err(|_| {
            (
                "INVALID_REGISTRATION_PROOF",
                "invalid trusted key".to_string(),
            )
        })?;
        if expected != key {
            return Err((
                "UNTRUSTED_ORG_KEY",
                format!("registration key is not trusted for org `{expected_org}`"),
            ));
        }
    }
    // Fast path: already-persisted pins never take the write serialization
    // lock and perform no disk I/O.
    {
        let pinned = state.pinned_org_keys.lock().expect("relay pin lock");
        if let Some(existing) = pinned.get(expected_org) {
            if *existing != key {
                return Err((
                    "UNTRUSTED_ORG_KEY",
                    format!("org `{expected_org}` is pinned to a different registration key"),
                ));
            }
            return Ok(());
        }
    }
    match &state.pin_path {
        Some(path) => {
            // First-time TOFU slow path: hold the dedicated write lock, then
            // re-check memory before snapshotting. Memory is not mutated until
            // the new pin file has been durably replaced, so a failed write
            // leaves no partial in-memory pin and never needs a rollback that
            // could delete a concurrently persisted entry.
            let _write_guard = state.pin_write.lock().expect("relay pin write lock");
            let next_pins = {
                let pinned = state.pinned_org_keys.lock().expect("relay pin lock");
                if let Some(existing) = pinned.get(expected_org) {
                    if *existing != key {
                        return Err((
                            "UNTRUSTED_ORG_KEY",
                            format!(
                                "org `{expected_org}` is pinned to a different registration key"
                            ),
                        ));
                    }
                    return Ok(());
                }
                let mut next = pinned.clone();
                next.insert(expected_org.to_string(), key);
                next
            };
            if let Err(message) = persist_relay_pins(path, &next_pins) {
                return Err(("RELAY_PIN_WRITE_FAILED", message));
            }
            state
                .pinned_org_keys
                .lock()
                .expect("relay pin lock")
                .insert(expected_org.to_string(), key);
        }
        None => {
            let mut pinned = state.pinned_org_keys.lock().expect("relay pin lock");
            if let Some(existing) = pinned.get(expected_org) {
                if *existing != key {
                    return Err((
                        "UNTRUSTED_ORG_KEY",
                        format!("org `{expected_org}` is pinned to a different registration key"),
                    ));
                }
            } else {
                pinned.insert(expected_org.to_string(), key);
            }
        }
    }
    Ok(())
}

fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let left = a.get(i).copied().unwrap_or(0);
        let right = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

fn is_valid_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_presence_proof(
    state: &RelayState,
    proof: &PresenceQueryMessage,
    expected_org: &str,
    expected_nonce: &str,
) -> Result<(), (&'static str, String)> {
    if proof.kind != "presence_query"
        || proof.org_id != expected_org
        || proof.nonce != expected_nonce
        || proof.key_id.trim().is_empty()
    {
        return Err((
            "INVALID_PRESENCE_PROOF",
            "presence proof fields do not match the challenge".into(),
        ));
    }
    let key = parse_org_key_hex(&proof.org_public_key)
        .map_err(|message| ("INVALID_PRESENCE_PROOF", message))?;
    let signature_bytes = URL_SAFE_NO_PAD.decode(&proof.signature).map_err(|_| {
        (
            "INVALID_PRESENCE_PROOF",
            "invalid base64 signature".to_string(),
        )
    })?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        (
            "INVALID_PRESENCE_PROOF",
            "invalid signature length".to_string(),
        )
    })?;
    let message = relay_presence_message(expected_org, expected_nonce);
    key.verify_strict(message.as_bytes(), &signature)
        .map_err(|_| {
            (
                "INVALID_PRESENCE_PROOF",
                "presence signature verification failed".to_string(),
            )
        })?;

    // Only authenticated nodes whose org key is already trusted or pinned on
    // this relay may query peer presence (prevents anonymous org probing).
    let expected_key = if let Some(trusted_hex) = state.trusted_org_keys.get(expected_org) {
        Some(
            parse_org_key_hex(trusted_hex)
                .map_err(|_| ("INVALID_PRESENCE_PROOF", "invalid trusted key".to_string()))?,
        )
    } else {
        state
            .pinned_org_keys
            .lock()
            .expect("relay pin lock")
            .get(expected_org)
            .copied()
    };
    let Some(expected_key) = expected_key else {
        return Err((
            "UNAUTHENTICATED_ORG",
            format!("org `{expected_org}` must register with the relay before querying presence"),
        ));
    };
    if expected_key != key {
        return Err((
            "UNTRUSTED_ORG_KEY",
            format!("presence key does not match pinned key for org `{expected_org}`"),
        ));
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    peer_ip: IpAddr,
    state: Arc<RelayState>,
) -> io::Result<()> {
    let mut socket = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(io::Error::other)?;
    let first = match socket.next().await {
        Some(Ok(message)) => message,
        Some(Err(error)) => return Err(io::Error::other(error)),
        None => return Ok(()),
    };

    match first {
        Message::Text(text) => {
            let parsed_val = serde_json::from_str::<serde_json::Value>(&text).ok();
            let msg_type = parsed_val
                .as_ref()
                .and_then(|v| v.get("type"))
                .and_then(serde_json::Value::as_str);
            match msg_type {
                Some("register") => {
                    let register = match serde_json::from_str::<RegisterMessage>(&text) {
                        Ok(parsed)
                            if parsed.kind == "register" && !parsed.org_id.trim().is_empty() =>
                        {
                            parsed
                        }
                        _ => {
                            let err = json!({
                                "error": "INVALID_REGISTRATION",
                                "message": "expected {\"type\":\"register\",\"org_id\":\"...\"}"
                            })
                            .to_string();
                            let _ = socket.send(Message::Text(err.into())).await;
                            let _ = socket.close(None).await;
                            return Ok(());
                        }
                    };
                    serve_provider_socket(socket, state, register.org_id).await
                }
                Some("presence_auth") => {
                    let org_id = parsed_val
                        .as_ref()
                        .and_then(|v| v.get("org_id"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .unwrap_or("")
                        .to_string();
                    if org_id.is_empty() {
                        let err = json!({
                            "error": "INVALID_PRESENCE_REQUEST",
                            "message": "presence_auth requires non-empty org_id"
                        })
                        .to_string();
                        let _ = socket.send(Message::Text(err.into())).await;
                        let _ = socket.close(None).await;
                        return Ok(());
                    }
                    serve_presence_query_socket(socket, state, peer_ip, org_id).await
                }
                Some("pair_put" | "pair_get" | "pair_ack" | "pair_poll" | "pair_delete") => {
                    let val = parsed_val.unwrap_or_default();
                    let reply = handle_pairing_mailbox_command(&state, peer_ip, &val);
                    let _ = socket.send(Message::Text(reply.to_string().into())).await;
                    let _ = socket.close(None).await;
                    Ok(())
                }
                _ => {
                    let err = json!({
                        "error": "INVALID_REGISTRATION",
                        "message": "expected {\"type\":\"register\",\"org_id\":\"...\"}"
                    })
                    .to_string();
                    let _ = socket.send(Message::Text(err.into())).await;
                    let _ = socket.close(None).await;
                    Ok(())
                }
            }
        }
        Message::Binary(wire) => serve_caller_socket(socket, state, wire.to_vec()).await,
        Message::Close(_) => Ok(()),
        _ => {
            let err = json!({
                "error": "UNEXPECTED_FRAME",
                "message": "expected registration text or binary envelope"
            })
            .to_string();
            let _ = socket.send(Message::Text(err.into())).await;
            let _ = socket.close(None).await;
            Ok(())
        }
    }
}

async fn serve_presence_query_socket(
    mut socket: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<RelayState>,
    peer_ip: IpAddr,
    org_id: String,
) -> io::Result<()> {
    let allowed = state
        .presence_rate
        .lock()
        .expect("presence rate lock")
        .allow(
            peer_ip,
            MAX_PRESENCE_OPS_PER_IP_PER_MINUTE,
            Duration::from_secs(60),
            Instant::now(),
        );
    if !allowed {
        let err = json!({
            "error": "RATE_LIMITED",
            "message": "too many presence queries from this IP"
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    }
    let nonce = random_nonce_hex();
    let challenge = serde_json::to_string(&RelayChallengeMessage {
        kind: "challenge".into(),
        org_id: org_id.clone(),
        nonce: nonce.clone(),
    })
    .map_err(io::Error::other)?;
    socket
        .send(Message::Text(challenge.into()))
        .await
        .map_err(io::Error::other)?;
    let reply_frame = match socket.next().await {
        Some(Ok(message)) => message,
        Some(Err(error)) => return Err(io::Error::other(error)),
        None => return Ok(()),
    };
    let proof = match reply_frame {
        Message::Text(text) => serde_json::from_str::<PresenceQueryMessage>(&text).ok(),
        _ => None,
    };
    let Some(proof) = proof else {
        let err = json!({
            "error": "INVALID_PRESENCE_PROOF",
            "message": "expected signed presence_query response to nonce challenge"
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    };
    if let Err((code, message)) = verify_presence_proof(&state, &proof, &org_id, &nonce) {
        let err = json!({ "error": code, "message": message }).to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    }
    if proof.org_ids.len() > MAX_PRESENCE_QUERY_ORGS {
        let err = json!({
            "error": "PRESENCE_QUERY_TOO_LARGE",
            "message": format!("at most {MAX_PRESENCE_QUERY_ORGS} org_ids may be queried at once")
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    }
    let mut online = BTreeMap::new();
    {
        let orgs = state.orgs.lock().expect("relay org map lock");
        for target in &proof.org_ids {
            let trimmed = target.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                continue;
            }
            online.insert(trimmed.to_string(), orgs.contains_key(trimmed));
        }
    }
    let resp = json!({
        "type": "presence_result",
        "online": online,
    })
    .to_string();
    let _ = socket.send(Message::Text(resp.into())).await;
    let _ = socket.close(None).await;
    Ok(())
}

fn handle_pairing_mailbox_command(
    state: &RelayState,
    peer_ip: IpAddr,
    value: &serde_json::Value,
) -> serde_json::Value {
    let now = Instant::now();
    let kind = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let allowed = if kind == "pair_poll" {
        state
            .pairing_poll_rate
            .lock()
            .expect("pairing poll rate lock")
            .allow(
                peer_ip,
                MAX_PAIRING_POLL_OPS_PER_IP_PER_MINUTE,
                Duration::from_secs(60),
                now,
            )
    } else {
        state.pairing_rate.lock().expect("pairing rate lock").allow(
            peer_ip,
            MAX_PAIRING_OPS_PER_IP_PER_MINUTE,
            Duration::from_secs(60),
            now,
        )
    };
    if !allowed {
        return json!({
            "error": "PAIRING_RATE_LIMITED",
            "message": "too many pairing mailbox requests from this IP"
        });
    }

    let mut table = state
        .pairing_mailboxes
        .lock()
        .expect("pairing mailbox lock");
    table.purge_expired(now);

    let mailbox_id = value
        .get("mailbox_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !is_valid_hex_64(mailbox_id) {
        return json!({
            "error": "INVALID_PAIRING_MAILBOX",
            "message": "mailbox_id must be a 64-character hex digest"
        });
    }

    match kind {
        "pair_put" => {
            let ttl_seconds = value
                .get("ttl_seconds")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(300);
            if !(MIN_PAIRING_MAILBOX_TTL_SECS..=MAX_PAIRING_MAILBOX_TTL_SECS).contains(&ttl_seconds)
            {
                return json!({
                    "error": "INVALID_PAIRING_TTL",
                    "message": format!("pairing mailbox TTL must be between {MIN_PAIRING_MAILBOX_TTL_SECS}s and {MAX_PAIRING_MAILBOX_TTL_SECS}s")
                });
            }
            let owner_hash = value
                .get("owner_hash")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let salt = value
                .get("salt")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let nonce = value
                .get("nonce")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let ciphertext = value
                .get("ciphertext")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if !is_valid_hex_64(owner_hash)
                || salt.is_empty()
                || salt.len() > 128
                || nonce.is_empty()
                || nonce.len() > 64
                || ciphertext.is_empty()
                || ciphertext.len() > MAX_PAIRING_MAILBOX_CIPHERTEXT_BYTES
            {
                return json!({
                    "error": "INVALID_PAIRING_PAYLOAD",
                    "message": "pairing mailbox payload missing required fields or exceeds size limit"
                });
            }
            if table.entries.contains_key(mailbox_id) {
                return json!({
                    "error": "MAILBOX_EXISTS",
                    "message": "pairing mailbox slot already occupied; retry with a new short code"
                });
            }
            if table.entries.len() >= MAX_PAIRING_MAILBOX_ENTRIES
                || table.count_for_ip(peer_ip) >= MAX_PAIRING_MAILBOXES_PER_IP
            {
                return json!({
                    "error": "PAIRING_CAPACITY_EXCEEDED",
                    "message": "relay pairing mailbox capacity exceeded"
                });
            }
            let expires_at = now + Duration::from_secs(ttl_seconds);
            let expires_at_rfc3339 = (OffsetDateTime::now_utc()
                + time::Duration::seconds(ttl_seconds as i64))
            .format(&Rfc3339)
            .unwrap_or_default();
            table.entries.insert(
                mailbox_id.to_string(),
                PairingMailboxEntry {
                    owner_ip: peer_ip,
                    owner_hash: owner_hash.to_ascii_lowercase(),
                    salt: salt.to_string(),
                    offer_nonce: nonce.to_string(),
                    offer_ciphertext: ciphertext.to_string(),
                    ack_nonce: None,
                    ack_ciphertext: None,
                    expires_at,
                    expires_at_rfc3339: expires_at_rfc3339.clone(),
                    get_count: 0,
                },
            );
            json!({
                "type": "pair_stored",
                "mailbox_id": mailbox_id,
                "expires_at": expires_at_rfc3339,
            })
        }
        "pair_get" => {
            let Some(entry) = table.entries.get_mut(mailbox_id) else {
                return json!({
                    "error": "PAIRING_NOT_FOUND",
                    "message": "pairing code not found or expired"
                });
            };
            if entry.get_count >= MAX_PAIRING_MAILBOX_GETS {
                return json!({
                    "error": "PAIRING_ATTEMPTS_EXCEEDED",
                    "message": "pairing mailbox fetch limit reached"
                });
            }
            entry.get_count += 1;
            json!({
                "type": "pair_offer",
                "mailbox_id": mailbox_id,
                "salt": entry.salt,
                "nonce": entry.offer_nonce,
                "ciphertext": entry.offer_ciphertext,
                "expires_at": entry.expires_at_rfc3339,
                "acked": entry.ack_ciphertext.is_some(),
            })
        }
        "pair_ack" => {
            let nonce = value
                .get("nonce")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let ciphertext = value
                .get("ciphertext")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if nonce.is_empty()
                || nonce.len() > 64
                || ciphertext.is_empty()
                || ciphertext.len() > MAX_PAIRING_MAILBOX_CIPHERTEXT_BYTES
            {
                return json!({
                    "error": "INVALID_PAIRING_PAYLOAD",
                    "message": "invalid pairing ack payload"
                });
            }
            let Some(entry) = table.entries.get_mut(mailbox_id) else {
                return json!({
                    "error": "PAIRING_NOT_FOUND",
                    "message": "pairing code not found or expired"
                });
            };
            if entry.ack_ciphertext.is_some() {
                return json!({
                    "error": "PAIRING_ALREADY_ACKED",
                    "message": "pairing mailbox already received a response"
                });
            }
            entry.ack_nonce = Some(nonce.to_string());
            entry.ack_ciphertext = Some(ciphertext.to_string());
            json!({
                "type": "pair_acked",
                "mailbox_id": mailbox_id,
            })
        }
        "pair_poll" => {
            let owner_secret = value
                .get("owner_secret")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let Some(entry) = table.entries.get(mailbox_id) else {
                return json!({
                    "error": "PAIRING_NOT_FOUND",
                    "message": "pairing mailbox not found or expired"
                });
            };
            let presented_hash = sha256_hex(owner_secret.as_bytes());
            if owner_secret.is_empty() || !constant_time_eq_str(&presented_hash, &entry.owner_hash)
            {
                return json!({
                    "error": "PAIRING_UNAUTHORIZED",
                    "message": "invalid mailbox owner secret"
                });
            }
            if let (Some(ref ack_nonce), Some(ref ack_ciphertext)) =
                (&entry.ack_nonce, &entry.ack_ciphertext)
            {
                json!({
                    "type": "pair_status",
                    "mailbox_id": mailbox_id,
                    "status": "ack_ready",
                    "expires_at": entry.expires_at_rfc3339,
                    "nonce": ack_nonce,
                    "ciphertext": ack_ciphertext,
                })
            } else {
                json!({
                    "type": "pair_status",
                    "mailbox_id": mailbox_id,
                    "status": "waiting",
                    "expires_at": entry.expires_at_rfc3339,
                })
            }
        }
        "pair_delete" => {
            let owner_secret = value
                .get("owner_secret")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let authorized = table.entries.get(mailbox_id).is_some_and(|entry| {
                !owner_secret.is_empty()
                    && constant_time_eq_str(&sha256_hex(owner_secret.as_bytes()), &entry.owner_hash)
            });
            if !authorized {
                return json!({
                    "error": "PAIRING_UNAUTHORIZED",
                    "message": "mailbox not found or invalid owner secret"
                });
            }
            table.entries.remove(mailbox_id);
            json!({
                "type": "pair_deleted",
                "mailbox_id": mailbox_id,
            })
        }
        _ => json!({
            "error": "INVALID_PAIRING_COMMAND",
            "message": "unsupported pairing command"
        }),
    }
}

async fn serve_provider_socket(
    mut socket: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<RelayState>,
    org_id: String,
) -> io::Result<()> {
    let nonce = random_nonce_hex();
    let challenge = serde_json::to_string(&RelayChallengeMessage {
        kind: "challenge".into(),
        org_id: org_id.clone(),
        nonce: nonce.clone(),
    })
    .map_err(io::Error::other)?;
    socket
        .send(Message::Text(challenge.into()))
        .await
        .map_err(io::Error::other)?;
    let proof_frame = match socket.next().await {
        Some(Ok(message)) => message,
        Some(Err(error)) => return Err(io::Error::other(error)),
        None => return Ok(()),
    };
    let proof = match proof_frame {
        Message::Text(text) => serde_json::from_str::<RegisterProofMessage>(&text).ok(),
        _ => None,
    };
    let Some(proof) = proof else {
        let err = json!({
            "error": "INVALID_REGISTRATION_PROOF",
            "message": "expected signed register-proof response to nonce challenge"
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    };
    if let Err((code, message)) = verify_registration_proof(&state, &proof, &org_id, &nonce) {
        let err = json!({"error": code, "message": message}).to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    }

    let (tx, mut rx) = mpsc::channel::<RelayForward>(64);
    let connection_id = state.next_id.fetch_add(1, Ordering::Relaxed) + 1;
    let duplicate = {
        let mut orgs = state.orgs.lock().expect("relay org map lock");
        if orgs.contains_key(&org_id) {
            true
        } else {
            orgs.insert(org_id.clone(), RegisteredOrg { connection_id, tx });
            false
        }
    };
    if duplicate {
        let err = json!({
            "error": "ORG_ALREADY_REGISTERED",
            "message": format!("an outbound provider for org `{org_id}` is already connected")
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    }
    let ack = serde_json::to_string(&RegisteredMessage {
        kind: "registered".into(),
        org_id: org_id.clone(),
    })
    .map_err(io::Error::other)?;
    socket
        .send(Message::Text(ack.into()))
        .await
        .map_err(io::Error::other)?;

    let mut pending: HashMap<u64, oneshot::Sender<Result<Vec<u8>, String>>> = HashMap::new();
    let heartbeat_period = std::time::Duration::from_secs(25);
    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + heartbeat_period,
        heartbeat_period,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
            forward = rx.recv() => {
                let Some(forward) = forward else {
                    break;
                };
                let request_id = state.next_id.fetch_add(1, Ordering::Relaxed) + 1;
                let mut frame = Vec::with_capacity(8 + forward.wire.len());
                frame.extend_from_slice(&request_id.to_be_bytes());
                frame.extend_from_slice(&forward.wire);
                if socket.send(Message::Binary(frame.into())).await.is_err() {
                    let _ = forward.reply_tx.send(Err("provider connection closed".into()));
                    break;
                }
                pending.insert(request_id, forward.reply_tx);
            }
            incoming = socket.next() => {
                awaiting_pong = false;
                match incoming {
                    Some(Ok(Message::Binary(frame))) => {
                        if frame.len() < 8 {
                            continue;
                        }
                        let mut id_bytes = [0u8; 8];
                        id_bytes.copy_from_slice(&frame[..8]);
                        let request_id = u64::from_be_bytes(id_bytes);
                        if let Some(reply_tx) = pending.remove(&request_id) {
                            let _ = reply_tx.send(Ok(frame[8..].to_vec()));
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
            _ = heartbeat.tick() => {
                if awaiting_pong {
                    break;
                }
                if socket.send(Message::Ping(Default::default())).await.is_err() {
                    break;
                }
                awaiting_pong = true;
            }
        }
    }

    for (_, reply_tx) in pending.drain() {
        let _ = reply_tx.send(Err("provider disconnected".into()));
    }
    let mut orgs = state.orgs.lock().expect("relay org map lock");
    if orgs
        .get(&org_id)
        .is_some_and(|registered| registered.connection_id == connection_id)
    {
        orgs.remove(&org_id);
    }
    Ok(())
}

async fn forward_one(state: &RelayState, frame: &[u8]) -> Result<Vec<u8>, (String, String)> {
    let packet = match BlindRelay.route_frame(frame) {
        Ok(packet) => packet,
        Err(code) => {
            return Err((
                format!("{code:?}"),
                "blind relay rejected invalid envelope".into(),
            ))
        }
    };
    let target_tx = {
        let orgs = state.orgs.lock().expect("relay org map lock");
        orgs.get(&packet.destination_org_id)
            .map(|registered| registered.tx.clone())
    };
    let Some(target_tx) = target_tx else {
        return Err((
            "ORG_UNREACHABLE".into(),
            format!(
                "no outbound provider connected for org `{}`",
                packet.destination_org_id
            ),
        ));
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    if target_tx
        .send(RelayForward {
            wire: packet.wire,
            reply_tx,
        })
        .await
        .is_err()
    {
        return Err((
            "ORG_UNREACHABLE".into(),
            format!(
                "provider channel closed for org `{}`",
                packet.destination_org_id
            ),
        ));
    }
    match reply_rx.await {
        Ok(Ok(response_wire)) => Ok(response_wire),
        Ok(Err(message)) => Err(("RELAY_FORWARD_FAILED".into(), message)),
        Err(_) => Err((
            "RELAY_FORWARD_FAILED".into(),
            "provider dropped response".into(),
        )),
    }
}

/// Serve one caller connection across many envelope requests so clients can
/// keep a pooled long-lived WebSocket and avoid a handshake per request.
async fn serve_caller_socket(
    mut socket: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<RelayState>,
    first_frame: Vec<u8>,
) -> io::Result<()> {
    let mut next_frame = Some(first_frame);
    loop {
        let frame = match next_frame.take() {
            Some(frame) => frame,
            None => match socket.next().await {
                Some(Ok(Message::Binary(bytes))) => bytes.to_vec(),
                Some(Ok(Message::Ping(payload))) => {
                    if socket.send(Message::Pong(payload)).await.is_err() {
                        break;
                    }
                    continue;
                }
                Some(Ok(Message::Close(_))) | Some(Ok(_)) | None | Some(Err(_)) => break,
            },
        };
        match forward_one(&state, &frame).await {
            Ok(response) => {
                if socket.send(Message::Binary(response.into())).await.is_err() {
                    break;
                }
            }
            Err((code, message)) => {
                let err = json!({ "error": code, "message": message }).to_string();
                if socket.send(Message::Text(err.into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = socket.close(None).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as DalekSigningKey};

    fn test_state(trusted: HashMap<String, String>) -> RelayState {
        RelayState {
            orgs: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            trusted_org_keys: trusted,
            pinned_org_keys: Mutex::new(HashMap::new()),
            pin_write: Mutex::new(()),
            pin_path: None,
            pairing_mailboxes: Mutex::new(PairingMailboxTable::default()),
            pairing_rate: Mutex::new(IpRateLimiter::default()),
            pairing_poll_rate: Mutex::new(IpRateLimiter::default()),
            presence_rate: Mutex::new(IpRateLimiter::default()),
        }
    }

    fn keypair(seed: u8) -> (DalekSigningKey, String) {
        let signing = DalekSigningKey::from_bytes(&[seed; 32]);
        let public = signing.verifying_key().to_bytes();
        let hex = public.iter().map(|byte| format!("{byte:02x}")).collect();
        (signing, hex)
    }

    fn proof(
        signing: &DalekSigningKey,
        org_public_hex: &str,
        org_id: &str,
        nonce: &str,
    ) -> RegisterProofMessage {
        let message = relay_register_message(org_id, nonce);
        let signature = signing.sign(message.as_bytes());
        RegisterProofMessage {
            kind: "register-proof".into(),
            org_id: org_id.into(),
            nonce: nonce.into(),
            key_id: "org-a-root".into(),
            org_public_key: org_public_hex.into(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }
    }

    #[test]
    fn registration_proof_rejects_tampering_wrong_nonce_and_untrusted_keys() {
        let state = test_state(HashMap::new());
        let (signing, public_hex) = keypair(7);
        let valid = proof(&signing, &public_hex, "org-a", "nonce-1");
        verify_registration_proof(&state, &valid, "org-a", "nonce-1").unwrap();

        let mut wrong_nonce = valid.clone();
        wrong_nonce.nonce = "nonce-2".into();
        assert_eq!(
            verify_registration_proof(&state, &wrong_nonce, "org-a", "nonce-1")
                .unwrap_err()
                .0,
            "INVALID_REGISTRATION_PROOF"
        );

        let mut tampered = valid.clone();
        tampered.signature = URL_SAFE_NO_PAD.encode([0u8; 64]);
        assert_eq!(
            verify_registration_proof(&state, &tampered, "org-a", "nonce-1")
                .unwrap_err()
                .0,
            "INVALID_REGISTRATION_PROOF"
        );

        let (other_signing, other_public_hex) = keypair(9);
        let mut trusted = HashMap::new();
        trusted.insert("org-a".into(), other_public_hex.clone());
        let trusted_state = test_state(trusted);
        let untrusted = proof(&signing, &public_hex, "org-a", "nonce-1");
        assert_eq!(
            verify_registration_proof(&trusted_state, &untrusted, "org-a", "nonce-1")
                .unwrap_err()
                .0,
            "UNTRUSTED_ORG_KEY"
        );
        let trusted_proof = proof(&other_signing, &other_public_hex, "org-a", "nonce-1");
        verify_registration_proof(&trusted_state, &trusted_proof, "org-a", "nonce-1").unwrap();
    }

    #[test]
    fn registration_proof_pins_first_key_and_rejects_later_key_swap() {
        let state = test_state(HashMap::new());
        let (first_signing, first_public) = keypair(11);
        let (second_signing, second_public) = keypair(13);
        let first = proof(&first_signing, &first_public, "org-a", "nonce-a");
        verify_registration_proof(&state, &first, "org-a", "nonce-a").unwrap();
        verify_registration_proof(&state, &first, "org-a", "nonce-a").unwrap();
        let swapped = proof(&second_signing, &second_public, "org-a", "nonce-b");
        assert_eq!(
            verify_registration_proof(&state, &swapped, "org-a", "nonce-b")
                .unwrap_err()
                .0,
            "UNTRUSTED_ORG_KEY"
        );
    }

    #[test]
    fn concurrent_first_registration_serializes_and_persists_pin() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let dir =
            std::env::temp_dir().join(format!("a2a-relay-pins-concurrent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pin_path = dir.join("relay-pins.json");
        let mut state = test_state(HashMap::new());
        state.pin_path = Some(pin_path.clone());
        let state = Arc::new(state);
        let (signing, public_hex) = keypair(17);
        let expected_key = parse_org_key_hex(&public_hex).unwrap();
        let registration = proof(&signing, &public_hex, "org-race", "nonce-race");
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let state = Arc::clone(&state);
                let barrier = Arc::clone(&barrier);
                let registration = registration.clone();
                thread::spawn(move || {
                    barrier.wait();
                    verify_registration_proof(&state, &registration, "org-race", "nonce-race")
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        let persisted = load_relay_pins(&pin_path).unwrap();
        assert_eq!(persisted.get("org-race"), Some(&expected_key));
        assert_eq!(
            state
                .pinned_org_keys
                .lock()
                .unwrap()
                .get("org-race")
                .copied(),
            Some(expected_key)
        );
        let (other_signing, other_public) = keypair(19);
        let swapped = proof(&other_signing, &other_public, "org-race", "nonce-next");
        assert_eq!(
            verify_registration_proof(&state, &swapped, "org-race", "nonce-next")
                .unwrap_err()
                .0,
            "UNTRUSTED_ORG_KEY"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_pin_persist_does_not_pollute_or_delete_existing_pins() {
        let dir =
            std::env::temp_dir().join(format!("a2a-relay-pins-failure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pin_path = dir.join("relay-pins.json");
        let mut state = test_state(HashMap::new());
        state.pin_path = Some(pin_path.clone());
        let (first_signing, first_public) = keypair(23);
        let first_key = parse_org_key_hex(&first_public).unwrap();
        let first = proof(&first_signing, &first_public, "org-a", "nonce-a");
        verify_registration_proof(&state, &first, "org-a", "nonce-a").unwrap();

        // Force the next write to fail by making the pin path a directory.
        let blocked = dir.join("blocked-pins");
        std::fs::create_dir_all(&blocked).unwrap();
        state.pin_path = Some(blocked);
        let (second_signing, second_public) = keypair(29);
        let second = proof(&second_signing, &second_public, "org-b", "nonce-b");
        assert_eq!(
            verify_registration_proof(&state, &second, "org-b", "nonce-b")
                .unwrap_err()
                .0,
            "RELAY_PIN_WRITE_FAILED"
        );
        let in_memory = state.pinned_org_keys.lock().unwrap();
        assert_eq!(in_memory.get("org-a"), Some(&first_key));
        assert!(!in_memory.contains_key("org-b"));
        drop(in_memory);
        let persisted = load_relay_pins(&pin_path).unwrap();
        assert_eq!(persisted.get("org-a"), Some(&first_key));
        assert!(!persisted.contains_key("org-b"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn relay_ephemeral_pairing_mailbox_supports_e2e_one_step_flow_and_enforces_limits() {
        use crate::client::{
            relay_pairing_ack, relay_pairing_delete, relay_pairing_get, relay_pairing_poll,
            relay_pairing_put, ClientConfig, RelayPairingPollResult, RelayPairingPutRequest,
        };

        let relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", relay.local_addr());
        let relay_task = tokio::spawn(async move {
            let _ = relay.run().await;
        });
        let cfg = ClientConfig {
            allow_insecure_loopback: true,
        };

        let mailbox_id = sha256_hex(b"a2a-pair-mailbox-v1:482917");
        let owner_secret = "owner-secret-token-for-test-1234";
        let owner_hash = sha256_hex(owner_secret.as_bytes());

        // TTL > 15m rejected.
        let bad_ttl = relay_pairing_put(
            &url,
            &RelayPairingPutRequest {
                mailbox_id: mailbox_id.clone(),
                ttl_seconds: MAX_PAIRING_MAILBOX_TTL_SECS + 1,
                owner_hash: owner_hash.clone(),
                salt: "aabbccdd".into(),
                nonce: "nonce123".into(),
                ciphertext: "opaque-offer-ciphertext".into(),
            },
            cfg,
        )
        .await;
        assert!(bad_ttl.is_err());

        // Valid put succeeds.
        let stored = relay_pairing_put(
            &url,
            &RelayPairingPutRequest {
                mailbox_id: mailbox_id.clone(),
                ttl_seconds: 300,
                owner_hash: owner_hash.clone(),
                salt: "aabbccdd".into(),
                nonce: "nonce123".into(),
                ciphertext: "opaque-offer-ciphertext".into(),
            },
            cfg,
        )
        .await
        .unwrap();
        assert_eq!(stored.mailbox_id, mailbox_id);

        // Duplicate mailbox_id collides cleanly with AlreadyExists.
        let dup = relay_pairing_put(
            &url,
            &RelayPairingPutRequest {
                mailbox_id: mailbox_id.clone(),
                ttl_seconds: 300,
                owner_hash: owner_hash.clone(),
                salt: "aabbccdd".into(),
                nonce: "nonce123".into(),
                ciphertext: "opaque-offer-ciphertext".into(),
            },
            cfg,
        )
        .await
        .unwrap_err();
        assert_eq!(dup.kind(), io::ErrorKind::AlreadyExists);

        // Initiator poll before responder ack returns Waiting.
        let poll_wait = relay_pairing_poll(&url, &mailbox_id, owner_secret, cfg)
            .await
            .unwrap();
        assert!(matches!(poll_wait, RelayPairingPollResult::Waiting { .. }));

        // Poll with wrong owner secret is rejected.
        let wrong_poll = relay_pairing_poll(&url, &mailbox_id, "wrong-secret", cfg)
            .await
            .unwrap_err();
        assert_eq!(wrong_poll.kind(), io::ErrorKind::PermissionDenied);

        // Responder fetches offer ciphertext.
        let offer = relay_pairing_get(&url, &mailbox_id, cfg).await.unwrap();
        assert_eq!(offer.salt, "aabbccdd");
        assert_eq!(offer.nonce, "nonce123");
        assert_eq!(offer.ciphertext, "opaque-offer-ciphertext");
        assert!(!offer.acked);

        // Responder posts ack ciphertext.
        relay_pairing_ack(&url, &mailbox_id, "acknonce1", "opaque-ack-ciphertext", cfg)
            .await
            .unwrap();

        // Duplicate ack is rejected.
        let dup_ack = relay_pairing_ack(&url, &mailbox_id, "acknonce2", "second-ack", cfg)
            .await
            .unwrap_err();
        assert_eq!(dup_ack.kind(), io::ErrorKind::AlreadyExists);

        // Initiator poll now receives AckReady.
        let poll_ready = relay_pairing_poll(&url, &mailbox_id, owner_secret, cfg)
            .await
            .unwrap();
        match poll_ready {
            RelayPairingPollResult::AckReady {
                nonce, ciphertext, ..
            } => {
                assert_eq!(nonce, "acknonce1");
                assert_eq!(ciphertext, "opaque-ack-ciphertext");
            }
            other => panic!("expected AckReady, got {other:?}"),
        }

        // Initiator deletes mailbox; subsequent get returns NotFound.
        relay_pairing_delete(&url, &mailbox_id, owner_secret, cfg)
            .await
            .unwrap();
        let gone = relay_pairing_get(&url, &mailbox_id, cfg).await.unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);

        relay_task.abort();
    }

    #[tokio::test]
    async fn relay_peer_presence_requires_auth_and_only_returns_requested_orgs() {
        use crate::client::{
            query_relay_peer_presence, serve_outbound_relay_with_shutdown, ClientConfig,
            RelayRegistration,
        };
        use tokio::sync::{oneshot, watch};

        let relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", relay.local_addr());
        let relay_task = tokio::spawn(async move {
            let _ = relay.run().await;
        });
        let cfg = ClientConfig {
            allow_insecure_loopback: true,
        };

        let (sig_a, _) = keypair(41);
        let (sig_b, _) = keypair(42);
        let (sig_c, _) = keypair(43);
        let (sig_rogue, _) = keypair(44);

        // Register org-a and org-b as online; org-c is online too but NOT queried by org-a.
        let (tx_a, rx_a) = watch::channel(false);
        let (tx_b, rx_b) = watch::channel(false);
        let (tx_c, rx_c) = watch::channel(false);
        let (ready_a_tx, ready_a_rx) = oneshot::channel();
        let (ready_b_tx, ready_b_rx) = oneshot::channel();
        let (ready_c_tx, ready_c_rx) = oneshot::channel();

        let u1 = url.clone();
        let sa = sig_a.clone();
        let t_a = tokio::spawn(async move {
            let _ = serve_outbound_relay_with_shutdown(
                &u1,
                RelayRegistration {
                    org_id: "org-a",
                    key_id: "org-a-root",
                    signing_key: &sa,
                },
                cfg,
                None,
                None,
                Some(rx_a),
                move || {
                    let _ = ready_a_tx.send(());
                },
                |w| async move { w },
            )
            .await;
        });
        let u2 = url.clone();
        let sb = sig_b.clone();
        let t_b = tokio::spawn(async move {
            let _ = serve_outbound_relay_with_shutdown(
                &u2,
                RelayRegistration {
                    org_id: "org-b",
                    key_id: "org-b-root",
                    signing_key: &sb,
                },
                cfg,
                None,
                None,
                Some(rx_b),
                move || {
                    let _ = ready_b_tx.send(());
                },
                |w| async move { w },
            )
            .await;
        });
        let u3 = url.clone();
        let sc = sig_c.clone();
        let t_c = tokio::spawn(async move {
            let _ = serve_outbound_relay_with_shutdown(
                &u3,
                RelayRegistration {
                    org_id: "org-c-secret",
                    key_id: "org-c-root",
                    signing_key: &sc,
                },
                cfg,
                None,
                None,
                Some(rx_c),
                move || {
                    let _ = ready_c_tx.send(());
                },
                |w| async move { w },
            )
            .await;
        });

        ready_a_rx.await.unwrap();
        ready_b_rx.await.unwrap();
        ready_c_rx.await.unwrap();

        // Authenticated org-a queries org-b (online) and org-offline (offline).
        // Must NEVER return unrequested org-c-secret!
        let presence = query_relay_peer_presence(
            &url,
            RelayRegistration {
                org_id: "org-a",
                key_id: "org-a-root",
                signing_key: &sig_a,
            },
            &["org-b".to_string(), "org-offline".to_string()],
            cfg,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(presence.get("org-b"), Some(&true));
        assert_eq!(presence.get("org-offline"), Some(&false));
        assert!(!presence.contains_key("org-c-secret"));
        assert_eq!(presence.len(), 2);

        // Unregistered/unauthenticated org cannot query presence.
        let unauth = query_relay_peer_presence(
            &url,
            RelayRegistration {
                org_id: "org-unregistered",
                key_id: "org-u-root",
                signing_key: &sig_rogue,
            },
            &["org-b".to_string()],
            cfg,
            Duration::from_secs(5),
        )
        .await;
        assert!(unauth.is_err());

        // Wrong signing key impersonating org-a is rejected.
        let spoofed = query_relay_peer_presence(
            &url,
            RelayRegistration {
                org_id: "org-a",
                key_id: "org-a-root",
                signing_key: &sig_rogue,
            },
            &["org-b".to_string()],
            cfg,
            Duration::from_secs(5),
        )
        .await;
        assert!(spoofed.is_err());

        // Disconnect org-b and verify presence flips to false.
        let _ = tx_b.send(true);
        let _ = t_b.await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let presence2 = query_relay_peer_presence(
            &url,
            RelayRegistration {
                org_id: "org-a",
                key_id: "org-a-root",
                signing_key: &sig_a,
            },
            &["org-b".to_string()],
            cfg,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(presence2.get("org-b"), Some(&false));

        let _ = tx_a.send(true);
        let _ = tx_c.send(true);
        let _ = t_a.await;
        let _ = t_c.await;
        relay_task.abort();
    }

    #[tokio::test]
    async fn pairing_poll_uses_dedicated_rate_bucket_and_never_starves_same_ip_get_or_ack() {
        use crate::client::{
            relay_pairing_ack, relay_pairing_get, relay_pairing_poll, relay_pairing_put,
            ClientConfig, RelayPairingPollResult, RelayPairingPutRequest,
        };
        let bound = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", bound.local_addr());
        let relay_task = tokio::spawn(async move {
            let _ = bound.run().await;
        });

        let cfg = ClientConfig {
            allow_insecure_loopback: true,
        };
        let mailbox_id = "ab".repeat(32);
        let owner_secret = "cd".repeat(32);
        let owner_hash: String = Sha256::digest(owner_secret.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        relay_pairing_put(
            &url,
            &RelayPairingPutRequest {
                mailbox_id: mailbox_id.clone(),
                owner_hash,
                salt: "salt-poll-test".into(),
                nonce: "nonce-poll-test".into(),
                ciphertext: "ciphertext-poll-test".into(),
                ttl_seconds: 300,
            },
            cfg,
        )
        .await
        .unwrap();

        // Issue 35 consecutive pair_poll calls from the same IP (exceeds the 30/min mutating limit).
        for _ in 0..35 {
            let status = relay_pairing_poll(&url, &mailbox_id, &owner_secret, cfg)
                .await
                .unwrap();
            assert!(matches!(status, RelayPairingPollResult::Waiting { .. }));
        }

        // Same-IP responder pair_get and pair_ack must still succeed without hitting PAIRING_RATE_LIMITED.
        let offer = relay_pairing_get(&url, &mailbox_id, cfg).await.unwrap();
        assert_eq!(offer.ciphertext, "ciphertext-poll-test");

        relay_pairing_ack(&url, &mailbox_id, "ack-nonce", "ack-ciphertext", cfg)
            .await
            .unwrap();

        let final_poll = relay_pairing_poll(&url, &mailbox_id, &owner_secret, cfg)
            .await
            .unwrap();
        assert!(matches!(
            final_poll,
            RelayPairingPollResult::AckReady { .. }
        ));

        relay_task.abort();
    }
}

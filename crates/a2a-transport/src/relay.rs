use crate::client::{
    decode_routed_frame, relay_register_message, RegisterMessage, RegisterProofMessage,
    RegisteredMessage, RelayChallengeMessage,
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
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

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

struct RelayState {
    orgs: Mutex<HashMap<String, RegisteredOrg>>,
    next_id: AtomicU64,
    trusted_org_keys: HashMap<String, String>,
    pinned_org_keys: Mutex<HashMap<String, VerifyingKey>>,
    pin_write: Mutex<()>,
    pin_path: Option<PathBuf>,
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
        });
        loop {
            let (stream, _) = self.listener.accept().await?;
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_connection(stream, state).await;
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

async fn handle_connection(stream: TcpStream, state: Arc<RelayState>) -> io::Result<()> {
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
            let register = match serde_json::from_str::<RegisterMessage>(&text) {
                Ok(parsed) if parsed.kind == "register" && !parsed.org_id.trim().is_empty() => {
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
}

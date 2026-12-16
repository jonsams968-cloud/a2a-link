use crate::client::{RegisterMessage, RegisteredMessage};
use crate::codec::MAX_ENVELOPE_BYTES;
use a2a_protocol::{parse_strict_ijson, Envelope, ErrorCode};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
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

#[derive(Default)]
struct RelayState {
    orgs: Mutex<HashMap<String, RegisteredOrg>>,
    next_id: AtomicU64,
}

/// A bound TCP/WebSocket blind relay server that routes encrypted envelopes
/// solely by inspecting `recipient.org_id`.
pub struct BoundRelay {
    listener: TcpListener,
    local_addr: SocketAddr,
}

impl BoundRelay {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) -> io::Result<()> {
        let state = Arc::new(RelayState::default());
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
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    Ok(BoundRelay {
        listener,
        local_addr,
    })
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
        Message::Binary(wire) => forward_caller_envelope(socket, state, wire.to_vec()).await,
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

async fn forward_caller_envelope(
    mut socket: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<RelayState>,
    wire: Vec<u8>,
) -> io::Result<()> {
    let packet = match BlindRelay.route(&wire) {
        Ok(packet) => packet,
        Err(code) => {
            let err = json!({
                "error": format!("{code:?}"),
                "message": "blind relay rejected invalid envelope"
            })
            .to_string();
            let _ = socket.send(Message::Text(err.into())).await;
            let _ = socket.close(None).await;
            return Ok(());
        }
    };

    let target_tx = {
        let orgs = state.orgs.lock().expect("relay org map lock");
        orgs.get(&packet.destination_org_id)
            .map(|registered| registered.tx.clone())
    };
    let Some(target_tx) = target_tx else {
        let err = json!({
            "error": "ORG_UNREACHABLE",
            "message": format!("no outbound provider connected for org `{}`", packet.destination_org_id)
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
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
        let err = json!({
            "error": "ORG_UNREACHABLE",
            "message": format!("provider channel closed for org `{}`", packet.destination_org_id)
        })
        .to_string();
        let _ = socket.send(Message::Text(err.into())).await;
        let _ = socket.close(None).await;
        return Ok(());
    }

    match reply_rx.await {
        Ok(Ok(response_wire)) => {
            socket
                .send(Message::Binary(response_wire.into()))
                .await
                .map_err(io::Error::other)?;
        }
        Ok(Err(message)) => {
            let err = json!({ "error": "RELAY_FORWARD_FAILED", "message": message }).to_string();
            let _ = socket.send(Message::Text(err.into())).await;
        }
        Err(_) => {
            let err = json!({
                "error": "RELAY_FORWARD_FAILED",
                "message": "provider dropped response"
            })
            .to_string();
            let _ = socket.send(Message::Text(err.into())).await;
        }
    }
    let _ = socket.close(None).await;
    Ok(())
}

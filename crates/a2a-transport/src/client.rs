use crate::outbox::EncryptedOutbox;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

#[derive(Debug, Clone, Copy, Default)]
pub struct ClientConfig {
    pub allow_insecure_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct WireReceipt {
    message_id: String,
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

/// Connect outbound to a blind relay, register `org_id`, and serve forwarded
/// encrypted envelope frames until `max_requests` are processed or the socket
/// closes.
pub async fn serve_outbound_relay<R, F, Fut>(
    url: &str,
    org_id: &str,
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
    if org_id.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "org_id must not be empty",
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
    let ack = socket
        .next()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "relay closed before ack"))?
        .map_err(io::Error::other)?;
    match ack {
        Message::Text(text) => {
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
        Some(url::Host::Domain(domain)) => domain == "localhost",
        Some(url::Host::Ipv4(address)) => IpAddr::V4(address).is_loopback(),
        Some(url::Host::Ipv6(address)) => IpAddr::V6(address).is_loopback(),
        None => false,
    }
}

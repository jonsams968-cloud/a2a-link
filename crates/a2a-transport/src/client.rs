use crate::outbox::EncryptedOutbox;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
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

fn validate_gateway_url(value: &str, config: ClientConfig) -> io::Result<()> {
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

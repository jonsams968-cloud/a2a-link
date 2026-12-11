use crate::outbox::EncryptedOutbox;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::io;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct WireReceipt {
    message_id: String,
}

pub async fn send_envelope(url: &str, wire: Vec<u8>) -> io::Result<Vec<u8>> {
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
    let pending = outbox
        .pending()
        .map_err(|error| io::Error::other(format!("outbox decryption failed: {error:?}")))?;
    let mut delivered = 0;
    for wire in pending {
        let response = send_envelope(url, wire).await?;
        let receipt: WireReceipt = serde_json::from_slice(&response).map_err(io::Error::other)?;
        outbox.acknowledge(&receipt.message_id);
        delivered += 1;
    }
    Ok(delivered)
}

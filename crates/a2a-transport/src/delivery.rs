use crate::codec::{decode_envelope, open_envelope};
use a2a_protocol::ErrorCode;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    pub message_id: String,
    pub result: String,
    pub cached: bool,
}

#[derive(Debug, Clone)]
struct CachedDelivery {
    message_id: String,
    wire: Vec<u8>,
    receipt: DeliveryReceipt,
}

#[derive(Debug, Default)]
pub struct DeliveryCache {
    deliveries: BTreeMap<(String, String), CachedDelivery>,
    nonces: BTreeMap<(String, String), String>,
}

impl DeliveryCache {
    pub fn deliver<F>(
        &mut self,
        wire: &[u8],
        verifying_key: &VerifyingKey,
        recipient_private_key: &[u8],
        now: &str,
        handle: F,
    ) -> Result<DeliveryReceipt, ErrorCode>
    where
        F: FnOnce(Vec<u8>) -> String,
    {
        let envelope = decode_envelope(wire, verifying_key, now)?;
        let plaintext = open_envelope(&envelope, recipient_private_key)?;
        let delivery_key = (
            envelope.sender.instance_id.clone(),
            envelope.idempotency_key.clone(),
        );
        let nonce_key = (envelope.sender.instance_id.clone(), envelope.nonce.clone());
        if self
            .nonces
            .get(&nonce_key)
            .is_some_and(|message_id| message_id != &envelope.message_id)
        {
            return Err(ErrorCode::EnvReplayDetected);
        }
        if let Some(cached) = self.deliveries.get(&delivery_key) {
            if cached.message_id == envelope.message_id && cached.wire == wire {
                let mut receipt = cached.receipt.clone();
                receipt.cached = true;
                return Ok(receipt);
            }
            return Err(ErrorCode::EnvIdempotencyConflict);
        }

        let receipt = DeliveryReceipt {
            message_id: envelope.message_id.clone(),
            result: handle(plaintext),
            cached: false,
        };
        self.nonces.insert(nonce_key, envelope.message_id.clone());
        self.deliveries.insert(
            delivery_key,
            CachedDelivery {
                message_id: envelope.message_id,
                wire: wire.to_vec(),
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }
}

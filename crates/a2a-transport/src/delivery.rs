use crate::codec::{decode_envelope, open_envelope};
use a2a_protocol::ErrorCode;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

const DEFAULT_TTL_SECONDS: i64 = 3600;
const DEFAULT_MAX_ENTRIES: usize = 10_000;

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
    inserted_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
struct SeenNonce {
    message_id: String,
    inserted_at: OffsetDateTime,
}

#[derive(Debug)]
pub struct DeliveryCache {
    deliveries: BTreeMap<(String, String), CachedDelivery>,
    nonces: BTreeMap<(String, String), SeenNonce>,
    ttl: Duration,
    max_entries: usize,
}

impl Default for DeliveryCache {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS)
    }
}

impl DeliveryCache {
    pub fn with_limits(max_entries: usize, ttl_seconds: i64) -> Self {
        Self {
            deliveries: BTreeMap::new(),
            nonces: BTreeMap::new(),
            ttl: Duration::seconds(ttl_seconds.max(0)),
            max_entries: max_entries.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.deliveries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.deliveries.is_empty()
    }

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
        self.try_deliver(
            wire,
            verifying_key,
            recipient_private_key,
            now,
            |plaintext| Ok(handle(plaintext)),
        )
    }

    pub fn try_deliver<F>(
        &mut self,
        wire: &[u8],
        verifying_key: &VerifyingKey,
        recipient_private_key: &[u8],
        now: &str,
        handle: F,
    ) -> Result<DeliveryReceipt, ErrorCode>
    where
        F: FnOnce(Vec<u8>) -> Result<String, ErrorCode>,
    {
        let current_time =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        self.evict_expired(current_time);
        let verified = decode_envelope(wire, verifying_key, now)?;
        let plaintext = open_envelope(&verified, recipient_private_key)?;
        let envelope = verified.into_inner();
        let delivery_key = (
            envelope.sender.instance_id.clone(),
            envelope.idempotency_key.clone(),
        );
        let nonce_key = (envelope.sender.instance_id.clone(), envelope.nonce.clone());
        if self
            .nonces
            .get(&nonce_key)
            .is_some_and(|seen| seen.message_id != envelope.message_id)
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
            result: handle(plaintext)?,
            cached: false,
        };
        self.nonces.insert(
            nonce_key,
            SeenNonce {
                message_id: envelope.message_id.clone(),
                inserted_at: current_time,
            },
        );
        self.deliveries.insert(
            delivery_key,
            CachedDelivery {
                message_id: envelope.message_id,
                wire: wire.to_vec(),
                receipt: receipt.clone(),
                inserted_at: current_time,
            },
        );
        self.enforce_capacity();
        Ok(receipt)
    }

    fn evict_expired(&mut self, now: OffsetDateTime) {
        self.deliveries
            .retain(|_, cached| now - cached.inserted_at < self.ttl);
        self.nonces
            .retain(|_, seen| now - seen.inserted_at < self.ttl);
    }

    fn enforce_capacity(&mut self) {
        while self.deliveries.len() > self.max_entries {
            let oldest = self
                .deliveries
                .iter()
                .min_by_key(|(_, cached)| cached.inserted_at)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.deliveries.remove(&oldest);
            }
        }
        while self.nonces.len() > self.max_entries {
            let oldest = self
                .nonces
                .iter()
                .min_by_key(|(_, seen)| seen.inserted_at)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.nonces.remove(&oldest);
            }
        }
    }
}

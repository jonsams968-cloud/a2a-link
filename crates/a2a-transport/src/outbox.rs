use crate::codec::encode_envelope;
use a2a_crypto::{hpke_generate_keypair, hpke_open, hpke_seal, HpkeKeyPair};
use a2a_protocol::{Envelope, ErrorCode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredEnvelope {
    pub message_id: String,
    pub encapsulated_key: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnvelope {
    pub message_id: String,
    pub wire: Vec<u8>,
}

pub struct EncryptedOutbox {
    keys: HpkeKeyPair,
    entries: Vec<StoredEnvelope>,
}

impl Default for EncryptedOutbox {
    fn default() -> Self {
        Self::new()
    }
}

impl EncryptedOutbox {
    pub fn new() -> Self {
        Self {
            keys: hpke_generate_keypair(),
            entries: Vec::new(),
        }
    }

    pub fn enqueue(&mut self, envelope: &Envelope) -> Result<(), ErrorCode> {
        if self
            .entries
            .iter()
            .any(|entry| entry.message_id == envelope.message_id)
        {
            return Ok(());
        }
        let bytes = encode_envelope(envelope)?;
        let sealed = hpke_seal(
            &self.keys.public_key,
            envelope.message_id.as_bytes(),
            &bytes,
        )
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        self.entries.push(StoredEnvelope {
            message_id: envelope.message_id.clone(),
            encapsulated_key: URL_SAFE_NO_PAD.encode(sealed.encapsulated_key),
            ciphertext: URL_SAFE_NO_PAD.encode(sealed.ciphertext),
        });
        Ok(())
    }

    pub fn pending(&self) -> Result<Vec<PendingEnvelope>, ErrorCode> {
        self.entries
            .iter()
            .map(|entry| {
                let encapsulated_key = URL_SAFE_NO_PAD
                    .decode(&entry.encapsulated_key)
                    .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
                let ciphertext = URL_SAFE_NO_PAD
                    .decode(&entry.ciphertext)
                    .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
                let wire = hpke_open(
                    &self.keys.private_key,
                    &encapsulated_key,
                    entry.message_id.as_bytes(),
                    &ciphertext,
                )
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
                Ok(PendingEnvelope {
                    message_id: entry.message_id.clone(),
                    wire,
                })
            })
            .collect()
    }

    pub fn acknowledge(&mut self, message_id: &str) {
        self.entries.retain(|entry| entry.message_id != message_id);
    }

    pub fn stored(&self) -> &[StoredEnvelope] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

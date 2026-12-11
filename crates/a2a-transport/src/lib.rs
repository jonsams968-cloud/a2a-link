#![forbid(unsafe_code)]

mod client;
mod codec;
mod delivery;
mod outbox;
mod relay;

pub use a2a_crypto::HPKE_INFO;
pub use client::{flush_outbox, send_envelope};
pub use codec::{
    decode_envelope, encode_envelope, open_envelope, seal_and_sign_envelope, HPKE_SUITE,
    MAX_ENVELOPE_BYTES,
};
pub use delivery::{DeliveryCache, DeliveryReceipt};
pub use outbox::{EncryptedOutbox, StoredEnvelope};
pub use relay::{BlindRelay, RelayPacket};

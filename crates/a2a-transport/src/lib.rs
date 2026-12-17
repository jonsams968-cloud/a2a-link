#![forbid(unsafe_code)]

mod client;
mod codec;
mod delivery;
mod outbox;
mod relay;

pub use a2a_crypto::HPKE_INFO;
pub use client::{
    flush_outbox, flush_outbox_with_config, relay_register_message, send_envelope,
    send_envelope_with_config, serve_outbound_relay, validate_gateway_url, ClientConfig,
    RelayRegistration, RELAY_REGISTER_DOMAIN,
};
pub use codec::{
    decode_envelope, encode_envelope, open_envelope, parse_envelope, seal_and_sign_envelope,
    verify_envelope, VerifiedEnvelope, HPKE_SUITE, MAX_ENVELOPE_BYTES,
};
pub use delivery::{DeliveryCache, DeliveryReceipt};
pub use outbox::{EncryptedOutbox, PendingEnvelope, StoredEnvelope};
pub use relay::{
    bind_blind_relay, bind_blind_relay_with_pins, bind_blind_relay_with_trust, BlindRelay,
    BoundRelay, RelayPacket,
};

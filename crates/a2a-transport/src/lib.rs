#![forbid(unsafe_code)]

mod client;
mod codec;
mod delivery;
mod outbox;
mod relay;
mod session;

pub use a2a_crypto::HPKE_INFO;
pub use client::{
    decode_routed_frame, encode_routed_frame, flush_outbox, flush_outbox_with_config,
    relay_register_message, send_envelope, send_envelope_with_config, serve_outbound_relay,
    serve_outbound_relay_with_heartbeat, validate_gateway_url, ClientConfig, ConnectionPool,
    RelayRegistration, DEFAULT_RELAY_HEARTBEAT_INTERVAL, MAX_ROUTE_ORG_ID_BYTES,
    RELAY_REGISTER_DOMAIN, ROUTE_HEADER_MAGIC,
};
pub use codec::{
    decode_envelope, encode_envelope, open_envelope, parse_envelope, seal_and_sign_envelope,
    verify_envelope, VerifiedEnvelope, HPKE_SUITE, MAX_ENVELOPE_BYTES,
};
pub use delivery::{
    DeliveryCache, DeliveryInflightGuard, DeliveryLookup, DeliveryReceipt, DeliveryTicket,
};
pub use outbox::{EncryptedOutbox, PendingEnvelope, StoredEnvelope};
pub use relay::{
    bind_blind_relay, bind_blind_relay_with_pins, bind_blind_relay_with_trust, BlindRelay,
    BoundRelay, RelayPacket,
};
pub use session::{
    SessionCipher, SessionHello, SessionInitiator, SessionResponder, SESSION_EXTENSION_NAMESPACE,
};

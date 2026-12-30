#![forbid(unsafe_code)]

mod client;
mod codec;
mod delivery;
mod outbox;
mod relay;
mod session;
mod transport;

pub use a2a_crypto::HPKE_INFO;
pub use client::{
    decode_routed_frame, encode_routed_frame, flush_outbox, flush_outbox_with_config,
    is_external_https_url, is_loopback_url, query_relay_peer_presence, relay_pairing_ack,
    relay_pairing_delete, relay_pairing_get, relay_pairing_poll, relay_pairing_put,
    relay_presence_message, relay_register_message, send_envelope, send_envelope_with_config,
    send_envelope_with_timeout, serve_outbound_relay, serve_outbound_relay_with_heartbeat,
    serve_outbound_relay_with_shutdown, validate_gateway_url, ClientConfig, ConnectionPool,
    RelayPairingOfferBox, RelayPairingPollResult, RelayPairingPutRequest, RelayPairingStored,
    RelayRegistration, DEFAULT_POOL_IDLE_TTL, DEFAULT_RELAY_HEARTBEAT_INTERVAL,
    DEFAULT_WS_CONNECT_TIMEOUT, DEFAULT_WS_HANDSHAKE_TIMEOUT, DEFAULT_WS_IO_TIMEOUT,
    MAX_ROUTE_ORG_ID_BYTES, RELAY_PRESENCE_DOMAIN, RELAY_REGISTER_DOMAIN, ROUTE_HEADER_MAGIC,
};
pub use codec::{
    decode_envelope, encode_envelope, open_envelope, parse_envelope, seal_and_sign_envelope,
    verify_envelope, verify_session_envelope, VerifiedEnvelope, HPKE_SUITE, MAX_ENVELOPE_BYTES,
};
pub use delivery::{
    DeliveryCache, DeliveryInflightGuard, DeliveryLookup, DeliveryReceipt, DeliveryTicket,
};
pub use outbox::{EncryptedOutbox, PendingEnvelope, StoredEnvelope};
pub use relay::{
    bind_blind_relay, bind_blind_relay_with_pins, bind_blind_relay_with_trust, BlindRelay,
    BoundRelay, RelayPacket, MAX_PAIRING_MAILBOX_CIPHERTEXT_BYTES, MAX_PAIRING_MAILBOX_ENTRIES,
    MAX_PAIRING_MAILBOX_GETS, MAX_PAIRING_MAILBOX_TTL_SECS, MAX_PRESENCE_QUERY_ORGS,
    MIN_PAIRING_MAILBOX_TTL_SECS,
};
pub use session::{
    decode_session_error, decode_session_handshake_request, decode_session_handshake_response,
    decode_session_record, encode_session_error, encode_session_handshake_request,
    encode_session_handshake_response, encode_session_record, session_record_aad, SessionCipher,
    SessionHandshakeResponse, SessionHello, SessionId, SessionInitiator, SessionResponder,
    SESSION_CONFIRM_AAD, SESSION_ERROR_MAGIC, SESSION_EXTENSION_NAMESPACE, SESSION_HANDSHAKE_MAGIC,
    SESSION_ID_LEN, SESSION_RECORD_MAGIC,
};
pub use transport::{
    flush_outbox_with_client, OutboundRelayTransport, PooledRelayClient, ProviderReadyCallback,
    ProviderRequestHandler, ProviderTransport, RelayClient, SessionPeer, SessionRelayClient,
    SinglePacketRelayClient,
};

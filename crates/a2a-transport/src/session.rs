//! Extension-layer connection session encryption.
//!
//! This is an *additive extension namespace* that lives alongside the frozen
//! v0.2.1 single-packet HPKE path. It never changes the envelope format and is
//! only used when both peers opt in.
//!
//! Handshake: ephemeral X25519 -> HKDF-SHA256 (bound to both handshake public
//! keys) -> one send key and one receive key.
//! Record layer: ChaCha20-Poly1305 with a 12-byte nonce made from a monotonic
//! 64-bit counter (4 zero bytes || counter big-endian) and a sliding 64-entry
//! replay window per direction.

use a2a_crypto::{
    aead_open, aead_seal, hkdf_sha256, x25519_decap, x25519_generate_keypair, X25519KeyPair,
};
use a2a_protocol::ErrorCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

pub const SESSION_EXTENSION_NAMESPACE: &str = "a2a-session-aead-v1";
const HKDF_SALT: &[u8] = b"a2a-session-aead-v1/salt";
const HKDF_INFO_PREFIX: &[u8] = b"a2a-session-aead-v1/keys";
const RECORD_PREFIX_BYTES: usize = 8;
const REPLAY_WINDOW: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHello {
    pub namespace: String,
    pub public_key: String,
}

impl SessionHello {
    fn new(public_key: &[u8; 32]) -> Self {
        Self {
            namespace: SESSION_EXTENSION_NAMESPACE.into(),
            public_key: URL_SAFE_NO_PAD.encode(public_key),
        }
    }

    pub fn parse(text: &str) -> Result<([u8; 32], Self), ErrorCode> {
        let hello: SessionHello =
            serde_json::from_str(text).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        if hello.namespace != SESSION_EXTENSION_NAMESPACE {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(&hello.public_key)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let public_key: [u8; 32] = bytes.try_into().map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        Ok((public_key, hello))
    }
}

pub struct SessionInitiator {
    keys: X25519KeyPair,
}

impl Default for SessionInitiator {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionInitiator {
    pub fn new() -> Self {
        Self {
            keys: x25519_generate_keypair(),
        }
    }

    pub fn hello(&self) -> SessionHello {
        SessionHello::new(&self.keys.public_key)
    }

    pub fn establish(self, responder_public_key: &[u8; 32]) -> Result<SessionCipher, ErrorCode> {
        let shared = x25519_decap(&self.keys.private_key, responder_public_key);
        let (initiator_to_responder, responder_to_initiator) =
            derive_keys(&shared, &self.keys.public_key, responder_public_key)?;
        Ok(SessionCipher::new(
            initiator_to_responder,
            responder_to_initiator,
        ))
    }
}

pub struct SessionResponder {
    keys: X25519KeyPair,
}

impl Default for SessionResponder {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionResponder {
    pub fn new() -> Self {
        Self {
            keys: x25519_generate_keypair(),
        }
    }

    pub fn hello(&self) -> SessionHello {
        SessionHello::new(&self.keys.public_key)
    }

    pub fn accept(&self, initiator_public_key: &[u8; 32]) -> Result<SessionCipher, ErrorCode> {
        let shared = x25519_decap(&self.keys.private_key, initiator_public_key);
        let (initiator_to_responder, responder_to_initiator) =
            derive_keys(&shared, initiator_public_key, &self.keys.public_key)?;
        Ok(SessionCipher::new(
            responder_to_initiator,
            initiator_to_responder,
        ))
    }
}

fn derive_keys(
    shared: &[u8; 32],
    initiator_public_key: &[u8; 32],
    responder_public_key: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), ErrorCode> {
    let mut info = Vec::with_capacity(HKDF_INFO_PREFIX.len() + 64);
    info.extend_from_slice(HKDF_INFO_PREFIX);
    info.extend_from_slice(initiator_public_key);
    info.extend_from_slice(responder_public_key);
    let material =
        hkdf_sha256(HKDF_SALT, shared, &info, 64).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    i2r.copy_from_slice(&material[..32]);
    r2i.copy_from_slice(&material[32..]);
    Ok((i2r, r2i))
}

fn nonce_for(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

#[derive(Debug, Default)]
struct ReplayWindow {
    highest: Option<u64>,
    bitmap: u128,
}

impl ReplayWindow {
    fn accept(&mut self, counter: u64) -> bool {
        match self.highest {
            None => {
                self.highest = Some(counter);
                self.bitmap = 1;
                true
            }
            Some(highest) if counter > highest => {
                let shift = counter - highest;
                self.bitmap = if shift >= REPLAY_WINDOW {
                    0
                } else {
                    self.bitmap << shift
                };
                self.bitmap |= 1;
                self.highest = Some(counter);
                true
            }
            Some(highest) => {
                let distance = highest - counter;
                if distance >= REPLAY_WINDOW {
                    return false;
                }
                let mask = 1u128 << distance;
                if self.bitmap & mask != 0 {
                    return false;
                }
                self.bitmap |= mask;
                true
            }
        }
    }
}

/// Bidirectional record cipher for one established connection session.
pub struct SessionCipher {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    replay: ReplayWindow,
}

impl SessionCipher {
    fn new(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            send_key,
            recv_key,
            send_counter: 0,
            replay: ReplayWindow::default(),
        }
    }

    /// Seal one record, returning `counter(8 BE) || ciphertext`.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let counter = self.send_counter;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(ErrorCode::EnvPayloadInvalid)?;
        let ciphertext = aead_seal(&self.send_key, &nonce_for(counter), aad, plaintext)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let mut frame = Vec::with_capacity(RECORD_PREFIX_BYTES + ciphertext.len());
        frame.extend_from_slice(&counter.to_be_bytes());
        frame.extend_from_slice(&ciphertext);
        Ok(frame)
    }

    /// Open one `counter(8 BE) || ciphertext` record, enforcing the sliding
    /// replay window before decryption.
    pub fn open(&mut self, aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        if frame.len() < RECORD_PREFIX_BYTES {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&frame[..RECORD_PREFIX_BYTES]);
        let counter = u64::from_be_bytes(counter_bytes);
        if !self.replay.accept(counter) {
            return Err(ErrorCode::EnvReplayDetected);
        }
        aead_open(
            &self.recv_key,
            &nonce_for(counter),
            aad,
            &frame[RECORD_PREFIX_BYTES..],
        )
        .map_err(|_| ErrorCode::EnvPayloadInvalid)
    }

    pub fn next_send_counter(&self) -> u64 {
        self.send_counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SessionCipher, SessionCipher) {
        let responder = SessionResponder::new();
        let initiator = SessionInitiator::new();
        let responder_public = {
            let (public, _) =
                SessionHello::parse(&serde_json::to_string(&responder.hello()).unwrap()).unwrap();
            public
        };
        let initiator_public = {
            let (public, _) =
                SessionHello::parse(&serde_json::to_string(&initiator.hello()).unwrap()).unwrap();
            public
        };
        let initiator_cipher = initiator.establish(&responder_public).unwrap();
        let responder_cipher = responder.accept(&initiator_public).unwrap();
        (initiator_cipher, responder_cipher)
    }

    #[test]
    fn handshake_round_trips_both_directions() {
        let (mut initiator, mut responder) = pair();
        let frame = initiator.seal(b"aad", b"hello responder").unwrap();
        assert_eq!(responder.open(b"aad", &frame).unwrap(), b"hello responder");
        let frame = responder.seal(b"aad2", b"hello initiator").unwrap();
        assert_eq!(initiator.open(b"aad2", &frame).unwrap(), b"hello initiator");
    }

    #[test]
    fn rejects_replayed_frames() {
        let (mut initiator, mut responder) = pair();
        let frame = initiator.seal(b"", b"once").unwrap();
        responder.open(b"", &frame).unwrap();
        assert_eq!(
            responder.open(b"", &frame).unwrap_err(),
            ErrorCode::EnvReplayDetected
        );
    }

    #[test]
    fn accepts_out_of_order_within_window_and_rejects_stale() {
        let (mut initiator, mut responder) = pair();
        let frames: Vec<Vec<u8>> = (0..6)
            .map(|i| initiator.seal(b"", format!("m{i}").as_bytes()).unwrap())
            .collect();
        assert_eq!(responder.open(b"", &frames[0]).unwrap(), b"m0");
        assert_eq!(responder.open(b"", &frames[4]).unwrap(), b"m4");
        assert_eq!(responder.open(b"", &frames[2]).unwrap(), b"m2");
        assert_eq!(
            responder.open(b"", &frames[0]).unwrap_err(),
            ErrorCode::EnvReplayDetected
        );
        let fresh = initiator.seal(b"", b"m6").unwrap();
        responder.open(b"", &fresh).unwrap();
        let frames: Vec<Vec<u8>> = (0..100)
            .map(|i| initiator.seal(b"", format!("n{i}").as_bytes()).unwrap())
            .collect();
        responder.open(b"", &frames[80]).unwrap();
        assert_eq!(
            responder.open(b"", &frames[1]).unwrap_err(),
            ErrorCode::EnvReplayDetected
        );
    }

    #[test]
    fn rejects_tampered_ciphertext_and_aad() {
        let (mut initiator, mut responder) = pair();
        let mut frame = initiator.seal(b"aad", b"secret").unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0xff;
        assert_eq!(
            responder.open(b"aad", &frame).unwrap_err(),
            ErrorCode::EnvPayloadInvalid
        );

        let frame = initiator.seal(b"aad", b"secret").unwrap();
        assert_eq!(
            responder.open(b"other-aad", &frame).unwrap_err(),
            ErrorCode::EnvPayloadInvalid
        );
    }

    #[test]
    fn rejects_wrong_extension_namespace() {
        let hello = r#"{"namespace":"other","public_key":"AAAA"}"#;
        assert_eq!(
            SessionHello::parse(hello).unwrap_err(),
            ErrorCode::EnvPayloadInvalid
        );
    }
}

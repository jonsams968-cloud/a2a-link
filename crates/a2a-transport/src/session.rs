//! Extension-layer connection session encryption.
//!
//! This is an *additive extension namespace* that lives alongside the frozen
//! v0.2.1 single-packet HPKE path. It never changes the envelope format and is
//! only used when both peers opt in.
//!
//! Handshake: mutually authenticated ephemeral X25519. Each endpoint signs a
//! domain-separated transcript (namespace, role, pinned identity, ephemeral
//! public key, and for the responder the initiator's ephemeral key) with its
//! pinned Ed25519 identity key. Both static identities and both ephemeral
//! public keys are bound into HKDF-SHA256, yielding one send key and one
//! receive key per direction.
//! Record layer: ChaCha20-Poly1305 with a 12-byte nonce made from a monotonic
//! 64-bit counter (4 zero bytes || counter big-endian) and a sliding 64-entry
//! replay window per direction. The window only advances after successful
//! AEAD authentication.

use a2a_crypto::{
    aead_open, aead_seal, hkdf_sha256, x25519_decap, x25519_generate_keypair, X25519KeyPair,
};
use a2a_protocol::ErrorCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SESSION_EXTENSION_NAMESPACE: &str = "a2a-session-aead-v1";
const HANDSHAKE_DOMAIN: &[u8] = b"a2a-session-aead-v1/handshake\0";
const HKDF_SALT: &[u8] = b"a2a-session-aead-v1/salt";
const HKDF_INFO_PREFIX: &[u8] = b"a2a-session-aead-v1/keys";
const ROLE_INITIATOR: &str = "initiator";
const ROLE_RESPONDER: &str = "responder";
const RECORD_PREFIX_BYTES: usize = 8;
const REPLAY_WINDOW: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHello {
    pub namespace: String,
    pub role: String,
    pub identity: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_public_key: Option<String>,
    pub signature: String,
}

impl SessionHello {
    fn signed(
        role: &str,
        identity: &str,
        signing_key: &SigningKey,
        own_public_key: &[u8; 32],
        initiator_public_key: Option<&[u8; 32]>,
    ) -> Result<Self, ErrorCode> {
        let transcript = handshake_transcript(
            role,
            identity,
            own_public_key,
            if role == ROLE_RESPONDER {
                initiator_public_key
            } else {
                None
            },
        )?;
        let signature: Signature = signing_key.sign(&transcript);
        Ok(Self {
            namespace: SESSION_EXTENSION_NAMESPACE.into(),
            role: role.into(),
            identity: identity.into(),
            public_key: URL_SAFE_NO_PAD.encode(own_public_key),
            initiator_public_key: if role == ROLE_RESPONDER {
                initiator_public_key.map(|key| URL_SAFE_NO_PAD.encode(key))
            } else {
                None
            },
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    pub fn to_text(&self) -> Result<String, ErrorCode> {
        serde_json::to_string(self).map_err(|_| ErrorCode::EnvPayloadInvalid)
    }

    pub fn parse(text: &str) -> Result<([u8; 32], Self), ErrorCode> {
        let hello: SessionHello =
            serde_json::from_str(text).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        if hello.namespace != SESSION_EXTENSION_NAMESPACE {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        if hello.identity.is_empty() {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        let public_key = decode_public_key(&hello.public_key)?;
        if let Some(encoded) = &hello.initiator_public_key {
            decode_public_key(encoded)?;
        }
        Ok((public_key, hello))
    }
}

fn decode_public_key(encoded: &str) -> Result<[u8; 32], ErrorCode> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    bytes.try_into().map_err(|_| ErrorCode::EnvPayloadInvalid)
}

fn decode_signature(encoded: &str) -> Result<Signature, ErrorCode> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
    let signature_bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
    Ok(Signature::from_bytes(&signature_bytes))
}

fn push_length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn handshake_transcript(
    role: &str,
    identity: &str,
    own_public_key: &[u8; 32],
    initiator_public_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>, ErrorCode> {
    let mut transcript = Vec::with_capacity(HANDSHAKE_DOMAIN.len() + 16 + identity.len() + 64 + 32);
    transcript.extend_from_slice(HANDSHAKE_DOMAIN);
    push_length_prefixed(&mut transcript, SESSION_EXTENSION_NAMESPACE.as_bytes());
    push_length_prefixed(&mut transcript, role.as_bytes());
    push_length_prefixed(&mut transcript, identity.as_bytes());
    transcript.extend_from_slice(own_public_key);
    if let Some(initiator_public_key) = initiator_public_key {
        transcript.extend_from_slice(initiator_public_key);
    }
    Ok(transcript)
}

fn verify_hello(
    hello: &SessionHello,
    expected_role: &str,
    expected_identity: &str,
    expected_signing_key: &VerifyingKey,
    expected_initiator_public_key: Option<&[u8; 32]>,
) -> Result<[u8; 32], ErrorCode> {
    let hello_text = hello.to_text()?;
    let (own_public_key, hello) = SessionHello::parse(&hello_text)?;
    if hello.role != expected_role || hello.identity != expected_identity {
        return Err(ErrorCode::EnvInvalidSignature);
    }
    let bound_initiator_key = match expected_role {
        ROLE_INITIATOR => {
            if hello.initiator_public_key.is_some() {
                return Err(ErrorCode::EnvInvalidSignature);
            }
            None
        }
        ROLE_RESPONDER => {
            let encoded = hello
                .initiator_public_key
                .as_deref()
                .ok_or(ErrorCode::EnvInvalidSignature)?;
            let bound_key = decode_public_key(encoded)?;
            let expected = expected_initiator_public_key.ok_or(ErrorCode::EnvInvalidSignature)?;
            if &bound_key != expected {
                return Err(ErrorCode::EnvInvalidSignature);
            }
            Some(bound_key)
        }
        _ => return Err(ErrorCode::EnvInvalidSignature),
    };
    let transcript = handshake_transcript(
        &hello.role,
        &hello.identity,
        &own_public_key,
        bound_initiator_key.as_ref(),
    )?;
    let signature = decode_signature(&hello.signature)?;
    expected_signing_key
        .verify_strict(&transcript, &signature)
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
    Ok(own_public_key)
}

pub struct SessionInitiator {
    keys: X25519KeyPair,
    identity: String,
}

impl SessionInitiator {
    pub fn new(identity: impl Into<String>) -> Self {
        Self {
            keys: x25519_generate_keypair(),
            identity: identity.into(),
        }
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn hello(&self, signing_key: &SigningKey) -> Result<SessionHello, ErrorCode> {
        SessionHello::signed(
            ROLE_INITIATOR,
            &self.identity,
            signing_key,
            &self.keys.public_key,
            None,
        )
    }

    pub fn establish(
        self,
        responder_hello: &SessionHello,
        expected_responder_key: &VerifyingKey,
        expected_responder_identity: &str,
    ) -> Result<SessionCipher, ErrorCode> {
        let responder_public_key = verify_hello(
            responder_hello,
            ROLE_RESPONDER,
            expected_responder_identity,
            expected_responder_key,
            Some(&self.keys.public_key),
        )?;
        let shared = Zeroizing::new(
            x25519_decap(&self.keys.private_key, &responder_public_key)
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?,
        );
        let (initiator_to_responder, responder_to_initiator) = derive_keys(
            &shared,
            &self.keys.public_key,
            &responder_public_key,
            &self.identity,
            expected_responder_identity,
        )?;
        Ok(SessionCipher::new(
            initiator_to_responder,
            responder_to_initiator,
        ))
    }
}

pub struct SessionResponder {
    keys: X25519KeyPair,
    identity: String,
}

impl SessionResponder {
    pub fn new(identity: impl Into<String>) -> Self {
        Self {
            keys: x25519_generate_keypair(),
            identity: identity.into(),
        }
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn accept(
        &self,
        signing_key: &SigningKey,
        initiator_hello: &SessionHello,
        expected_initiator_key: &VerifyingKey,
        expected_initiator_identity: &str,
    ) -> Result<(SessionHello, SessionCipher), ErrorCode> {
        let initiator_public_key = verify_hello(
            initiator_hello,
            ROLE_INITIATOR,
            expected_initiator_identity,
            expected_initiator_key,
            None,
        )?;
        let shared = Zeroizing::new(
            x25519_decap(&self.keys.private_key, &initiator_public_key)
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?,
        );
        let (initiator_to_responder, responder_to_initiator) = derive_keys(
            &shared,
            &initiator_public_key,
            &self.keys.public_key,
            expected_initiator_identity,
            &self.identity,
        )?;
        let responder_hello = SessionHello::signed(
            ROLE_RESPONDER,
            &self.identity,
            signing_key,
            &self.keys.public_key,
            Some(&initiator_public_key),
        )?;
        Ok((
            responder_hello,
            SessionCipher::new(responder_to_initiator, initiator_to_responder),
        ))
    }
}

fn derive_keys(
    shared: &[u8; 32],
    initiator_public_key: &[u8; 32],
    responder_public_key: &[u8; 32],
    initiator_identity: &str,
    responder_identity: &str,
) -> Result<([u8; 32], [u8; 32]), ErrorCode> {
    let mut info = Vec::with_capacity(
        HKDF_INFO_PREFIX.len() + 128 + initiator_identity.len() + responder_identity.len(),
    );
    info.extend_from_slice(HKDF_INFO_PREFIX);
    info.extend_from_slice(initiator_public_key);
    info.extend_from_slice(responder_public_key);
    push_length_prefixed(&mut info, initiator_identity.as_bytes());
    push_length_prefixed(&mut info, responder_identity.as_bytes());
    let material = Zeroizing::new(
        hkdf_sha256(HKDF_SALT, shared, &info, 64).map_err(|_| ErrorCode::EnvPayloadInvalid)?,
    );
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
    fn allows(&self, counter: u64) -> bool {
        match self.highest {
            None => true,
            Some(highest) if counter > highest => true,
            Some(highest) => {
                let distance = highest - counter;
                distance < REPLAY_WINDOW && (self.bitmap & (1u128 << distance)) == 0
            }
        }
    }

    fn record(&mut self, counter: u64) {
        match self.highest {
            None => {
                self.highest = Some(counter);
                self.bitmap = 1;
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
            }
            Some(highest) => {
                let distance = highest - counter;
                self.bitmap |= 1u128 << distance;
            }
        }
    }
}

/// Bidirectional record cipher for one established connection session.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionCipher {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    #[zeroize(skip)]
    send_counter: u64,
    #[zeroize(skip)]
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

    /// Open one `counter(8 BE) || ciphertext` record. The replay window is
    /// only checked before decryption and committed after AEAD succeeds, so a
    /// forged frame can never poison the window for genuine frames.
    pub fn open(&mut self, aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        if frame.len() < RECORD_PREFIX_BYTES {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&frame[..RECORD_PREFIX_BYTES]);
        let counter = u64::from_be_bytes(counter_bytes);
        if !self.replay.allows(counter) {
            return Err(ErrorCode::EnvReplayDetected);
        }
        let plaintext = aead_open(
            &self.recv_key,
            &nonce_for(counter),
            aad,
            &frame[RECORD_PREFIX_BYTES..],
        )
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        self.replay.record(counter);
        Ok(plaintext)
    }

    pub fn next_send_counter(&self) -> u64 {
        self.send_counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use a2a_crypto::ed25519_generate_keypair;

    const INITIATOR_ID: &str = "org-initiator";
    const RESPONDER_ID: &str = "org-responder";

    struct Pair {
        initiator: SessionCipher,
        responder: SessionCipher,
    }

    fn pair() -> Pair {
        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, re_ver) = ed25519_generate_keypair();
        let initiator = SessionInitiator::new(INITIATOR_ID);
        let responder = SessionResponder::new(RESPONDER_ID);
        let initiator_hello = initiator.hello(&in_sig).unwrap();
        let (responder_hello, responder_cipher) = responder
            .accept(&re_sig, &initiator_hello, &in_ver, INITIATOR_ID)
            .unwrap();
        let initiator_cipher = initiator
            .establish(&responder_hello, &re_ver, RESPONDER_ID)
            .unwrap();
        let _ = (initiator_hello, responder_hello);
        Pair {
            initiator: initiator_cipher,
            responder: responder_cipher,
        }
    }

    fn ciphers() -> (SessionCipher, SessionCipher) {
        let pair = pair();
        (pair.initiator, pair.responder)
    }

    #[test]
    fn handshake_round_trips_both_directions() {
        let (mut initiator, mut responder) = ciphers();
        let frame = initiator.seal(b"aad", b"hello responder").unwrap();
        assert_eq!(responder.open(b"aad", &frame).unwrap(), b"hello responder");
        let frame = responder.seal(b"aad2", b"hello initiator").unwrap();
        assert_eq!(initiator.open(b"aad2", &frame).unwrap(), b"hello initiator");
    }

    #[test]
    fn rejects_forged_signature_and_wrong_pinned_keys() {
        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (other_sig, other_ver) = ed25519_generate_keypair();
        let (_, re_ver) = ed25519_generate_keypair();
        let initiator = SessionInitiator::new(INITIATOR_ID);
        let responder = SessionResponder::new(RESPONDER_ID);
        let initiator_hello = initiator.hello(&in_sig).unwrap();

        let mut forged = initiator_hello.clone();
        forged.signature = URL_SAFE_NO_PAD.encode(other_sig.sign(b"forged").to_bytes());
        assert_eq!(
            responder
                .accept(&other_sig, &forged, &other_ver, INITIATOR_ID)
                .err(),
            Some(ErrorCode::EnvInvalidSignature)
        );
        assert_eq!(
            responder
                .accept(&in_sig, &initiator_hello, &other_ver, INITIATOR_ID)
                .err(),
            Some(ErrorCode::EnvInvalidSignature)
        );
        assert_eq!(
            responder
                .accept(&in_sig, &initiator_hello, &in_ver, "org-other")
                .err(),
            Some(ErrorCode::EnvInvalidSignature)
        );

        let (responder_hello, _) = responder
            .accept(&other_sig, &initiator_hello, &in_ver, INITIATOR_ID)
            .unwrap();
        assert_eq!(
            initiator
                .establish(&responder_hello, &re_ver, RESPONDER_ID)
                .err(),
            Some(ErrorCode::EnvInvalidSignature)
        );
    }

    #[test]
    fn mitm_replacing_ephemeral_key_is_rejected() {
        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, re_ver) = ed25519_generate_keypair();
        let initiator = SessionInitiator::new(INITIATOR_ID);
        let responder = SessionResponder::new(RESPONDER_ID);
        let initiator_hello = initiator.hello(&in_sig).unwrap();
        let (responder_hello, _) = responder
            .accept(&re_sig, &initiator_hello, &in_ver, INITIATOR_ID)
            .unwrap();

        let attacker = SessionInitiator::new(INITIATOR_ID);
        let attacker_hello = attacker.hello(&in_sig).unwrap();
        let mut tampered = initiator_hello.clone();
        tampered.public_key = attacker_hello.public_key;
        assert_eq!(
            responder
                .accept(&re_sig, &tampered, &in_ver, INITIATOR_ID)
                .err(),
            Some(ErrorCode::EnvInvalidSignature)
        );

        let fake = SessionResponder::new(RESPONDER_ID);
        let mut tampered = responder_hello.clone();
        tampered.public_key = fake
            .accept(&re_sig, &initiator_hello, &in_ver, INITIATOR_ID)
            .unwrap()
            .0
            .public_key;
        assert_eq!(
            initiator.establish(&tampered, &re_ver, RESPONDER_ID).err(),
            Some(ErrorCode::EnvInvalidSignature)
        );
    }

    #[test]
    fn rejects_low_order_ephemeral_public_key() {
        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, re_ver) = ed25519_generate_keypair();
        let initiator = SessionInitiator::new(INITIATOR_ID);
        let initiator_hello = initiator.hello(&in_sig).unwrap();
        let initiator_public = decode_public_key(&initiator_hello.public_key).unwrap();
        let low_order = SessionHello::signed(
            ROLE_RESPONDER,
            RESPONDER_ID,
            &re_sig,
            &[0u8; 32],
            Some(&initiator_public),
        )
        .unwrap();
        assert_eq!(
            initiator.establish(&low_order, &re_ver, RESPONDER_ID).err(),
            Some(ErrorCode::EnvPayloadInvalid)
        );

        // The initiator side also refuses a low-order peer point on accept.
        let responder = SessionResponder::new(RESPONDER_ID);
        let mut low_initiator = initiator_hello.clone();
        low_initiator.public_key = URL_SAFE_NO_PAD.encode([0u8; 32]);
        low_initiator.signature = URL_SAFE_NO_PAD.encode(in_sig.sign(b"unused").to_bytes());
        // Signature covering the all-zero ephemeral is valid but DH must fail.
        let transcript =
            handshake_transcript(ROLE_INITIATOR, INITIATOR_ID, &[0u8; 32], None).unwrap();
        low_initiator.signature = URL_SAFE_NO_PAD.encode(in_sig.sign(&transcript).to_bytes());
        assert_eq!(
            responder
                .accept(&re_sig, &low_initiator, &in_ver, INITIATOR_ID)
                .err(),
            Some(ErrorCode::EnvPayloadInvalid)
        );
    }

    #[test]
    fn rejects_replayed_frames() {
        let (mut initiator, mut responder) = ciphers();
        let frame = initiator.seal(b"", b"once").unwrap();
        responder.open(b"", &frame).unwrap();
        assert_eq!(
            responder.open(b"", &frame).unwrap_err(),
            ErrorCode::EnvReplayDetected
        );
    }

    #[test]
    fn forged_counter_frames_do_not_poison_replay_window() {
        let (mut initiator, mut responder) = ciphers();
        let max_forged = [0xffu8; 8];
        assert_eq!(
            responder.open(b"", &max_forged).unwrap_err(),
            ErrorCode::EnvPayloadInvalid
        );
        let zero_forged = [0u8; 8];
        assert_eq!(
            responder.open(b"", &zero_forged).unwrap_err(),
            ErrorCode::EnvPayloadInvalid
        );
        for (counter, message) in [(0u64, "real-0"), (1u64, "real-1")] {
            let frame = initiator.seal(b"", message.as_bytes()).unwrap();
            assert_eq!(&frame[..8], &counter.to_be_bytes());
            assert_eq!(responder.open(b"", &frame).unwrap(), message.as_bytes());
        }
    }

    #[test]
    fn accepts_out_of_order_within_window_and_rejects_stale() {
        let (mut initiator, mut responder) = ciphers();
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
        let (mut initiator, mut responder) = ciphers();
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

    #[test]
    fn session_cipher_keys_are_zeroized_on_drop() {
        assert!(std::mem::needs_drop::<SessionCipher>());
    }
}

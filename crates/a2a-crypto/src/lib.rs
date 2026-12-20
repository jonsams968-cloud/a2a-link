#![forbid(unsafe_code)]

use a2a_protocol::{
    parse_strict_ijson, DigestValidationError, EndpointRef, ErrorCode, IdentityChain,
    OperationDigestInput,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    OpModeS, Serializable,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::ZeroizeOnDrop;

pub const HPKE_INFO: &[u8] = b"a2a-link/v0.2";
pub const HPKE_AAD_DOMAIN: &str = "a2a-hpke-aad/v0.2";

type HpkeKem = X25519HkdfSha256;
type HpkeAead = ChaCha20Poly1305;
type HpkeKdf = HkdfSha256;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error(transparent)]
    DigestValidation(#[from] DigestValidationError),
    #[error("JCS serialization failed: {0}")]
    Jcs(#[from] serde_json::Error),
    #[error("invalid operation digest input: {0}")]
    DigestInput(String),
    #[error("HPKE operation failed: {0}")]
    Hpke(#[from] hpke::HpkeError),
    #[error("signature verification failed: {0}")]
    Signature(#[from] ed25519_dalek::SignatureError),
    #[error("invalid cryptographic input: {0}")]
    InvalidInput(String),
}

pub fn jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    Ok(serde_jcs::to_vec(value)?)
}

pub fn sha256_jcs<T: Serialize>(value: &T) -> Result<String, CryptoError> {
    Ok(format!(
        "sha256:{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(jcs_bytes(value)?))
    ))
}

pub fn operation_digest(input: &OperationDigestInput) -> Result<String, CryptoError> {
    input.validate()?;
    let normalized = input.clone().normalized();
    let bytes = jcs_bytes(&normalized)?;
    Ok(format!(
        "sha256:{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
    ))
}

impl CryptoError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::DigestValidation(_)
            | Self::Jcs(_)
            | Self::DigestInput(_)
            | Self::InvalidInput(_) => ErrorCode::PolicyDigestInputInvalid,
            Self::Hpke(_) => ErrorCode::EnvPayloadInvalid,
            Self::Signature(_) => ErrorCode::EnvInvalidSignature,
        }
    }
}

pub fn operation_digest_from_value(value: serde_json::Value) -> Result<String, CryptoError> {
    let input: OperationDigestInput = serde_json::from_value(value)
        .map_err(|error| CryptoError::DigestInput(error.to_string()))?;
    operation_digest(&input)
}

pub fn operation_digest_from_slice(bytes: &[u8]) -> Result<String, CryptoError> {
    let value =
        parse_strict_ijson(bytes).map_err(|error| CryptoError::DigestInput(error.to_string()))?;
    operation_digest_from_value(value)
}

pub fn normalize_nfc(value: &str) -> String {
    value.nfc().collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HpkeAad {
    pub aad_domain: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub message_id: String,
    pub sender: IdentityChain,
    pub recipient: EndpointRef,
    pub plaintext_hash: String,
}

pub fn hpke_aad_bytes(aad: &HpkeAad) -> Result<Vec<u8>, CryptoError> {
    if aad.aad_domain != HPKE_AAD_DOMAIN {
        return Err(CryptoError::InvalidInput(
            "unsupported HPKE AAD domain".into(),
        ));
    }
    jcs_bytes(aad)
}

#[derive(ZeroizeOnDrop)]
pub struct HpkeKeyPair {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeSealed {
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub fn hpke_generate_keypair() -> HpkeKeyPair {
    let (private_key, public_key) = HpkeKem::gen_keypair(&mut rand_core::UnwrapErr(OsRng));
    HpkeKeyPair {
        private_key: private_key.to_bytes().to_vec(),
        public_key: public_key.to_bytes().to_vec(),
    }
}

pub fn hpke_seal(
    recipient_public_key: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeSealed, CryptoError> {
    let public_key = <HpkeKem as Kem>::PublicKey::from_bytes(recipient_public_key)?;
    let (encapsulated_key, ciphertext) = hpke::single_shot_seal::<HpkeAead, HpkeKdf, HpkeKem, _>(
        &OpModeS::Base,
        &public_key,
        HPKE_INFO,
        plaintext,
        aad,
        &mut rand_core::UnwrapErr(OsRng),
    )?;
    Ok(HpkeSealed {
        encapsulated_key: encapsulated_key.to_bytes().to_vec(),
        ciphertext,
    })
}

pub fn hpke_open(
    recipient_private_key: &[u8],
    encapsulated_key: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let private_key = <HpkeKem as Kem>::PrivateKey::from_bytes(recipient_private_key)?;
    let encapsulated_key = <HpkeKem as Kem>::EncappedKey::from_bytes(encapsulated_key)?;
    Ok(hpke::single_shot_open::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeR::Base,
        &private_key,
        &encapsulated_key,
        HPKE_INFO,
        ciphertext,
        aad,
    )?)
}

#[derive(ZeroizeOnDrop)]
pub struct X25519KeyPair {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
}

/// Generate an ephemeral X25519 keypair for an extension-layer session handshake.
pub fn x25519_generate_keypair() -> X25519KeyPair {
    let secret = x25519_dalek::StaticSecret::random_from_rng(rand08::rngs::OsRng);
    let public = x25519_dalek::PublicKey::from(&secret);
    X25519KeyPair {
        private_key: secret.to_bytes(),
        public_key: public.to_bytes(),
    }
}

/// Sender-side X25519 handshake: derive the shared secret and the ephemeral
/// public key that the peer must mix into its own DH computation. Rejects
/// low-order peer points whose DH output is the non-contributory all-zero
/// shared secret (RFC 7748 §6.1).
pub fn x25519_encap(
    recipient_public_key: &[u8; 32],
) -> Result<(X25519KeyPair, [u8; 32]), CryptoError> {
    let ephemeral = x25519_generate_keypair();
    let peer = x25519_dalek::PublicKey::from(*recipient_public_key);
    let secret = x25519_dalek::StaticSecret::from(ephemeral.private_key);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidInput(
            "low-order X25519 public key".into(),
        ));
    }
    Ok((ephemeral, shared.to_bytes()))
}

/// Recipient-side X25519 handshake: derive the same shared secret from the
/// sender's ephemeral public key, rejecting low-order points.
pub fn x25519_decap(
    recipient_private_key: &[u8; 32],
    sender_public_key: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let secret = x25519_dalek::StaticSecret::from(*recipient_private_key);
    let sender = x25519_dalek::PublicKey::from(*sender_public_key);
    let shared = secret.diffie_hellman(&sender);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidInput(
            "low-order X25519 public key".into(),
        ));
    }
    Ok(shared.to_bytes())
}

/// HKDF-SHA256 expansion used to split a shared secret into directional keys.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = vec![0u8; out_len];
    hk.expand(info, &mut out)
        .map_err(|error| CryptoError::InvalidInput(error.to_string()))?;
    Ok(out)
}

/// ChaCha20-Poly1305 seal with an explicit 12-byte nonce.
pub fn aead_seal(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidInput("invalid AEAD key length".into()))?;
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::InvalidInput("AEAD seal failed".into()))
}

/// ChaCha20-Poly1305 open with an explicit 12-byte nonce.
pub fn aead_open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidInput("invalid AEAD key length".into()))?;
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::InvalidInput("AEAD open failed".into()))
}

pub fn ed25519_generate_keypair() -> (SigningKey, VerifyingKey) {
    let signing_key = SigningKey::generate(&mut rand08::rngs::OsRng);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub fn sign_jcs<T: Serialize>(
    signing_key: &SigningKey,
    value: &T,
) -> Result<Signature, CryptoError> {
    Ok(signing_key.sign(&jcs_bytes(value)?))
}

pub fn verify_jcs<T: Serialize>(
    verifying_key: &VerifyingKey,
    value: &T,
    signature: &Signature,
) -> Result<(), CryptoError> {
    verifying_key.verify(&jcs_bytes(value)?, signature)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ed25519_signs_exact_jcs_bytes() {
        let (signing, verifying) = ed25519_generate_keypair();
        let value = json!({"z": 1, "a": "signed"});
        let signature = sign_jcs(&signing, &value).unwrap();
        verify_jcs(&verifying, &value, &signature).unwrap();
        verify_jcs(&verifying, &json!({"a": "signed", "z": 2}), &signature).unwrap_err();
    }

    #[test]
    fn hpke_round_trip_and_aad_authentication() {
        let keys = hpke_generate_keypair();
        let aad = b"canonical-aad";
        let sealed = hpke_seal(&keys.public_key, aad, b"secret").unwrap();
        let opened = hpke_open(
            &keys.private_key,
            &sealed.encapsulated_key,
            aad,
            &sealed.ciphertext,
        )
        .unwrap();
        assert_eq!(opened, b"secret");
        hpke_open(
            &keys.private_key,
            &sealed.encapsulated_key,
            b"tampered",
            &sealed.ciphertext,
        )
        .unwrap_err();
    }
}

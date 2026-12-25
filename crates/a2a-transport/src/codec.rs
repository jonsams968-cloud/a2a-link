use a2a_crypto::{
    hpke_aad_bytes, hpke_open, hpke_seal, jcs_bytes, sha256_jcs, sign_jcs, verify_jcs, HpkeAad,
    HPKE_AAD_DOMAIN,
};
use a2a_protocol::{parse_strict_ijson, Envelope, ErrorCode, Signature, SPEC_VERSION};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature as DalekSignature, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
pub const HPKE_SUITE: &str = "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305";

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedEnvelope(Envelope);

impl VerifiedEnvelope {
    pub fn envelope(&self) -> &Envelope {
        &self.0
    }

    pub fn into_inner(self) -> Envelope {
        self.0
    }
}

pub fn encode_envelope(envelope: &Envelope) -> Result<Vec<u8>, ErrorCode> {
    let bytes = jcs_bytes(envelope).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(ErrorCode::EnvPayloadTooLarge);
    }
    Ok(bytes)
}

pub fn parse_envelope(bytes: &[u8]) -> Result<Envelope, ErrorCode> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(ErrorCode::EnvPayloadTooLarge);
    }
    let value = parse_strict_ijson(bytes).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    serde_json::from_value(value).map_err(|_| ErrorCode::EnvPayloadInvalid)
}

pub fn verify_envelope(
    envelope: Envelope,
    verifying_key: &VerifyingKey,
    now: &str,
) -> Result<VerifiedEnvelope, ErrorCode> {
    if envelope.spec_version != SPEC_VERSION {
        return Err(ErrorCode::EnvUnsupportedVersion);
    }
    if !envelope.critical_extensions.is_empty() {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    verify_envelope_signature(&envelope, verifying_key)?;
    let now = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let expires = OffsetDateTime::parse(&envelope.expires_at, &Rfc3339)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if now >= expires {
        return Err(ErrorCode::EnvExpired);
    }
    Ok(VerifiedEnvelope(envelope))
}

pub fn decode_envelope(
    bytes: &[u8],
    verifying_key: &VerifyingKey,
    now: &str,
) -> Result<VerifiedEnvelope, ErrorCode> {
    let envelope = parse_envelope(bytes)?;
    verify_envelope(envelope, verifying_key, now)
}

/// Validate envelope domain metadata and expiry for an envelope already
/// authenticated and decrypted by an `a2a-session-aead-v1` session cipher.
pub fn verify_session_envelope(
    envelope: Envelope,
    now: &str,
) -> Result<VerifiedEnvelope, ErrorCode> {
    if envelope.spec_version != SPEC_VERSION {
        return Err(ErrorCode::EnvUnsupportedVersion);
    }
    if !envelope.critical_extensions.is_empty() {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    let now = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let expires = OffsetDateTime::parse(&envelope.expires_at, &Rfc3339)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if now >= expires {
        return Err(ErrorCode::EnvExpired);
    }
    Ok(VerifiedEnvelope(envelope))
}

pub fn seal_and_sign_envelope(
    mut envelope: Envelope,
    plaintext: &[u8],
    recipient_public_key: &[u8],
    signing_key: &SigningKey,
    signer_key_id: &str,
) -> Result<Envelope, ErrorCode> {
    let plaintext_hash = sha256_bytes(plaintext);
    let aad = envelope_aad(&envelope, plaintext_hash.clone());
    let aad_bytes = hpke_aad_bytes(&aad).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let sealed = hpke_seal(recipient_public_key, &aad_bytes, plaintext)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    envelope.payload.media_type = "application/json".into();
    envelope.payload.encryption.algorithm = "HPKE".into();
    envelope.payload.encryption.suite = HPKE_SUITE.into();
    envelope.payload.encryption.encapsulated_key = URL_SAFE_NO_PAD.encode(sealed.encapsulated_key);
    envelope.payload.encryption.aad_hash =
        sha256_jcs(&aad).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    envelope.payload.ciphertext = URL_SAFE_NO_PAD.encode(sealed.ciphertext);
    envelope.payload.plaintext_hash = plaintext_hash;
    envelope.signature = Signature {
        key_id: signer_key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    };
    let unsigned = without_signature(&envelope)?;
    let signature = sign_jcs(signing_key, &unsigned).map_err(|_| ErrorCode::EnvInvalidSignature)?;
    envelope.signature.value = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(envelope)
}

pub fn open_envelope(
    verified: &VerifiedEnvelope,
    recipient_private_key: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let envelope = verified.envelope();
    let aad = envelope_aad(envelope, envelope.payload.plaintext_hash.clone());
    let expected_aad_hash = sha256_jcs(&aad).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if envelope.payload.encryption.aad_hash != expected_aad_hash {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    let encapsulated_key = decode_base64(&envelope.payload.encryption.encapsulated_key)?;
    let ciphertext = decode_base64(&envelope.payload.ciphertext)?;
    let aad_bytes = hpke_aad_bytes(&aad).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let plaintext = hpke_open(
        recipient_private_key,
        &encapsulated_key,
        &aad_bytes,
        &ciphertext,
    )
    .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if sha256_bytes(&plaintext) != envelope.payload.plaintext_hash {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    Ok(plaintext)
}

fn verify_envelope_signature(
    envelope: &Envelope,
    verifying_key: &VerifyingKey,
) -> Result<(), ErrorCode> {
    if envelope.signature.algorithm != "Ed25519" {
        return Err(ErrorCode::EnvInvalidSignature);
    }
    let signature = decode_base64(&envelope.signature.value)?;
    let signature =
        DalekSignature::from_slice(&signature).map_err(|_| ErrorCode::EnvInvalidSignature)?;
    let unsigned = without_signature(envelope)?;
    verify_jcs(verifying_key, &unsigned, &signature).map_err(|_| ErrorCode::EnvInvalidSignature)
}

fn without_signature(envelope: &Envelope) -> Result<Value, ErrorCode> {
    let mut value = serde_json::to_value(envelope).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    value
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .ok_or(ErrorCode::EnvPayloadInvalid)?;
    Ok(value)
}

fn envelope_aad(envelope: &Envelope, plaintext_hash: String) -> HpkeAad {
    HpkeAad {
        aad_domain: HPKE_AAD_DOMAIN.into(),
        network_id: envelope.network_id.clone(),
        constitution_hash: envelope.constitution_hash.clone(),
        message_id: envelope.message_id.clone(),
        sender: envelope.sender.clone(),
        recipient: envelope.recipient.clone(),
        plaintext_hash,
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
}

fn decode_base64(value: &str) -> Result<Vec<u8>, ErrorCode> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)
}

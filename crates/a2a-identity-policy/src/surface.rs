use crate::support::{require_live, signature_value, verify_record, Keyring};
use a2a_crypto::sign_jcs;
use a2a_protocol::{ErrorCode, SurfaceDescriptor};
use ed25519_dalek::SigningKey;

pub fn sign_surface_descriptor(
    descriptor: &mut SurfaceDescriptor,
    key: &SigningKey,
    key_id: &str,
) -> Result<(), ErrorCode> {
    descriptor.validate()?;
    if descriptor.org_id.trim().is_empty() || descriptor.signature.key_id != key_id {
        return Err(ErrorCode::EnvInvalidSignature);
    }
    let mut value = serde_json::to_value(&*descriptor).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    value
        .as_object_mut()
        .ok_or(ErrorCode::EnvPayloadInvalid)?
        .remove("signature");
    let signature = sign_jcs(key, &value).map_err(|_| ErrorCode::EnvInvalidSignature)?;
    descriptor.signature = signature_value(key_id, signature);
    Ok(())
}

pub fn verify_surface_descriptor(
    descriptor: &SurfaceDescriptor,
    now: &str,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    descriptor.validate()?;
    require_live(now, &descriptor.issued_at, &descriptor.expires_at).map_err(
        |error| match error {
            ErrorCode::EnvExpired => ErrorCode::EnvExpired,
            _ => ErrorCode::EnvPayloadInvalid,
        },
    )?;
    let org_key = keyring.organization_key_for(&descriptor.org_id, &descriptor.signature.key_id)?;
    verify_record(descriptor, &descriptor.signature, &["signature"], org_key)
}

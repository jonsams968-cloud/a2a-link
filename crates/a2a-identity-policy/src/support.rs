use a2a_crypto::{sha256_jcs, verify_jcs};
use a2a_protocol::{ErrorCode, PublicKey, Signature, StaticGenesis};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Debug, Clone, Default)]
pub struct Keyring {
    pub organization_keys: BTreeMap<String, VerifyingKey>,
    pub organization_keys_by_org: BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    pub human_keys: BTreeMap<String, VerifyingKey>,
    pub attestation_keys: BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    principal_organizations: BTreeMap<String, String>,
}

impl Keyring {
    pub fn from_genesis(genesis: &StaticGenesis) -> Result<Self, ErrorCode> {
        let mut keyring = Self::default();
        for organization in &genesis.organizations {
            for key in organization
                .root_keys
                .iter()
                .filter(|key| key.status == a2a_protocol::KeyStatus::Active)
            {
                let verifying_key = verifying_key(key)?;
                keyring.insert_org_key(&organization.org_id, &key.key_id, verifying_key);
            }
        }
        Ok(keyring)
    }

    pub fn insert_org_key(&mut self, org_id: &str, key_id: &str, key: VerifyingKey) {
        self.organization_keys.insert(key_id.into(), key);
        self.organization_keys_by_org
            .entry(org_id.into())
            .or_default()
            .insert(key_id.into(), key);
    }

    pub fn insert_human_key(&mut self, principal_id: &str, org_id: &str, key: VerifyingKey) {
        self.human_keys.insert(principal_id.into(), key);
        self.principal_organizations
            .insert(principal_id.into(), org_id.into());
    }

    /// Register an external/third-party trust root allowed to countersign claims.
    /// Roots are isolated by both attesting organization and key id.
    pub fn insert_attestation_key(&mut self, verified_by: &str, key_id: &str, key: VerifyingKey) {
        self.attestation_keys
            .entry(verified_by.into())
            .or_default()
            .insert(key_id.into(), key);
    }

    pub fn attestation_key_for(
        &self,
        verified_by: &str,
        key_id: &str,
    ) -> Result<&VerifyingKey, ErrorCode> {
        if let Some(key) = self
            .attestation_keys
            .get(verified_by)
            .and_then(|keys| keys.get(key_id))
        {
            return Ok(key);
        }
        if self
            .attestation_keys
            .values()
            .any(|keys| keys.contains_key(key_id))
        {
            return Err(ErrorCode::IdCrossOrgAuthorityDenied);
        }
        Err(ErrorCode::PolicyDenied)
    }

    pub fn principal_organization(&self, principal_id: &str) -> Result<&str, ErrorCode> {
        self.principal_organizations
            .get(principal_id)
            .map(String::as_str)
            .ok_or(ErrorCode::ApprovalHumanRequired)
    }

    pub fn organization_key(&self, key_id: &str) -> Result<&VerifyingKey, ErrorCode> {
        self.organization_keys
            .get(key_id)
            .ok_or(ErrorCode::IdUnknownPrincipal)
    }

    pub fn organization_key_for(
        &self,
        org_id: &str,
        key_id: &str,
    ) -> Result<&VerifyingKey, ErrorCode> {
        if let Some(key) = self
            .organization_keys_by_org
            .get(org_id)
            .and_then(|keys| keys.get(key_id))
        {
            return Ok(key);
        }
        if self.organization_keys.contains_key(key_id) {
            return Err(ErrorCode::IdCrossOrgAuthorityDenied);
        }
        Err(ErrorCode::IdUnknownPrincipal)
    }
}

pub fn verifying_key(key: &PublicKey) -> Result<VerifyingKey, ErrorCode> {
    if key.algorithm != "Ed25519" || key.status == a2a_protocol::KeyStatus::Revoked {
        return Err(ErrorCode::IdKeyRevoked);
    }
    let bytes = decode(&key.public_key)?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ErrorCode::EnvInvalidSignature)
}

pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey, ErrorCode> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ErrorCode::EnvInvalidSignature)
}

pub fn verify_record<T: Serialize>(
    record: &T,
    signature: &Signature,
    excluded_fields: &[&str],
    key: &VerifyingKey,
) -> Result<(), ErrorCode> {
    if signature.algorithm != "Ed25519" {
        return Err(ErrorCode::EnvInvalidSignature);
    }
    let mut value = serde_json::to_value(record).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let object = value.as_object_mut().ok_or(ErrorCode::EnvPayloadInvalid)?;
    for field in excluded_fields {
        object.remove(*field);
    }
    let signature_bytes = decode(&signature.value)?;
    let signature =
        DalekSignature::from_slice(&signature_bytes).map_err(|_| ErrorCode::EnvInvalidSignature)?;
    verify_jcs(key, &value, &signature).map_err(|_| ErrorCode::EnvInvalidSignature)
}

pub fn statement_hash<T: Serialize>(
    record: &T,
    excluded_fields: &[&str],
) -> Result<String, ErrorCode> {
    let mut value = serde_json::to_value(record).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let object = value.as_object_mut().ok_or(ErrorCode::EnvPayloadInvalid)?;
    for field in excluded_fields {
        object.remove(*field);
    }
    sha256_jcs(&value).map_err(|_| ErrorCode::EnvPayloadInvalid)
}

pub fn public_key_bytes(key_id: &str, bytes: [u8; 32]) -> PublicKey {
    PublicKey {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        public_key: URL_SAFE_NO_PAD.encode(bytes),
        status: a2a_protocol::KeyStatus::Active,
    }
}

pub fn signature_value(key_id: &str, signature: DalekSignature) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    }
}

pub fn parse_time(value: &str) -> Result<OffsetDateTime, ErrorCode> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)
}

pub fn require_interval(start: &str, end: &str) -> Result<(), ErrorCode> {
    if parse_time(start)? < parse_time(end)? {
        Ok(())
    } else {
        Err(ErrorCode::EnvExpired)
    }
}

pub fn require_live(now: &str, not_before: &str, expires_at: &str) -> Result<(), ErrorCode> {
    let now = parse_time(now)?;
    if now < parse_time(not_before)? {
        return Err(ErrorCode::CapNotYetValid);
    }
    if now >= parse_time(expires_at)? {
        return Err(ErrorCode::EnvExpired);
    }
    Ok(())
}

fn decode(value: &str) -> Result<Vec<u8>, ErrorCode> {
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| STANDARD.decode(value))
        .map_err(|_| ErrorCode::EnvInvalidSignature)
}

pub fn value_without_fields<T: Serialize>(
    record: &T,
    excluded_fields: &[&str],
) -> Result<Value, ErrorCode> {
    let mut value = serde_json::to_value(record).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    for field in excluded_fields {
        value
            .as_object_mut()
            .ok_or(ErrorCode::EnvPayloadInvalid)?
            .remove(*field);
    }
    Ok(value)
}

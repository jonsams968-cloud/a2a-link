//! Minimal L0 (local, single-host) engine: key bootstrap, discovery cards,
//! A-class read calls through the real [`LightweightGateway`], and an
//! append-only signed audit log.
//!
//! L0 is intentionally free of OIDC and PostgreSQL. It only ever executes
//! A-class read operations; any B/C request is refused and must use the L1
//! dual-human approval path.

use crate::keystore::{
    key_passphrase, key_passphrase_from_env, keystore_path, legacy_key_paths, KeyStore,
    LocalEncryptedKeyStore, StoredKeys,
};
use crate::recovery::{OnlineRevocationOracle, PrecommitRevocationGuard};
use crate::{LightweightExecution, LightweightGateway, SignedResourcePolicy};
use a2a_crypto::{
    ed25519_generate_keypair, hpke_generate_keypair, operation_digest, sha256_jcs, sign_jcs,
};
use a2a_identity_policy::RevocationChallenge;
use a2a_identity_policy::{
    public_key_bytes, signature_value, verify_record, verify_surface_descriptor, Keyring,
};
use a2a_protocol::{
    A2aAgentCard, Action, AuditEvent, CapabilityCard, CapabilityGrant, CapabilityLease,
    DecimalString, DecisionRequest, EncryptedPayload, EndpointRef, Envelope, FenceMode,
    HarnessRecord, Hop, HpkeEncryption, IdentityChain, InstanceLease, NormalizedConstraints,
    OidcSubject, OperationDigestInput, OwnerAttestation, OwnerSignerType, PrincipalRecord,
    PublicKey, RateLimit, RevocationEpoch, RevocationEpochPair, RevocationProof,
    RevocationSubjectType, RiskClass, SideEffect, Signature, SubjectStatus, TaskReceipt,
    TraceBudget, DIGEST_DOMAIN, SPEC_PACKAGE_VERSION, SPEC_VERSION,
};
use a2a_transport::{encode_envelope, seal_and_sign_envelope};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_NETWORK_ID: &str = "a2a-l0-local";
pub const DEFAULT_CONSTITUTION_HASH: &str = "sha256:a2a-link-l0";
const KEY_LEN: usize = 32;

#[derive(Debug)]
pub enum L0Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    Protocol(a2a_protocol::ErrorCode),
    State(String),
    /// B/C (or otherwise unsupported) operation: L0 fails closed.
    Unsupported(String),
}

impl fmt::Display for L0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "io error: {error}"),
            Self::Json(error) => write!(f, "json error: {error}"),
            Self::Protocol(code) => write!(f, "protocol error: {code:?}"),
            Self::State(message) => write!(f, "{message}"),
            Self::Unsupported(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for L0Error {}

impl From<std::io::Error> for L0Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for L0Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<a2a_protocol::ErrorCode> for L0Error {
    fn from(code: a2a_protocol::ErrorCode) -> Self {
        Self::Protocol(code)
    }
}

pub type L0Result<T> = Result<T, L0Error>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L0Config {
    pub version: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub org_id: String,
    pub principal_id: String,
    pub harness_id: String,
    pub instance_id: String,
    pub org_key_id: String,
    pub human_key_id: String,
    pub instance_key_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L0CardFormat {
    Json,
    A2aAgentCard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L0InitSummary {
    pub org_id: String,
    pub principal_id: String,
    pub harness_id: String,
    pub capability_id: String,
    pub state_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct L0CallSummary {
    pub capability_id: String,
    pub operation: String,
    pub resource: String,
    pub task_id: String,
    pub receipt: TaskReceipt,
    pub result: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L0AuditSummary {
    pub events: usize,
    pub last_event_hash: Option<String>,
    pub verified: bool,
}

/// Resolve the default state directory: `A2A_STATE_DIR`, else `~/.a2a-link`.
pub fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("A2A_STATE_DIR") {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut combined = drive;
            combined.push(path);
            Some(combined)
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".a2a-link")
}

pub(crate) fn encryption_public_path(dir: &Path) -> PathBuf {
    dir.join("keys").join("encryption.pub")
}

pub(crate) fn config_path(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

pub(crate) fn cards_path(dir: &Path) -> PathBuf {
    dir.join("cards.json")
}

pub(crate) fn principal_path(dir: &Path) -> PathBuf {
    dir.join("principal.json")
}

pub(crate) fn harness_path(dir: &Path) -> PathBuf {
    dir.join("harness.json")
}

pub(crate) fn receipts_path(dir: &Path) -> PathBuf {
    dir.join("receipts.jsonl")
}

pub(crate) fn audit_path(dir: &Path) -> PathBuf {
    dir.join("audit.jsonl")
}

pub(crate) fn sign_excluding<T: Serialize>(
    record: &T,
    excluded: &[&str],
    key: &SigningKey,
    key_id: &str,
) -> L0Result<Signature> {
    let mut value = serde_json::to_value(record)?;
    for field in excluded {
        value
            .as_object_mut()
            .ok_or_else(|| L0Error::State("record is not an object".into()))?
            .remove(*field);
    }
    let signature =
        sign_jcs(key, &value).map_err(|_| a2a_protocol::ErrorCode::EnvInvalidSignature)?;
    Ok(signature_value(key_id, signature))
}

pub(crate) fn empty_signature(key_id: &str) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn hex_decode(value: &str) -> L0Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        return Err(L0Error::State("invalid key encoding".into()));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let chars: Vec<char> = value.chars().collect();
    for pair in chars.chunks(2) {
        let high = pair[0]
            .to_digit(16)
            .ok_or_else(|| L0Error::State("invalid key encoding".into()))?;
        let low = pair[1]
            .to_digit(16)
            .ok_or_else(|| L0Error::State("invalid key encoding".into()))?;
        bytes.push(((high << 4) | low) as u8);
    }
    Ok(bytes)
}

#[cfg(unix)]
pub(crate) fn restrict_dir(path: &Path) -> L0Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let permissions = fs::Permissions::from_mode(0o700);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn restrict_dir(_path: &Path) -> L0Result<()> {
    Ok(())
}

pub(crate) fn read_signing_key(path: &Path) -> L0Result<SigningKey> {
    let encoded = Zeroizing::new(fs::read_to_string(path)?);
    let bytes = Zeroizing::new(hex_decode(encoded.trim())?);
    let seed: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| L0Error::State(format!("invalid key length in {}", path.display())))?,
    );
    Ok(SigningKey::from_bytes(&seed))
}

fn read_encryption_private_key(path: &Path) -> L0Result<Zeroizing<[u8; KEY_LEN]>> {
    let encoded = Zeroizing::new(fs::read_to_string(path)?);
    let bytes = Zeroizing::new(hex_decode(encoded.trim())?);
    let seed: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
        L0Error::State("invalid encryption private key length in legacy key file".into())
    })?;
    Ok(Zeroizing::new(seed))
}

pub(crate) fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> L0Result<T> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn write_json<T: Serialize>(path: &Path, value: &T) -> L0Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes)?;
    Ok(())
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct PrivateKeyBytes(Vec<u8>);

impl PrivateKeyBytes {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) struct LoadedState {
    pub(crate) config: L0Config,
    pub(crate) principal: PrincipalRecord,
    pub(crate) harness: HarnessRecord,
    pub(crate) cards: Vec<CapabilityCard>,
    pub(crate) org_key: SigningKey,
    pub(crate) human_key: SigningKey,
    pub(crate) instance_key: SigningKey,
    pub(crate) encryption_public: Vec<u8>,
    pub(crate) encryption_private: PrivateKeyBytes,
}

impl LoadedState {
    pub(crate) fn keyring(&self) -> Keyring {
        let mut keyring = Keyring::default();
        keyring.insert_org_key(
            &self.config.org_id,
            &self.config.org_key_id,
            self.org_key.verifying_key(),
        );
        keyring.insert_human_key(
            &self.config.principal_id,
            &self.config.org_id,
            self.human_key.verifying_key(),
        );
        keyring
    }

    pub(crate) fn identity(&self) -> IdentityChain {
        IdentityChain {
            org_id: self.config.org_id.clone(),
            principal_id: self.config.principal_id.clone(),
            harness_id: self.config.harness_id.clone(),
            instance_id: self.config.instance_id.clone(),
            key_epoch: 1,
        }
    }

    pub(crate) fn endpoint(&self) -> EndpointRef {
        EndpointRef {
            org_id: self.config.org_id.clone(),
            harness_id: self.config.harness_id.clone(),
            instance_id: self.config.instance_id.clone(),
        }
    }
}

pub(crate) fn load_config(dir: &Path) -> L0Result<L0Config> {
    if !config_path(dir).exists() {
        return Err(L0Error::State(format!(
            "no L0 state at {}; run `a2a-node --state-dir {} init --org <org> --principal <principal> --harness <harness>` first",
            dir.display(),
            dir.display()
        )));
    }
    load_json(&config_path(dir))
}

pub fn load_stored_keys(dir: &Path) -> L0Result<StoredKeys> {
    let config = load_config(dir)?;
    let store = LocalEncryptedKeyStore::default();
    store.load(
        dir,
        &crate::keystore::KeyStoreContext {
            org_id: &config.org_id,
            network_id: &config.network_id,
        },
    )
}

pub(crate) fn load_state(dir: &Path) -> L0Result<LoadedState> {
    let config = load_config(dir)?;
    let principal: PrincipalRecord = load_json(&principal_path(dir))?;
    let harness: HarnessRecord = load_json(&harness_path(dir))?;
    let cards: Vec<CapabilityCard> = load_json(&cards_path(dir))?;
    let keys = load_stored_keys(dir)?;
    let org_key = keys.org_key();
    let human_key = keys.human_key();
    let instance_key = keys.instance_key();
    let encryption_public = hex_decode(fs::read_to_string(encryption_public_path(dir))?.trim())?;
    let encryption_private = PrivateKeyBytes(keys.encryption_private().to_vec());
    Ok(LoadedState {
        config,
        principal,
        harness,
        cards,
        org_key,
        human_key,
        instance_key,
        encryption_public,
        encryption_private,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct L0KeyMigrationSummary {
    pub backend: String,
    pub keystore_path: String,
    pub migrated_keys: Vec<String>,
    pub legacy_files_removed: bool,
}

/// Migrate a pre-Wave-2B plaintext `keys/*.key` directory to the encrypted
/// keystore, verifying the encrypted copy before removing any plaintext file.
///
/// If a prior migration crashed after writing `keys/keystore.json` and before
/// removing all legacy files, re-running `migrate_legacy_keys` verifies every
/// remaining legacy `.key` file matches the encrypted keystore before cleanup.
pub fn migrate_legacy_keys(dir: &Path) -> L0Result<L0KeyMigrationSummary> {
    let config = load_config(dir)?;
    let store = LocalEncryptedKeyStore::default();
    let context = crate::keystore::KeyStoreContext {
        org_id: &config.org_id,
        network_id: &config.network_id,
    };
    let legacy = legacy_key_paths(dir);
    let legacy_names = ["org", "human", "instance", "encryption"];

    if keystore_path(dir).exists() {
        let present: Vec<bool> = legacy.iter().map(|path| path.exists()).collect();
        if !present.iter().any(|&exists| exists) {
            return Err(L0Error::State(
                "encrypted private key keystore already exists; refusing to overwrite".into(),
            ));
        }
        let existing = store.load_encrypted_only(dir, &context)?;
        if present[0]
            && read_signing_key(&legacy[0])?.verifying_key() != existing.org_key().verifying_key()
        {
            return Err(L0Error::State(
                "residual legacy keys/org.key does not match encrypted keystore; refusing to remove"
                    .into(),
            ));
        }
        if present[1]
            && read_signing_key(&legacy[1])?.verifying_key() != existing.human_key().verifying_key()
        {
            return Err(L0Error::State(
                "residual legacy keys/human.key does not match encrypted keystore; refusing to remove"
                    .into(),
            ));
        }
        if present[2]
            && read_signing_key(&legacy[2])?.verifying_key()
                != existing.instance_key().verifying_key()
        {
            return Err(L0Error::State(
                "residual legacy keys/instance.key does not match encrypted keystore; refusing to remove"
                    .into(),
            ));
        }
        if present[3]
            && read_encryption_private_key(&legacy[3])?.as_slice()
                != existing.encryption_private().as_slice()
        {
            return Err(L0Error::State(
                "residual legacy keys/encryption.key does not match encrypted keystore; refusing to remove"
                    .into(),
            ));
        }
        let mut cleaned = Vec::new();
        for (index, path) in legacy.iter().enumerate() {
            if present[index] {
                fs::remove_file(path)?;
                cleaned.push(legacy_names[index].to_string());
            }
        }
        return Ok(L0KeyMigrationSummary {
            backend: store.backend_name().into(),
            keystore_path: keystore_path(dir).to_string_lossy().into_owned(),
            migrated_keys: cleaned,
            legacy_files_removed: true,
        });
    }

    if legacy.iter().any(|path| !path.exists()) {
        return Err(L0Error::State(
            "legacy plaintext private key set is incomplete; expected keys/org.key, human.key, instance.key, encryption.key".into(),
        ));
    }
    let org_key = read_signing_key(&legacy[0])?;
    let human_key = read_signing_key(&legacy[1])?;
    let instance_key = read_signing_key(&legacy[2])?;
    let org_seed = Zeroizing::new(org_key.to_bytes());
    let human_seed = Zeroizing::new(human_key.to_bytes());
    let instance_seed = Zeroizing::new(instance_key.to_bytes());
    let encryption = read_encryption_private_key(&legacy[3])?;
    let keys = StoredKeys::new(*org_seed, *human_seed, *instance_seed, *encryption);
    store.save(dir, &context, &keys)?;
    let verified = store.load_encrypted_only(dir, &context)?;
    if verified.org_key().verifying_key() != org_key.verifying_key()
        || verified.human_key().verifying_key() != human_key.verifying_key()
        || verified.instance_key().verifying_key() != instance_key.verifying_key()
        || verified.encryption_private().as_slice() != encryption.as_slice()
    {
        let _ = fs::remove_file(keystore_path(dir));
        return Err(L0Error::State(
            "encrypted keystore verification failed; legacy plaintext keys were retained".into(),
        ));
    }
    for path in &legacy {
        fs::remove_file(path)?;
    }
    Ok(L0KeyMigrationSummary {
        backend: store.backend_name().into(),
        keystore_path: keystore_path(dir).to_string_lossy().into_owned(),
        migrated_keys: legacy_names
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
        legacy_files_removed: true,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct L0KeyRotationSummary {
    pub backend: String,
    pub keystore_path: String,
    pub new_passphrase_env: String,
    pub verified: bool,
}

/// Re-encrypt an existing `keys/keystore.json` under the passphrase stored in
/// `new_passphrase_env` with a fresh random salt and nonce.
pub fn rotate_keystore_passphrase(
    dir: &Path,
    new_passphrase_env: &str,
) -> L0Result<L0KeyRotationSummary> {
    if legacy_key_paths(dir).iter().any(|path| path.exists()) {
        return Err(L0Error::State(format!(
            "legacy plaintext private keys detected in {}; run `keys migrate` before rotating the keystore passphrase",
            dir.join("keys").display()
        )));
    }
    let config = load_config(dir)?;
    let store = LocalEncryptedKeyStore::default();
    let context = crate::keystore::KeyStoreContext {
        org_id: &config.org_id,
        network_id: &config.network_id,
    };
    let old_passphrase = key_passphrase()?;
    let new_passphrase = key_passphrase_from_env(new_passphrase_env)?;
    let keys = store.load_with_passphrase(dir, &context, old_passphrase.as_bytes())?;
    store.save_with_passphrase(dir, &context, &keys, new_passphrase.as_bytes())?;
    let verified = store.load_with_passphrase(dir, &context, new_passphrase.as_bytes())?;
    if verified.org_key().verifying_key() != keys.org_key().verifying_key()
        || verified.human_key().verifying_key() != keys.human_key().verifying_key()
        || verified.instance_key().verifying_key() != keys.instance_key().verifying_key()
        || verified.encryption_private().as_slice() != keys.encryption_private().as_slice()
    {
        return Err(L0Error::State(
            "rotated keystore verification failed".into(),
        ));
    }
    Ok(L0KeyRotationSummary {
        backend: store.backend_name().into(),
        keystore_path: keystore_path(dir).to_string_lossy().into_owned(),
        new_passphrase_env: new_passphrase_env.to_string(),
        verified: true,
    })
}

/// Initialize a local L0 identity: Ed25519 keys, signed principal / harness
/// records, a discovery-only capability card and the L0 config.
pub fn init(
    dir: &Path,
    org: &str,
    principal: &str,
    harness: &str,
    now: &str,
) -> L0Result<L0InitSummary> {
    validate_identifier("org", org)?;
    validate_identifier("principal", principal)?;
    validate_identifier("harness", harness)?;
    if config_path(dir).exists() {
        return Err(L0Error::State(format!(
            "{} is already initialized",
            dir.display()
        )));
    }
    fs::create_dir_all(dir.join("keys"))?;
    restrict_dir(dir)?;
    restrict_dir(&dir.join("keys"))?;

    let (org_key, _) = ed25519_generate_keypair();
    let (human_key, _) = ed25519_generate_keypair();
    let (instance_key, _) = ed25519_generate_keypair();
    let encryption = hpke_generate_keypair();

    let encryption_private: [u8; KEY_LEN] =
        encryption.private_key.as_slice().try_into().map_err(|_| {
            L0Error::State("invalid generated encryption private key length".into())
        })?;
    let stored_keys = StoredKeys::new(
        org_key.to_bytes(),
        human_key.to_bytes(),
        instance_key.to_bytes(),
        encryption_private,
    );
    let store = LocalEncryptedKeyStore::default();
    store.save(
        dir,
        &crate::keystore::KeyStoreContext {
            org_id: org,
            network_id: DEFAULT_NETWORK_ID,
        },
        &stored_keys,
    )?;
    fs::write(
        encryption_public_path(dir),
        hex_encode(&encryption.public_key),
    )?;

    let org_key_id = format!("{org}-root");
    let human_key_id = format!("{principal}-key");
    let instance_key_id = format!("{harness}-instance");
    let instance_id = format!("instance-{harness}");
    let config = L0Config {
        version: SPEC_PACKAGE_VERSION.into(),
        network_id: DEFAULT_NETWORK_ID.into(),
        constitution_hash: DEFAULT_CONSTITUTION_HASH.into(),
        org_id: org.into(),
        principal_id: principal.into(),
        harness_id: harness.into(),
        instance_id: instance_id.clone(),
        org_key_id: org_key_id.clone(),
        human_key_id: human_key_id.clone(),
        instance_key_id: instance_key_id.clone(),
        created_at: now.into(),
    };

    let mut principal_record = PrincipalRecord {
        record_type: "PrincipalRecord".into(),
        principal_id: principal.into(),
        principal_type: "human".into(),
        org_id: org.into(),
        authn: OidcSubject {
            issuer: "local://a2a-link-l0".into(),
            subject: principal.into(),
        },
        status: SubjectStatus::Active,
        valid_from: now.into(),
        org_attestation: empty_signature(&org_key_id),
    };
    principal_record.org_attestation = sign_excluding(
        &principal_record,
        &["org_attestation"],
        &org_key,
        &org_key_id,
    )?;

    let mut harness_record = HarnessRecord {
        record_type: "HarnessRecord".into(),
        harness_id: harness.into(),
        owner_principal_id: principal.into(),
        org_id: org.into(),
        signing_keys: vec![public_key_bytes(
            &instance_key_id,
            instance_key.verifying_key().to_bytes(),
        )],
        encryption_keys: vec![PublicKey {
            key_id: format!("{org}-encryption"),
            algorithm: "X25519".into(),
            public_key: a2a_crypto_base64(&encryption.public_key),
            status: a2a_protocol::KeyStatus::Active,
        }],
        key_epoch: 1,
        valid_from: now.into(),
        owner_attestation: OwnerAttestation {
            signer_type: OwnerSignerType::Human,
            signer_id: principal.into(),
            oidc_issuer: None,
            oidc_subject: None,
            statement_hash: String::new(),
            signature: empty_signature(&human_key_id),
        },
        record_signature: None,
    };
    let mut harness_value = serde_json::to_value(&harness_record)?;
    for field in ["owner_attestation", "record_signature"] {
        harness_value
            .as_object_mut()
            .ok_or_else(|| L0Error::State("harness is not an object".into()))?
            .remove(field);
    }
    harness_record.owner_attestation.statement_hash =
        sha256_jcs(&harness_value).map_err(|_| a2a_protocol::ErrorCode::EnvPayloadInvalid)?;
    harness_record.owner_attestation.signature = sign_excluding(
        &harness_record.owner_attestation,
        &["signature"],
        &human_key,
        &human_key_id,
    )?;

    let card_id = format!("cap-{org}-{harness}");
    let expires_at = offset(now, 24 * 60 * 60)?;
    let mut card = CapabilityCard {
        record_type: "CapabilityCard".into(),
        card_id: card_id.clone(),
        network_id: config.network_id.clone(),
        provider: EndpointRef {
            org_id: org.into(),
            harness_id: harness.into(),
            instance_id: instance_id.clone(),
        },
        resource: format!("a2a://{org}.local"),
        actions: vec![Action::Read],
        input_schema_hash: "sha256:l0-input".into(),
        output_schema_hash: "sha256:l0-output".into(),
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        supports_prepare: false,
        supports_compensation: false,
        requires_human_approval: false,
        fence_mode: FenceMode::None,
        supports_authoritative_query: false,
        endpoint: format!("a2a://{org}.local"),
        lease: CapabilityLease {
            issued_at: now.into(),
            expires_at,
            lease_epoch: 1,
        },
        provider_key_id: org_key_id.clone(),
        card_signature: empty_signature(&org_key_id),
    };
    card.card_signature = sign_excluding(&card, &["card_signature"], &org_key, &org_key_id)?;

    write_json(&config_path(dir), &config)?;
    write_json(&principal_path(dir), &principal_record)?;
    write_json(&harness_path(dir), &harness_record)?;
    write_json(&cards_path(dir), &vec![card])?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(receipts_path(dir))?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path(dir))?;

    Ok(L0InitSummary {
        org_id: org.into(),
        principal_id: principal.into(),
        harness_id: harness.into(),
        capability_id: card_id,
        state_dir: dir.to_path_buf(),
    })
}

pub(crate) fn validate_identifier(label: &str, value: &str) -> L0Result<()> {
    let valid = !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains("..")
        && value.len() <= 64
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(L0Error::State(format!(
            "invalid {label} `{value}`: use 1-64 chars of [A-Za-z0-9._-] without `..`"
        )))
    }
}

fn a2a_crypto_base64(bytes: &[u8]) -> String {
    // Ed25519/X25519 public keys are short; a tiny URL-safe base64 encoder
    // keeps the L0 crate free of extra dependencies.
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3f) as usize] as char);
        }
    }
    out
}

pub(crate) fn offset(now: &str, seconds: i64) -> L0Result<String> {
    let parsed = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::State(format!("invalid RFC3339 time `{now}`")))?;
    (parsed + Duration::seconds(seconds))
        .format(&Rfc3339)
        .map_err(|_| L0Error::State("failed to format time".into()))
}

/// Verify and render the locally registered discovery cards.
pub fn find(dir: &Path, format: L0CardFormat) -> L0Result<String> {
    let state = load_state(dir)?;
    let org_verifying = state.org_key.verifying_key();
    for card in &state.cards {
        verify_record(
            card,
            &card.card_signature,
            &["card_signature"],
            &org_verifying,
        )?;
    }
    let keyring = state.keyring();
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| L0Error::State("failed to read clock".into()))?;
    let surface = match crate::surface::load_surface_descriptor(dir)? {
        Some(descriptor) => {
            verify_surface_descriptor(&descriptor, &now, &keyring)?;
            Some(descriptor)
        }
        None => None,
    };
    let value = match format {
        L0CardFormat::Json => serde_json::to_value(&state.cards)?,
        L0CardFormat::A2aAgentCard => {
            let views: Vec<A2aAgentCard> = state
                .cards
                .iter()
                .map(|card| A2aAgentCard::from_capability_card_with_surface(card, surface.as_ref()))
                .collect();
            if views.len() == 1 {
                serde_json::to_value(&views[0])?
            } else {
                serde_json::to_value(views)?
            }
        }
    };
    Ok(serde_json::to_string_pretty(&value)?)
}

pub(crate) fn parse_action(operation: &str) -> L0Result<Action> {
    match operation {
        "resource.read" => Ok(Action::Read),
        "resource.prepare" => Ok(Action::Prepare),
        "resource.commit" => Ok(Action::Commit),
        "resource.compensate" => Ok(Action::Compensate),
        other => Err(L0Error::State(format!(
            "unknown operation `{other}`; expected resource.read"
        ))),
    }
}

/// Execute an A-class read through the real [`LightweightGateway`].
///
/// B/C risk, side effects, or any operation other than `resource.read` are
/// refused before an envelope is built.
pub fn call(
    dir: &Path,
    capability: &str,
    operation: &str,
    resource: &str,
    params: &str,
    now: &str,
) -> L0Result<L0CallSummary> {
    let state = load_state(dir)?;
    let org_verifying = state.org_key.verifying_key();
    let action = parse_action(operation)?;
    let card = state
        .cards
        .iter()
        .find(|card| card.card_id == capability)
        .ok_or_else(|| {
            L0Error::State(format!(
                "capability `{capability}` not found; run `find` to list registered cards"
            ))
        })?;
    verify_record(
        card,
        &card.card_signature,
        &["card_signature"],
        &org_verifying,
    )?;
    if action != Action::Read
        || card.risk_class != RiskClass::A
        || card.side_effect != SideEffect::None
        || card.requires_human_approval
        || !card.actions.contains(&action)
    {
        return Err(L0Error::Unsupported(format!(
            "refusing `{operation}` on `{capability}`: L0 only executes A-class `resource.read`. \
             B/C or side-effecting operations require the L1 dual-human approval path and a \
             CapabilityGrant; discovery cards never authorize execution."
        )));
    }
    if resource != card.resource {
        return Err(L0Error::State(format!(
            "resource `{resource}` is outside capability `{capability}` (bound to `{}`)",
            card.resource
        )));
    }
    let parameters: Value = if params.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(params)
            .map_err(|error| L0Error::State(format!("invalid --params JSON: {error}")))?
    };
    if !parameters.is_object() {
        return Err(L0Error::State("--params must be a JSON object".into()));
    }

    let not_before = offset(now, -60)?;
    let expires_at = offset(now, 300)?;
    let unique = unique_suffix(now);
    let task_id = format!("task-l0-{unique}");
    let trace_id = format!("trace-l0-{unique}");
    let identity = state.identity();
    let endpoint = state.endpoint();
    let constraints = default_a_constraints(&card.resource)?;
    let digest_input = OperationDigestInput {
        digest_domain: DIGEST_DOMAIN.into(),
        normalization_version: "postgres-ledger/v1.0.0".into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        trace_id: trace_id.clone(),
        task_id: task_id.clone(),
        caller: identity.clone(),
        resource_org_id: state.config.org_id.clone(),
        executor: endpoint.clone(),
        resource: card.resource.clone(),
        operation: Action::Read,
        parameters: parameters.clone(),
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        normalized_constraints: constraints.clone(),
        compensation_plan: None,
    };
    let digest = operation_digest(&digest_input)
        .map_err(|_| a2a_protocol::ErrorCode::PolicyDigestInputInvalid)?;

    let mut budget = TraceBudget {
        budget_hash: "sha256:l0-budget".into(),
        max_cost: DecimalString::new("10")
            .map_err(|_| L0Error::State("failed to build trace budget".into()))?,
        currency: None,
        max_effect_count: 1,
        max_affected_upper_bound: 1,
        impact_scope: card.resource.clone(),
        root_signature: empty_signature(&state.config.human_key_id),
    };
    budget.root_signature = sign_excluding(
        &budget,
        &["root_signature"],
        &state.human_key,
        &state.config.human_key_id,
    )?;

    let mut grant = CapabilityGrant {
        record_type: "CapabilityGrant".into(),
        spec_version: SPEC_VERSION.into(),
        capability_id: format!("grant-{unique}"),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        issuer: endpoint.clone(),
        audience: endpoint.clone(),
        subject: identity.clone(),
        resource: card.resource.clone(),
        operation: Action::Read,
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        constraints: constraints.clone(),
        task_id: task_id.clone(),
        trace_budget_hash: budget.budget_hash.clone(),
        operation_digest: digest,
        approval_refs: vec![],
        dual_control_group_id: None,
        revocation_epochs: RevocationEpochPair {
            caller_org: RevocationEpoch {
                org_id: state.config.org_id.clone(),
                epoch: 1,
            },
            resource_org: RevocationEpoch {
                org_id: state.config.org_id.clone(),
                epoch: 1,
            },
        },
        revocation_proofs: vec![],
        execution_fence: None,
        single_use: false,
        nonce: format!("grant-nonce-{unique}"),
        not_before: not_before.clone(),
        expires_at: expires_at.clone(),
        parent_capability_id: None,
        issuer_signature: empty_signature(&state.config.org_key_id),
    };
    grant.issuer_signature = sign_excluding(
        &grant,
        &["issuer_signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;

    let request = DecisionRequest {
        record_type: "DecisionRequest".into(),
        network_id: state.config.network_id.clone(),
        task_id: task_id.clone(),
        trace_id: trace_id.clone(),
        requester: identity.clone(),
        resource_org_id: state.config.org_id.clone(),
        resource: card.resource.clone(),
        operation: Action::Read,
        parameters: parameters.clone(),
        trace_budget: budget,
        impact_checkpoint: None,
        parent_capability_id: None,
    };

    let lease = build_signed_lease(&state, &not_before, &expires_at)?;

    let message_id = format!("message-l0-{unique}");
    let mut envelope = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        message_id: message_id.clone(),
        message_type: "task.offer".into(),
        trace_id: trace_id.clone(),
        causation_id: None,
        parent_envelope_hash: None,
        sender: identity.clone(),
        recipient: endpoint.clone(),
        issued_at: not_before.clone(),
        expires_at: expires_at.clone(),
        deadline: offset(now, 240)?,
        nonce: format!("nonce-{unique}"),
        idempotency_key: format!("idem-{unique}"),
        hop: Hop {
            remaining: 4,
            path_hash: vec![],
        },
        capability_id: Some(grant.capability_id.clone()),
        payload: EncryptedPayload {
            media_type: String::new(),
            encryption: HpkeEncryption {
                algorithm: String::new(),
                suite: String::new(),
                recipient_key_id: format!("{}-encryption", state.config.org_id),
                encapsulated_key: String::new(),
                aad_hash: String::new(),
            },
            ciphertext: String::new(),
            plaintext_hash: String::new(),
        },
        critical_extensions: vec![],
        signature: empty_signature(&state.config.instance_key_id),
    };
    envelope = seal_and_sign_envelope(
        envelope,
        &serde_json::to_vec(&request)?,
        &state.encryption_public,
        &state.instance_key,
        &state.config.instance_key_id,
    )?;
    let wire = encode_envelope(&envelope)?;

    let mut resource_policy = SignedResourcePolicy {
        org_id: state.config.org_id.clone(),
        policy_hash: "sha256:l0-policy".into(),
        allowed_callbacks: vec![],
        signature: empty_signature(&state.config.org_key_id),
    };
    resource_policy.signature = sign_excluding(
        &resource_policy,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;

    let keyring = state.keyring();
    let previous = audit_resume(dir)?;
    let mut gateway = LightweightGateway::new(state.config.org_id.clone());
    if let Some((hash, sequence)) = previous {
        gateway.resume_audit_chain(Some(hash), sequence);
    }
    let challenge =
        RevocationChallenge::new(format!("local-{unique}-{:016x}", rand08::random::<u64>()))
            .map_err(|_| L0Error::State("failed to generate revocation challenge".into()))?;
    let oracle = LocalSelfRevocationOracle {
        org_id: &state.config.org_id,
        network_id: &state.config.network_id,
        org_key: &state.org_key,
        now,
    };
    let mut revocation = PrecommitRevocationGuard::default();
    let outcome = futures_block(gateway.execute(
        LightweightExecution {
            wire: &wire,
            preverified: None,
            sender_verifying_key: &state.instance_key.verifying_key(),
            recipient_private_key: state.encryption_private.as_slice(),
            keyring: &keyring,
            ownership: crate::OwnershipContext {
                principal: &state.principal,
                harness: &state.harness,
                lease: &lease,
            },
            resource_signing_key: &state.org_key,
            resource_key_id: &state.config.org_key_id,
            actor: identity,
            grant: &grant,
            digest_input: &digest_input,
            parent: None,
            resource_policy: &resource_policy,
            now,
            proof_provenance: None,
        },
        &oracle,
        &mut revocation,
        &challenge,
        |parameters| {
            Ok(json!({
                "status": "ok",
                "capability": capability,
                "operation": "resource.read",
                "resource": resource,
                "parameters": parameters,
            }))
        },
    ))?;

    append_line(&receipts_path(dir), &serde_json::to_vec(&outcome.receipt)?)?;
    for event in &outcome.audit_events {
        append_audit_event(dir, event)?;
    }

    Ok(L0CallSummary {
        capability_id: capability.into(),
        operation: operation.into(),
        resource: resource.into(),
        task_id,
        receipt: outcome.receipt,
        result: outcome.result,
    })
}

struct LocalSelfRevocationOracle<'a> {
    org_id: &'a str,
    network_id: &'a str,
    org_key: &'a SigningKey,
    now: &'a str,
}

#[async_trait]
impl OnlineRevocationOracle for LocalSelfRevocationOracle<'_> {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, a2a_protocol::ErrorCode> {
        if issuer_org_id != self.org_id || challenge.is_empty() {
            return Err(a2a_protocol::ErrorCode::IdRevocationStateStale);
        }
        let issued_at =
            offset(self.now, -1).map_err(|_| a2a_protocol::ErrorCode::EnvPayloadInvalid)?;
        let expires_at =
            offset(self.now, 60).map_err(|_| a2a_protocol::ErrorCode::EnvPayloadInvalid)?;
        let key_id = format!("{}-root", self.org_id);
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("proof-local-{}-{subject_id}-{challenge}", self.org_id),
            network_id: self.network_id.into(),
            issuer_org_id: self.org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status: SubjectStatus::Active,
            revocation_epoch: 1,
            as_of: issued_at,
            expires_at,
            nonce: challenge.into(),
            signature: empty_signature(&key_id),
        };
        proof.signature = sign_excluding(&proof, &["signature"], self.org_key, &key_id)
            .map_err(|_| a2a_protocol::ErrorCode::IdRevocationStateStale)?;
        Ok(proof)
    }
}

fn futures_block<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("revocation runtime")
        .block_on(future)
}

pub(crate) fn unique_suffix(now: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let stamp: String = now
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    format!("{stamp}-{nanos:x}-{seq}")
}

pub(crate) fn append_line(path: &Path, bytes: &[u8]) -> L0Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct AuditTail {
    version: u32,
    events: u64,
    last_event_hash: Option<String>,
    file_len: u64,
}

fn audit_tail_path(dir: &Path) -> PathBuf {
    dir.join("audit.tail.json")
}

fn write_audit_tail(dir: &Path, tail: &AuditTail) -> L0Result<()> {
    let bytes = serde_json::to_vec(tail)?;
    write_atomic_file(&audit_tail_path(dir), &bytes)?;
    Ok(())
}

/// Write `bytes` to a uniquely named sibling temp file, fsync it, then replace
/// `target` atomically. The temp file is removed on any failure.
pub(crate) fn write_atomic_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_file_inner(target, bytes, false)
}

pub(crate) fn write_atomic_file_restricted(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_file_inner(target, bytes, true)
}

fn write_atomic_file_inner(target: &Path, bytes: &[u8], restricted: bool) -> std::io::Result<()> {
    use std::io::Write;
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let temporary = parent.join(format!(
        ".{name}.{}.{:016x}.tmp",
        std::process::id(),
        rand08::random::<u64>()
    ));
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if restricted {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        replace_file(&temporary, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    let _ = restricted;
    result
}

/// Replace `target` with `source`. On Unix this is a single atomic rename. On
/// Windows, sharing violations are retried with backoff and the existing
/// target is never removed before the replacement is ready: the fallback for
/// non-replacing filesystems renames the old target to a unique backup, moves
/// the new file in, and rolls the backup back on failure.
pub(crate) fn replace_file(source: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(source, target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::metadata(target).is_ok_and(|metadata| metadata.is_file()) {
                return Err(error);
            }
            replace_file_with_backup(source, target)
        }
        #[cfg(windows)]
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            let mut last_error = error;
            for attempt in 1..=20u64 {
                std::thread::sleep(std::time::Duration::from_millis(5 * attempt));
                match fs::rename(source, target) {
                    Ok(()) => return Ok(()),
                    Err(retry_error)
                        if retry_error.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        last_error = retry_error;
                    }
                    Err(retry_error) => return Err(retry_error),
                }
            }
            Err(last_error)
        }
        Err(error) => Err(error),
    }
}

fn replace_file_with_backup(source: &Path, target: &Path) -> std::io::Result<()> {
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let backup = parent.join(format!(
        ".{name}.{}.{:016x}.bak",
        std::process::id(),
        rand08::random::<u64>()
    ));
    fs::rename(target, &backup)?;
    match fs::rename(source, target) {
        Ok(()) => {
            let _ = fs::remove_file(&backup);
            Ok(())
        }
        Err(error) => {
            let _ = fs::rename(&backup, target);
            Err(error)
        }
    }
}

/// Append one signed audit event and update the constant-time tail pointer.
/// The pointer is only a resume hint; `audit --verify` still validates every
/// event and the full hash/signature chain.
pub(crate) fn append_audit_event(dir: &Path, event: &AuditEvent) -> L0Result<()> {
    let previous = audit_resume(dir)?;
    if event.previous_event_hash != previous.as_ref().map(|(hash, _)| hash.clone()) {
        return Err(L0Error::State(
            "audit chain mismatch while appending event".into(),
        ));
    }
    let bytes = serde_json::to_vec(event)?;
    let hash = sha256_jcs(event).map_err(|_| a2a_protocol::ErrorCode::AuditWriteFailed)?;
    append_line(&audit_path(dir), &bytes)?;
    let file_len = fs::metadata(audit_path(dir))?.len();
    write_audit_tail(
        dir,
        &AuditTail {
            version: 1,
            events: previous.map(|(_, sequence)| sequence).unwrap_or(0) + 1,
            last_event_hash: Some(hash),
            file_len,
        },
    )
}

fn read_events(dir: &Path) -> L0Result<Vec<AuditEvent>> {
    let text = fs::read_to_string(audit_path(dir)).unwrap_or_default();
    let mut events = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        events.push(serde_json::from_str(line)?);
    }
    Ok(events)
}

/// Show the local audit log and, with `verify`, validate every Ed25519
/// signature plus the `previous_event_hash` chain (tamper is detectable).
pub fn audit(dir: &Path, verify: bool) -> L0Result<(L0AuditSummary, Vec<AuditEvent>)> {
    let state = load_state(dir)?;
    let org_verifying = state.org_key.verifying_key();
    let events = read_events(dir)?;
    let mut previous: Option<String> = None;
    for (index, event) in events.iter().enumerate() {
        if event.previous_event_hash != previous {
            return Err(L0Error::State(format!(
                "audit chain broken at event {index}: previous_event_hash does not match"
            )));
        }
        if verify {
            verify_record(event, &event.signature, &["signature"], &org_verifying)?;
        }
        previous = Some(sha256_jcs(event).map_err(|_| a2a_protocol::ErrorCode::AuditWriteFailed)?);
    }
    Ok((
        L0AuditSummary {
            events: events.len(),
            last_event_hash: previous,
            verified: verify,
        },
        events,
    ))
}

pub(crate) fn default_a_constraints(resource: &str) -> L0Result<NormalizedConstraints> {
    Ok(NormalizedConstraints {
        max_cost: DecimalString::new("10")
            .map_err(|_| L0Error::State("failed to build default constraints".into()))?,
        currency: None,
        max_effect_count: 1,
        rate_limit: RateLimit {
            count: 100,
            window_seconds: 60,
        },
        data_scope: resource.to_string(),
        regions: vec!["local".into()],
        max_delegation_depth: 0,
    })
}

pub(crate) fn build_signed_lease(
    state: &LoadedState,
    issued_at: &str,
    expires_at: &str,
) -> L0Result<InstanceLease> {
    let mut lease = InstanceLease {
        record_type: "InstanceLease".into(),
        instance_id: state.config.instance_id.clone(),
        harness_id: state.config.harness_id.clone(),
        device_public_key_hash: format!("sha256:{}", state.config.instance_id),
        instance_public_key: public_key_bytes(
            &state.config.instance_key_id,
            state.instance_key.verifying_key().to_bytes(),
        ),
        issued_at: issued_at.to_string(),
        expires_at: expires_at.to_string(),
        lease_epoch: 1,
        harness_signature: empty_signature(&state.config.instance_key_id),
    };
    lease.harness_signature = sign_excluding(
        &lease,
        &["harness_signature"],
        &state.instance_key,
        &state.config.instance_key_id,
    )?;
    Ok(lease)
}

/// Resume the audit chain from the sidecar tail pointer in O(1). If the
/// sidecar is missing or its recorded file length does not match the log, fall
/// back to a full scan and rebuild it.
pub(crate) fn audit_resume(dir: &Path) -> L0Result<Option<(String, u64)>> {
    let log_path = audit_path(dir);
    let log_len = match fs::metadata(&log_path) {
        Ok(meta) => meta.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if let Ok(raw) = fs::read_to_string(audit_tail_path(dir)) {
        if let Ok(tail) = serde_json::from_str::<AuditTail>(&raw) {
            if tail.version == 1 && tail.file_len == log_len {
                return match (tail.events, tail.last_event_hash) {
                    (0, _) => Ok(None),
                    (events, Some(hash)) if events > 0 => Ok(Some((hash, events))),
                    _ => Err(L0Error::State("invalid audit tail pointer".into())),
                };
            }
        }
    }
    let events = read_events(dir)?;
    let last = match events.last() {
        Some(event) => Some((
            sha256_jcs(event).map_err(|_| a2a_protocol::ErrorCode::AuditWriteFailed)?,
            events.len() as u64,
        )),
        None => None,
    };
    write_audit_tail(
        dir,
        &AuditTail {
            version: 1,
            events: events.len() as u64,
            last_event_hash: last.as_ref().map(|(hash, _)| hash.clone()),
            file_len: log_len,
        },
    )?;
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_private_key_bytes_are_zeroize_on_drop() {
        assert!(std::mem::needs_drop::<PrivateKeyBytes>());
        let mut secret = PrivateKeyBytes(vec![0x5Au8; 32]);
        assert_eq!(secret.as_slice(), &[0x5Au8; 32]);
        secret.zeroize();
        assert!(secret.as_slice().is_empty());
    }

    #[test]
    fn audit_tail_resume_is_o1_and_falls_back_to_full_scan() {
        let dir =
            std::env::temp_dir().join(format!("a2a-l0-audit-tail-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut previous: Option<String> = None;
        let append_start = std::time::Instant::now();
        for index in 0..10_000u64 {
            let event = AuditEvent {
                record_type: "AuditEvent".into(),
                catalog_version: "a2a-audit/v0.2.1".into(),
                event_id: format!("event-{index}"),
                network_id: "a2a-l0-local".into(),
                trace_id: format!("trace-{index}"),
                task_id: Some(format!("task-{index}")),
                event_name: "task.completed".into(),
                actor: IdentityChain {
                    org_id: "org-a".into(),
                    principal_id: "alice".into(),
                    harness_id: "harness-a".into(),
                    instance_id: "instance-harness-a".into(),
                    key_epoch: 1,
                },
                occurred_at: "2026-12-16T10:00:00Z".into(),
                event_payload_hash: format!("sha256:{index:064x}"),
                previous_event_hash: previous.clone(),
                retention_class: "standard".into(),
                signature: Signature {
                    key_id: "org-a-root".into(),
                    algorithm: "Ed25519".into(),
                    value: String::new(),
                },
            };
            append_audit_event(&dir, &event).unwrap();
            previous = Some(sha256_jcs(&event).unwrap());
        }
        let append_elapsed = append_start.elapsed();

        let resume_start = std::time::Instant::now();
        let resumed = audit_resume(&dir).unwrap();
        let resume_elapsed = resume_start.elapsed();
        assert_eq!(resumed, Some((previous.clone().unwrap(), 10_000)));
        let tail: AuditTail =
            serde_json::from_str(&fs::read_to_string(audit_tail_path(&dir)).unwrap()).unwrap();
        assert_eq!(tail.events, 10_000);
        assert_eq!(tail.file_len, fs::metadata(audit_path(&dir)).unwrap().len());

        let scan_start = std::time::Instant::now();
        let full = read_events(&dir).unwrap();
        let scan_elapsed = scan_start.elapsed();
        assert_eq!(full.len(), 10_000);

        fs::remove_file(audit_tail_path(&dir)).unwrap();
        let rebuilt = audit_resume(&dir).unwrap();
        assert_eq!(rebuilt, Some((previous.unwrap(), 10_000)));
        eprintln!(
            "audit_10k append={append_elapsed:?} tail_resume={resume_elapsed:?} full_scan={scan_elapsed:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn replace_file_overwrites_existing_target() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-replace-file-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.json");
        let source = dir.join("source.tmp");
        fs::write(&target, b"old").unwrap();
        fs::write(&source, b"new").unwrap();
        replace_file(&source, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(!source.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_file_uses_unique_temp_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-write-atomic-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        fs::write(&target, b"old").unwrap();
        write_atomic_file(&target, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .filter(|name| name != "state.json")
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_file_backup_fallback_restores_target_on_failure() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-replace-backup-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        let missing_source = dir.join("missing.tmp");
        fs::write(&target, b"old").unwrap();
        assert!(replace_file_with_backup(&missing_source, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("state.json")]);
        let _ = fs::remove_dir_all(&dir);
    }
}

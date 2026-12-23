use crate::l0::{L0Error, L0Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand08::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const PLAINTEXT_LEN: usize = KEY_LEN * 4;
const KEYSTORE_VERSION: u32 = 1;
const KDF_NAME: &str = "scrypt";
const BACKEND_NAME: &str = "local-encrypted-scrypt-chacha20poly1305";
pub const DEFAULT_PASSPHRASE_ENV: &str = "A2A_KEY_PASSPHRASE";
pub const PASSPHRASE_ENV_SELECTOR: &str = "A2A_KEY_PASSPHRASE_ENV";
pub const KEYSTORE_FILE: &str = "keystore.json";

const fn default_log_n() -> u8 {
    if cfg!(debug_assertions) {
        10
    } else {
        15
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScryptParams {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl Default for ScryptParams {
    fn default() -> Self {
        Self {
            log_n: default_log_n(),
            r: 8,
            p: 1,
        }
    }
}

impl ScryptParams {
    fn validate(self) -> L0Result<Self> {
        if self.log_n == 0
            || self.log_n > 20
            || self.r == 0
            || self.r > 32
            || self.p == 0
            || self.p > 16
        {
            return Err(L0Error::State(
                "invalid scrypt parameters in private key keystore".into(),
            ));
        }
        Ok(self)
    }
}

pub struct KeyStoreContext<'a> {
    pub org_id: &'a str,
    pub network_id: &'a str,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StoredKeys {
    org: [u8; KEY_LEN],
    human: [u8; KEY_LEN],
    instance: [u8; KEY_LEN],
    encryption: [u8; KEY_LEN],
}

impl StoredKeys {
    pub(crate) fn new(
        org: [u8; KEY_LEN],
        human: [u8; KEY_LEN],
        instance: [u8; KEY_LEN],
        encryption: [u8; KEY_LEN],
    ) -> Self {
        Self {
            org,
            human,
            instance,
            encryption,
        }
    }

    pub fn org_key(&self) -> SigningKey {
        signing_key_from_seed(self.org)
    }

    pub fn human_key(&self) -> SigningKey {
        signing_key_from_seed(self.human)
    }

    pub fn instance_key(&self) -> SigningKey {
        signing_key_from_seed(self.instance)
    }

    pub fn encryption_private(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.encryption.to_vec())
    }

    fn plaintext(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN));
        bytes.extend_from_slice(&self.org);
        bytes.extend_from_slice(&self.human);
        bytes.extend_from_slice(&self.instance);
        bytes.extend_from_slice(&self.encryption);
        bytes
    }

    fn from_plaintext(bytes: &[u8]) -> L0Result<Self> {
        if bytes.len() != PLAINTEXT_LEN {
            return Err(L0Error::State(
                "invalid private key keystore plaintext length".into(),
            ));
        }
        let mut org = [0u8; KEY_LEN];
        let mut human = [0u8; KEY_LEN];
        let mut instance = [0u8; KEY_LEN];
        let mut encryption = [0u8; KEY_LEN];
        org.copy_from_slice(&bytes[0..32]);
        human.copy_from_slice(&bytes[32..64]);
        instance.copy_from_slice(&bytes[64..96]);
        encryption.copy_from_slice(&bytes[96..128]);
        Ok(Self::new(org, human, instance, encryption))
    }
}

fn signing_key_from_seed(seed: [u8; KEY_LEN]) -> SigningKey {
    let seed = Zeroizing::new(seed);
    SigningKey::from_bytes(&seed)
}

pub trait KeyStore: Send + Sync {
    fn backend_name(&self) -> &str;
    fn load(&self, dir: &Path, context: &KeyStoreContext<'_>) -> L0Result<StoredKeys>;
    fn save(&self, dir: &Path, context: &KeyStoreContext<'_>, keys: &StoredKeys) -> L0Result<()>;
}

#[derive(Debug, Clone, Default)]
pub struct LocalEncryptedKeyStore {
    params: ScryptParams,
}

impl LocalEncryptedKeyStore {
    pub fn new(params: ScryptParams) -> L0Result<Self> {
        Ok(Self {
            params: params.validate()?,
        })
    }

    fn aad(&self, context: &KeyStoreContext<'_>) -> String {
        format!(
            "a2a-keystore/v1/{}|org={}|network={}",
            self.backend_name(),
            context.org_id,
            context.network_id
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeystoreEnvelope {
    version: u32,
    backend: String,
    kdf: String,
    log_n: u8,
    r: u32,
    p: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

impl KeyStore for LocalEncryptedKeyStore {
    fn backend_name(&self) -> &str {
        BACKEND_NAME
    }

    fn load(&self, dir: &Path, context: &KeyStoreContext<'_>) -> L0Result<StoredKeys> {
        if legacy_key_paths(dir).iter().any(|path| path.exists()) {
            return Err(L0Error::State(format!(
                "legacy plaintext private keys detected in {}; run `a2a-node --state-dir {} keys migrate --passphrase-env {}` before loading state",
                dir.join("keys").display(),
                dir.display(),
                DEFAULT_PASSPHRASE_ENV
            )));
        }
        self.load_encrypted_only(dir, context)
    }

    fn save(&self, dir: &Path, context: &KeyStoreContext<'_>, keys: &StoredKeys) -> L0Result<()> {
        let passphrase = key_passphrase()?;
        self.save_with_passphrase(dir, context, keys, passphrase.as_bytes())
    }
}

impl LocalEncryptedKeyStore {
    pub(crate) fn load_encrypted_only(
        &self,
        dir: &Path,
        context: &KeyStoreContext<'_>,
    ) -> L0Result<StoredKeys> {
        let passphrase = key_passphrase()?;
        self.load_with_passphrase(dir, context, passphrase.as_bytes())
    }

    pub fn load_with_passphrase(
        &self,
        dir: &Path,
        context: &KeyStoreContext<'_>,
        passphrase: &[u8],
    ) -> L0Result<StoredKeys> {
        if passphrase.is_empty() {
            return Err(L0Error::State(
                "private key passphrase must not be empty".into(),
            ));
        }
        let path = keystore_path(dir);
        if !path.exists() {
            return Err(L0Error::State(format!(
                "private key keystore missing at {}",
                path.display()
            )));
        }
        let raw = fs::read_to_string(&path)?;
        let envelope: KeystoreEnvelope = serde_json::from_str(&raw)
            .map_err(|_| L0Error::State("private key keystore is malformed".into()))?;
        if envelope.version != KEYSTORE_VERSION
            || envelope.backend != self.backend_name()
            || envelope.kdf != KDF_NAME
        {
            return Err(L0Error::State(
                "unsupported private key keystore version, backend, or KDF".into(),
            ));
        }
        let params = ScryptParams {
            log_n: envelope.log_n,
            r: envelope.r,
            p: envelope.p,
        }
        .validate()?;
        let salt = STANDARD
            .decode(&envelope.salt)
            .map_err(|_| L0Error::State("invalid keystore salt encoding".into()))?;
        if salt.len() != SALT_LEN {
            return Err(L0Error::State("invalid keystore salt length".into()));
        }
        let nonce_bytes = STANDARD
            .decode(&envelope.nonce)
            .map_err(|_| L0Error::State("invalid keystore nonce encoding".into()))?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(L0Error::State("invalid keystore nonce length".into()));
        }
        let ciphertext = STANDARD
            .decode(&envelope.ciphertext)
            .map_err(|_| L0Error::State("invalid keystore ciphertext encoding".into()))?;
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        scrypt(
            passphrase,
            &salt,
            params.log_n,
            params.r,
            params.p,
            &mut *derived,
        )?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: self.aad(context).as_bytes(),
                    },
                )
                .map_err(|_| {
                    L0Error::State(
                        "private key keystore authentication failed: wrong passphrase or tampered keystore"
                            .into(),
                    )
                })?,
        );
        StoredKeys::from_plaintext(&plaintext)
    }

    pub fn save_with_passphrase(
        &self,
        dir: &Path,
        context: &KeyStoreContext<'_>,
        keys: &StoredKeys,
        passphrase: &[u8],
    ) -> L0Result<()> {
        if passphrase.is_empty() {
            return Err(L0Error::State(
                "private key passphrase must not be empty".into(),
            ));
        }
        let params = self.params.validate()?;
        let mut salt = [0u8; SALT_LEN];
        rand08::rngs::OsRng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand08::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        scrypt(
            passphrase,
            &salt,
            params.log_n,
            params.r,
            params.p,
            &mut *derived,
        )?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived));
        let plaintext = keys.plaintext();
        let ciphertext = Zeroizing::new(
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &plaintext,
                        aad: self.aad(context).as_bytes(),
                    },
                )
                .map_err(|_| L0Error::State("failed to encrypt private keys".into()))?,
        );
        let envelope = KeystoreEnvelope {
            version: KEYSTORE_VERSION,
            backend: self.backend_name().into(),
            kdf: KDF_NAME.into(),
            log_n: params.log_n,
            r: params.r,
            p: params.p,
            salt: STANDARD.encode(salt),
            nonce: STANDARD.encode(nonce_bytes),
            ciphertext: STANDARD.encode(&*ciphertext),
        };
        let encoded = Zeroizing::new(serde_json::to_vec_pretty(&envelope)?);
        let keys_dir = dir.join("keys");
        fs::create_dir_all(&keys_dir)?;
        crate::l0::restrict_dir(dir)?;
        crate::l0::restrict_dir(&keys_dir)?;
        let path = keystore_path(dir);
        let unique = rand08::random::<u64>();
        let tmp = keys_dir.join(format!(
            ".{KEYSTORE_FILE}.tmp-{}-{unique:x}",
            std::process::id()
        ));
        write_atomic_private(&tmp, &path, &encoded)?;
        Ok(())
    }
}

fn write_atomic_private(tmp: &Path, final_path: &Path, bytes: &[u8]) -> L0Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)?;
        let result = file.write_all(bytes).and_then(|_| file.sync_all());
        if let Err(error) = result {
            let _ = fs::remove_file(tmp);
            return Err(error.into());
        }
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)?;
        let result = file.write_all(bytes).and_then(|_| file.sync_all());
        if let Err(error) = result {
            let _ = fs::remove_file(tmp);
            return Err(error.into());
        }
    }
    if let Err(error) = crate::l0::replace_file(tmp, final_path) {
        let _ = fs::remove_file(tmp);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(final_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn keystore_path(dir: &Path) -> PathBuf {
    dir.join("keys").join(KEYSTORE_FILE)
}

pub fn legacy_key_paths(dir: &Path) -> [PathBuf; 4] {
    ["org", "human", "instance", "encryption"]
        .map(|name| dir.join("keys").join(format!("{name}.key")))
}

pub fn key_passphrase() -> L0Result<Zeroizing<String>> {
    let selector = std::env::var(PASSPHRASE_ENV_SELECTOR)
        .ok()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PASSPHRASE_ENV.to_string());
    key_passphrase_from_env(&selector)
}

pub fn key_passphrase_from_env(selector: &str) -> L0Result<Zeroizing<String>> {
    if selector.is_empty()
        || !selector
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return Err(L0Error::State(format!(
            "invalid passphrase environment selector `{selector}`"
        )));
    }
    let passphrase = std::env::var(selector).map_err(|_| {
        L0Error::State(format!(
            "private key passphrase not set; export {selector}=<secret> (or select another env var with --passphrase-env)"
        ))
    })?;
    if passphrase.is_empty() {
        return Err(L0Error::State(format!(
            "private key passphrase environment variable {selector} is empty"
        )));
    }
    Ok(Zeroizing::new(passphrase))
}

type HmacSha256 = Hmac<Sha256>;

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_index: u32 = 1;
    let mut offset = 0usize;
    while offset < out.len() {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(password).expect("hmac accepts any key length");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        let mut t = Zeroizing::new(*u);
        for _ in 1..iterations {
            let mut mac =
                <HmacSha256 as Mac>::new_from_slice(password).expect("hmac accepts any key length");
            mac.update(&*u);
            *u = mac.finalize().into_bytes().into();
            for (left, right) in t.iter_mut().zip(u.iter()) {
                *left ^= *right;
            }
        }
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index = block_index.wrapping_add(1);
    }
}

pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    out: &mut [u8],
) -> L0Result<()> {
    let params = ScryptParams { log_n, r, p }.validate()?;
    let r_usize = params.r as usize;
    let p_usize = params.p as usize;
    let block_len = 128usize
        .checked_mul(r_usize)
        .ok_or_else(|| L0Error::State("scrypt block too large".into()))?;
    let total = block_len
        .checked_mul(p_usize)
        .ok_or_else(|| L0Error::State("scrypt parameters too large".into()))?;
    let mut b = Zeroizing::new(vec![0u8; total]);
    pbkdf2_sha256(password, salt, 1, &mut b);
    for chunk in b.chunks_exact_mut(block_len) {
        romix(chunk, params.log_n, r_usize)?;
    }
    pbkdf2_sha256(password, &b, 1, out);
    Ok(())
}

fn romix(block: &mut [u8], log_n: u8, r: usize) -> L0Result<()> {
    let n = 1usize << log_n;
    let block_len = 128 * r;
    if block.len() != block_len {
        return Err(L0Error::State("invalid scrypt block length".into()));
    }
    let mut v = Zeroizing::new(vec![0u8; block_len * n]);
    let mut x = Zeroizing::new(block.to_vec());
    for index in 0..n {
        v[index * block_len..(index + 1) * block_len].copy_from_slice(&x);
        block_mix(&mut x, r);
    }
    let mut integer_bytes = Zeroizing::new([0u8; 8]);
    for _ in 0..n {
        let offset = (2 * r - 1) * 64;
        integer_bytes.copy_from_slice(&x[offset..offset + 8]);
        let j = (u64::from_le_bytes(*integer_bytes) as usize) & (n - 1);
        let selected = &v[j * block_len..(j + 1) * block_len];
        for (target, source) in x.iter_mut().zip(selected.iter()) {
            *target ^= *source;
        }
        block_mix(&mut x, r);
    }
    block.copy_from_slice(&x);
    Ok(())
}

fn block_mix(block: &mut [u8], r: usize) {
    let mut x = Zeroizing::new([0u32; 16]);
    let mut y = Zeroizing::new(vec![0u32; 32 * r]);
    let last = (2 * r - 1) * 64;
    for (word, chunk) in x.iter_mut().zip(block[last..last + 64].chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().expect("four bytes"));
    }
    for index in 0..2 * r {
        let offset = index * 64;
        for (word_index, word) in x.iter_mut().enumerate() {
            let chunk = &block[offset + word_index * 4..offset + word_index * 4 + 4];
            *word ^= u32::from_le_bytes(chunk.try_into().expect("four bytes"));
        }
        *x = salsa20_8(*x);
        y[index * 16..(index + 1) * 16].copy_from_slice(&*x);
    }
    for index in 0..r {
        let even = &y[(2 * index) * 16..(2 * index + 1) * 16];
        let odd = &y[(2 * index + 1) * 16..(2 * index + 2) * 16];
        for (word_index, word) in even.iter().enumerate() {
            let dest = (index * 16 + word_index) * 4;
            block[dest..dest + 4].copy_from_slice(&word.to_le_bytes());
        }
        for (word_index, word) in odd.iter().enumerate() {
            let dest = ((r + index) * 16 + word_index) * 4;
            block[dest..dest + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
}

fn salsa20_8(mut x: [u32; 16]) -> [u32; 16] {
    let initial = x;
    macro_rules! quarter {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$b] ^= x[$a].wrapping_add(x[$d]).rotate_left(7);
            x[$c] ^= x[$b].wrapping_add(x[$a]).rotate_left(9);
            x[$d] ^= x[$c].wrapping_add(x[$b]).rotate_left(13);
            x[$a] ^= x[$d].wrapping_add(x[$c]).rotate_left(18);
        };
    }
    for _ in 0..4 {
        quarter!(0, 4, 8, 12);
        quarter!(5, 9, 13, 1);
        quarter!(10, 14, 2, 6);
        quarter!(15, 3, 7, 11);
        quarter!(0, 1, 2, 3);
        quarter!(5, 6, 7, 4);
        quarter!(10, 11, 8, 9);
        quarter!(15, 12, 13, 14);
    }
    for (word, original) in x.iter_mut().zip(initial.iter()) {
        *word = word.wrapping_add(*original);
    }
    x
}

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn scrypt_matches_rfc_7914_vectors() {
        let mut out = [0u8; 64];
        scrypt(b"", b"", 4, 1, 1, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );
        scrypt(b"password", b"NaCl", 10, 8, 16, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
             2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );
    }

    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "a2a-keystore-test-{label}-{}-{}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_keys() -> StoredKeys {
        StoredKeys::new([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32])
    }

    #[test]
    fn encrypts_roundtrips_and_rejects_tamper_and_wrong_passphrase() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var(DEFAULT_PASSPHRASE_ENV, "correct horse battery staple");
        let dir = test_dir("roundtrip");
        let store = LocalEncryptedKeyStore::new(ScryptParams {
            log_n: 8,
            r: 8,
            p: 1,
        })
        .unwrap();
        let context = KeyStoreContext {
            org_id: "org-a",
            network_id: "network-a",
        };
        let keys = sample_keys();
        store.save(&dir, &context, &keys).unwrap();
        let raw = fs::read_to_string(keystore_path(&dir)).unwrap();
        for secret in ["010101", "020202", "030303", "040404"] {
            assert!(!raw.contains(secret));
        }
        let loaded = store.load(&dir, &context).unwrap();
        assert_eq!(loaded.org, [1u8; 32]);
        assert_eq!(loaded.encryption, [4u8; 32]);

        let wrong_context = KeyStoreContext {
            org_id: "org-b",
            network_id: "network-a",
        };
        assert!(store.load(&dir, &wrong_context).is_err());

        std::env::set_var(DEFAULT_PASSPHRASE_ENV, "wrong passphrase");
        assert!(store.load(&dir, &context).is_err());
        std::env::set_var(DEFAULT_PASSPHRASE_ENV, "correct horse battery staple");

        let mut envelope: KeystoreEnvelope =
            serde_json::from_str(&fs::read_to_string(keystore_path(&dir)).unwrap()).unwrap();
        let mut cipher = STANDARD.decode(&envelope.ciphertext).unwrap();
        cipher[0] ^= 0x80;
        envelope.ciphertext = STANDARD.encode(cipher);
        fs::write(
            keystore_path(&dir),
            serde_json::to_vec_pretty(&envelope).unwrap(),
        )
        .unwrap();
        assert!(store.load(&dir, &context).is_err());
        std::env::remove_var(DEFAULT_PASSPHRASE_ENV);
    }

    #[test]
    fn legacy_plaintext_detection_fails_closed_with_migration_guidance() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var(DEFAULT_PASSPHRASE_ENV, "passphrase");
        let dir = test_dir("legacy");
        fs::create_dir_all(dir.join("keys")).unwrap();
        let path = legacy_key_paths(&dir)[0].clone();
        fs::write(&path, "00").unwrap();
        let store = LocalEncryptedKeyStore::default();
        let err = store
            .load(
                &dir,
                &KeyStoreContext {
                    org_id: "org-a",
                    network_id: "network-a",
                },
            )
            .err()
            .unwrap();
        assert!(err.to_string().contains("keys migrate"));
        std::env::remove_var(DEFAULT_PASSPHRASE_ENV);
    }
}

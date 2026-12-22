use crate::codec::{open_envelope, VerifiedEnvelope, MAX_ENVELOPE_BYTES};
use a2a_protocol::Envelope;
use a2a_protocol::ErrorCode;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

const DEFAULT_TTL_SECONDS: i64 = 3600;
const DEFAULT_MAX_ENTRIES: usize = 10_000;
const WAL_VERSION: u8 = 1;
const MAX_WAL_RECORD_BYTES: usize = 1024;
const COMPACTION_MIN_RECORDS: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    pub message_id: String,
    pub result: String,
    pub cached: bool,
}

#[derive(Debug, Clone)]
struct CachedDelivery {
    nonce_key: String,
    message_id_hash: String,
    wire_hash: String,
    blob_file: String,
    result_len: u64,
    inserted_at: OffsetDateTime,
    inline_result: Option<String>,
}

#[derive(Debug, Clone)]
struct SeenNonce {
    message_id_hash: String,
    inserted_at: OffsetDateTime,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalRecord {
    v: u8,
    delivery_key: String,
    nonce_key: String,
    message_id_hash: String,
    wire_hash: String,
    blob_file: String,
    result_len: u64,
    inserted_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredResponse {
    message_id: String,
    result: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn key_hash(domain: &[u8], sender: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0u8]);
    hasher.update(sender.as_bytes());
    hasher.update([0u8]);
    hasher.update(value.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn blob_dir_for(path: &Path) -> PathBuf {
    path.with_extension("blobs")
}

fn is_valid_blob_file(name: &str) -> bool {
    name.strip_suffix(".blob")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ErrorCode> {
    write_atomic_file(path, bytes).map_err(|_| ErrorCode::AuditWriteFailed)
}

fn write_atomic_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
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
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        replace_file(&temporary, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn replace_file(source: &Path, target: &Path) -> std::io::Result<()> {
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

/// A delivery admitted for execution by `begin_preverified`; the caller must
/// finish it (persist the result) or abort it (release the in-flight slot).
/// Linear on purpose: cloning would permit double completion.
#[derive(Debug)]
pub struct DeliveryTicket {
    delivery_key: String,
    nonce_key: String,
    message_id_hash: String,
    wire_hash: String,
    message_id: String,
    inserted_at: OffsetDateTime,
}

/// RAII guard that releases an in-flight delivery if execution unwinds.
/// `finish` or `abort` disarm it; dropping without either cleans up the
/// non-expiring in-flight sets so a panic cannot wedge a key permanently.
pub struct DeliveryInflightGuard<'a> {
    cache: &'a std::sync::Mutex<DeliveryCache>,
    delivery_key: String,
    nonce_key: String,
    active: bool,
}

impl<'a> DeliveryInflightGuard<'a> {
    pub fn new(cache: &'a std::sync::Mutex<DeliveryCache>, ticket: &DeliveryTicket) -> Self {
        Self {
            cache,
            delivery_key: ticket.delivery_key.clone(),
            nonce_key: ticket.nonce_key.clone(),
            active: true,
        }
    }

    pub fn finish(mut self, ticket: DeliveryTicket, result: &str) -> Result<(), ErrorCode> {
        let mut cache = self.cache.lock().map_err(|_| ErrorCode::AuditWriteFailed)?;
        let outcome = cache.finish_preverified(ticket, result);
        self.active = false;
        outcome
    }

    pub fn abort(mut self, ticket: DeliveryTicket) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.abort_preverified(ticket);
        }
        self.active = false;
    }
}

impl Drop for DeliveryInflightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut cache) = self.cache.lock() {
                cache.release_inflight(&self.delivery_key, &self.nonce_key);
            }
        }
    }
}

#[derive(Debug)]
pub enum DeliveryLookup {
    Cached(DeliveryReceipt),
    Fresh(DeliveryTicket),
}

#[derive(Debug)]
pub struct DeliveryCache {
    deliveries: BTreeMap<String, CachedDelivery>,
    nonces: BTreeMap<String, SeenNonce>,
    inflight_deliveries: BTreeSet<String>,
    inflight_nonces: BTreeSet<String>,
    ttl: Duration,
    max_entries: usize,
    wal_path: Option<PathBuf>,
    blob_dir: Option<PathBuf>,
    wal_records: usize,
    last_wal_bytes: usize,
    last_blob_bytes: usize,
}

impl Default for DeliveryCache {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS)
    }
}

impl DeliveryCache {
    pub fn with_limits(max_entries: usize, ttl_seconds: i64) -> Self {
        Self {
            deliveries: BTreeMap::new(),
            nonces: BTreeMap::new(),
            inflight_deliveries: BTreeSet::new(),
            inflight_nonces: BTreeSet::new(),
            ttl: Duration::seconds(ttl_seconds.max(0)),
            max_entries: max_entries.max(1),
            wal_path: None,
            blob_dir: None,
            wal_records: 0,
            last_wal_bytes: 0,
            last_blob_bytes: 0,
        }
    }

    /// Load the append-only replay WAL and verify that each live response
    /// blob is present. Missing files start empty; malformed WAL/blob entries
    /// fail closed instead of silently weakening replay protection.
    pub fn load_from(path: &PathBuf, max_entries: usize, ttl_seconds: i64) -> Result<Self, String> {
        let mut cache = Self::with_limits(max_entries, ttl_seconds);
        cache.wal_path = Some(path.clone());
        cache.blob_dir = Some(blob_dir_for(path));
        if !path.exists() {
            return Ok(cache);
        }
        let raw = fs::read(path).map_err(|error| error.to_string())?;
        let mut consumed = 0usize;
        for chunk in raw.split_inclusive(|byte| *byte == b'\n') {
            let has_newline = chunk.last() == Some(&b'\n');
            let line = if has_newline {
                &chunk[..chunk.len() - 1]
            } else {
                chunk
            };
            if line.is_empty() {
                if has_newline {
                    consumed += chunk.len();
                    continue;
                }
                break;
            }
            if !has_newline {
                // An unterminated final record is a torn append; truncate it
                // below so later appends start from a clean record boundary.
                break;
            }
            let record = serde_json::from_slice::<WalRecord>(line)
                .map_err(|error| format!("malformed delivery WAL record: {error}"))?;
            if record.v != WAL_VERSION
                || record.delivery_key.len() != 64
                || record.nonce_key.len() != 64
                || record.message_id_hash.len() != 64
                || record.wire_hash.len() != 64
                || !is_valid_blob_file(&record.blob_file)
            {
                return Err("invalid delivery WAL record fields".into());
            }
            let inserted_at = OffsetDateTime::parse(&record.inserted_at, &Rfc3339)
                .map_err(|error| error.to_string())?;
            cache.deliveries.insert(
                record.delivery_key,
                CachedDelivery {
                    nonce_key: record.nonce_key.clone(),
                    message_id_hash: record.message_id_hash.clone(),
                    wire_hash: record.wire_hash,
                    blob_file: record.blob_file,
                    result_len: record.result_len,
                    inserted_at,
                    inline_result: None,
                },
            );
            cache.nonces.insert(
                record.nonce_key,
                SeenNonce {
                    message_id_hash: record.message_id_hash,
                    inserted_at,
                },
            );
            cache.wal_records += 1;
            consumed += chunk.len();
        }
        if consumed < raw.len() {
            let file = fs::OpenOptions::new()
                .write(true)
                .open(path)
                .map_err(|error| error.to_string())?;
            file.set_len(consumed as u64)
                .map_err(|error| error.to_string())?;
        }
        cache.enforce_capacity();
        cache.verify_blobs().map_err(|error| format!("{error:?}"))?;
        let live = cache.deliveries.len();
        if cache.wal_records > shutdown_compaction_threshold(cache.max_entries, live) {
            cache.compact().map_err(|error| format!("{error:?}"))?;
        }
        Ok(cache)
    }

    fn verify_blobs(&self) -> Result<(), ErrorCode> {
        let Some(blob_dir) = &self.blob_dir else {
            return Ok(());
        };
        for delivery in self.deliveries.values() {
            if !is_valid_blob_file(&delivery.blob_file) {
                return Err(ErrorCode::AuditWriteFailed);
            }
            let path = blob_dir.join(&delivery.blob_file);
            let metadata = fs::metadata(path).map_err(|_| ErrorCode::AuditWriteFailed)?;
            if metadata.len() != delivery.result_len {
                return Err(ErrorCode::AuditWriteFailed);
            }
        }
        Ok(())
    }

    fn blob_path(&self, blob_file: &str) -> Result<PathBuf, ErrorCode> {
        if !is_valid_blob_file(blob_file) {
            return Err(ErrorCode::AuditWriteFailed);
        }
        let blob_dir = self.blob_dir.as_ref().ok_or(ErrorCode::AuditWriteFailed)?;
        Ok(blob_dir.join(blob_file))
    }

    fn append_wal(&mut self, record: &WalRecord) -> Result<(), ErrorCode> {
        let Some(path) = &self.wal_path else {
            return Ok(());
        };
        let mut line = serde_json::to_vec(record).map_err(|_| ErrorCode::AuditWriteFailed)?;
        if line.len() + 1 > MAX_WAL_RECORD_BYTES {
            return Err(ErrorCode::AuditWriteFailed);
        }
        line.push(b'\n');
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| ErrorCode::AuditWriteFailed)?;
        file.write_all(&line)
            .map_err(|_| ErrorCode::AuditWriteFailed)?;
        file.flush().map_err(|_| ErrorCode::AuditWriteFailed)?;
        self.wal_records += 1;
        self.last_wal_bytes = line.len();
        Ok(())
    }

    pub fn last_persist_bytes(&self) -> (usize, usize) {
        (self.last_wal_bytes, self.last_blob_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_delivery(
        &mut self,
        delivery_key: String,
        nonce_key: String,
        message_id_hash: String,
        wire_hash: String,
        message_id: &str,
        result: &str,
        inserted_at: OffsetDateTime,
    ) -> Result<(), ErrorCode> {
        let inserted_at_text = inserted_at
            .format(&Rfc3339)
            .map_err(|_| ErrorCode::AuditWriteFailed)?;
        let blob_file = format!("{delivery_key}.blob");
        let stored = StoredResponse {
            message_id: message_id.to_string(),
            result: result.to_string(),
        };
        let blob_bytes = serde_json::to_vec(&stored).map_err(|_| ErrorCode::AuditWriteFailed)?;
        if blob_bytes.len() > MAX_ENVELOPE_BYTES + 1024 {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }
        if let Some(blob_dir) = &self.blob_dir {
            fs::create_dir_all(blob_dir).map_err(|_| ErrorCode::AuditWriteFailed)?;
            atomic_write(&blob_dir.join(&blob_file), &blob_bytes)?;
        }
        self.last_blob_bytes = if self.blob_dir.is_some() {
            blob_bytes.len()
        } else {
            0
        };
        let record = WalRecord {
            v: WAL_VERSION,
            delivery_key: delivery_key.clone(),
            nonce_key: nonce_key.clone(),
            message_id_hash: message_id_hash.clone(),
            wire_hash: wire_hash.clone(),
            blob_file: blob_file.clone(),
            result_len: blob_bytes.len() as u64,
            inserted_at: inserted_at_text,
        };
        self.append_wal(&record)?;
        self.deliveries.insert(
            delivery_key,
            CachedDelivery {
                nonce_key: nonce_key.clone(),
                message_id_hash: message_id_hash.clone(),
                wire_hash,
                blob_file,
                result_len: blob_bytes.len() as u64,
                inserted_at,
                inline_result: if self.blob_dir.is_some() {
                    None
                } else {
                    Some(result.to_string())
                },
            },
        );
        self.nonces.insert(
            nonce_key,
            SeenNonce {
                message_id_hash,
                inserted_at,
            },
        );
        self.enforce_capacity();
        if self.wal_records > shutdown_compaction_threshold(self.max_entries, self.deliveries.len())
        {
            self.compact()?;
        }
        Ok(())
    }

    fn load_cached_receipt(
        &self,
        delivery: &CachedDelivery,
        message_id: &str,
    ) -> Result<DeliveryReceipt, ErrorCode> {
        if let Some(result) = &delivery.inline_result {
            return Ok(DeliveryReceipt {
                message_id: message_id.to_string(),
                result: result.clone(),
                cached: true,
            });
        }
        let path = self.blob_path(&delivery.blob_file)?;
        let bytes = fs::read(path).map_err(|_| ErrorCode::AuditWriteFailed)?;
        let stored: StoredResponse =
            serde_json::from_slice(&bytes).map_err(|_| ErrorCode::AuditWriteFailed)?;
        if stored.message_id != message_id {
            return Err(ErrorCode::EnvIdempotencyConflict);
        }
        Ok(DeliveryReceipt {
            message_id: stored.message_id,
            result: stored.result,
            cached: true,
        })
    }

    /// Rewrite the WAL with only live entries and remove unreferenced response
    /// blobs. This is called automatically at a bounded threshold and can be
    /// invoked by maintenance code on demand.
    pub fn compact(&mut self) -> Result<(), ErrorCode> {
        let Some(path) = &self.wal_path else {
            return Ok(());
        };
        let mut bytes = Vec::new();
        for (delivery_key, delivery) in &self.deliveries {
            let record = WalRecord {
                v: WAL_VERSION,
                delivery_key: delivery_key.clone(),
                nonce_key: delivery.nonce_key.clone(),
                message_id_hash: delivery.message_id_hash.clone(),
                wire_hash: delivery.wire_hash.clone(),
                blob_file: delivery.blob_file.clone(),
                result_len: delivery.result_len,
                inserted_at: delivery
                    .inserted_at
                    .format(&Rfc3339)
                    .map_err(|_| ErrorCode::AuditWriteFailed)?,
            };
            let line = serde_json::to_vec(&record).map_err(|_| ErrorCode::AuditWriteFailed)?;
            if line.len() + 1 > MAX_WAL_RECORD_BYTES {
                return Err(ErrorCode::AuditWriteFailed);
            }
            bytes.extend_from_slice(&line);
            bytes.push(b'\n');
        }
        atomic_write(path, &bytes)?;
        self.wal_records = self.deliveries.len();
        if let Some(blob_dir) = &self.blob_dir {
            if blob_dir.exists() {
                let live: BTreeSet<&str> = self
                    .deliveries
                    .values()
                    .map(|delivery| delivery.blob_file.as_str())
                    .collect();
                if let Ok(entries) = fs::read_dir(blob_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        if let Some(name) = name.to_str() {
                            if !live.contains(name) {
                                let _ = fs::remove_file(entry.path());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.deliveries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.deliveries.is_empty()
    }

    pub fn deliver<F>(
        &mut self,
        wire: &[u8],
        verifying_key: &VerifyingKey,
        recipient_private_key: &[u8],
        now: &str,
        handle: F,
    ) -> Result<DeliveryReceipt, ErrorCode>
    where
        F: FnOnce(Vec<u8>) -> String,
    {
        self.try_deliver(
            wire,
            verifying_key,
            recipient_private_key,
            now,
            |plaintext| Ok(handle(plaintext)),
        )
    }

    pub fn try_deliver<F>(
        &mut self,
        wire: &[u8],
        verifying_key: &VerifyingKey,
        recipient_private_key: &[u8],
        now: &str,
        handle: F,
    ) -> Result<DeliveryReceipt, ErrorCode>
    where
        F: FnOnce(Vec<u8>) -> Result<String, ErrorCode>,
    {
        self.try_deliver_verified(
            wire,
            verifying_key,
            recipient_private_key,
            now,
            |_, plaintext| handle(plaintext.to_vec()),
        )
    }

    pub fn try_deliver_verified<F>(
        &mut self,
        wire: &[u8],
        verifying_key: &VerifyingKey,
        recipient_private_key: &[u8],
        now: &str,
        handle: F,
    ) -> Result<DeliveryReceipt, ErrorCode>
    where
        F: FnOnce(&Envelope, &[u8]) -> Result<String, ErrorCode>,
    {
        let verified = crate::codec::decode_envelope(wire, verifying_key, now)?;
        let plaintext = open_envelope(&verified, recipient_private_key)?;
        self.try_deliver_preverified(wire, &verified, &plaintext, now, handle)
    }

    /// Phase 1 of delivery: check replay/idempotency state and either return a
    /// cached receipt or admit the request as in-flight. The in-flight slot is
    /// released by `finish_preverified` or `abort_preverified`.
    pub fn begin_preverified(
        &mut self,
        wire: &[u8],
        verified: &VerifiedEnvelope,
        _plaintext: &[u8],
        now: &str,
    ) -> Result<DeliveryLookup, ErrorCode> {
        let current_time =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        self.evict_expired(current_time);
        let envelope = verified.envelope();
        let message_id_hash = sha256_hex(envelope.message_id.as_bytes());
        let wire_hash = sha256_hex(wire);
        let delivery_key = key_hash(
            b"delivery",
            &envelope.sender.instance_id,
            &envelope.idempotency_key,
        );
        let nonce_key = key_hash(b"nonce", &envelope.sender.instance_id, &envelope.nonce);
        if self
            .nonces
            .get(&nonce_key)
            .is_some_and(|seen| seen.message_id_hash != message_id_hash)
        {
            return Err(ErrorCode::EnvReplayDetected);
        }
        if let Some(cached) = self.deliveries.get(&delivery_key) {
            if cached.message_id_hash == message_id_hash && cached.wire_hash == wire_hash {
                return self
                    .load_cached_receipt(cached, &envelope.message_id)
                    .map(DeliveryLookup::Cached);
            }
            return Err(ErrorCode::EnvIdempotencyConflict);
        }
        if self.inflight_nonces.contains(&nonce_key) {
            return Err(ErrorCode::EnvReplayDetected);
        }
        if !self.inflight_deliveries.insert(delivery_key.clone()) {
            return Err(ErrorCode::EnvReplayDetected);
        }
        self.inflight_nonces.insert(nonce_key.clone());
        Ok(DeliveryLookup::Fresh(DeliveryTicket {
            delivery_key,
            nonce_key,
            message_id_hash,
            wire_hash,
            message_id: envelope.message_id.clone(),
            inserted_at: current_time,
        }))
    }

    /// Phase 2: persist the executed result and release the in-flight slot.
    pub fn finish_preverified(
        &mut self,
        ticket: DeliveryTicket,
        result: &str,
    ) -> Result<(), ErrorCode> {
        let persisted = self.persist_delivery(
            ticket.delivery_key.clone(),
            ticket.nonce_key.clone(),
            ticket.message_id_hash.clone(),
            ticket.wire_hash.clone(),
            &ticket.message_id,
            result,
            ticket.inserted_at,
        );
        self.inflight_deliveries.remove(&ticket.delivery_key);
        self.inflight_nonces.remove(&ticket.nonce_key);
        persisted
    }

    /// Release an in-flight slot when execution failed before persisting.
    pub fn abort_preverified(&mut self, ticket: DeliveryTicket) {
        self.release_inflight(&ticket.delivery_key, &ticket.nonce_key);
    }

    fn release_inflight(&mut self, delivery_key: &str, nonce_key: &str) {
        self.inflight_deliveries.remove(delivery_key);
        self.inflight_nonces.remove(nonce_key);
    }

    pub fn try_deliver_preverified<F>(
        &mut self,
        wire: &[u8],
        verified: &VerifiedEnvelope,
        plaintext: &[u8],
        now: &str,
        handle: F,
    ) -> Result<DeliveryReceipt, ErrorCode>
    where
        F: FnOnce(&Envelope, &[u8]) -> Result<String, ErrorCode>,
    {
        let envelope = verified.envelope();
        let ticket = match self.begin_preverified(wire, verified, plaintext, now)? {
            DeliveryLookup::Cached(receipt) => return Ok(receipt),
            DeliveryLookup::Fresh(ticket) => ticket,
        };
        let message_id = ticket.message_id.clone();
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle(envelope, plaintext)
        })) {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                self.abort_preverified(ticket);
                return Err(error);
            }
            Err(payload) => {
                self.abort_preverified(ticket);
                std::panic::resume_unwind(payload);
            }
        };
        self.finish_preverified(ticket, &result)?;
        Ok(DeliveryReceipt {
            message_id,
            result,
            cached: false,
        })
    }

    fn evict_expired(&mut self, now: OffsetDateTime) {
        let expired: Vec<String> = self
            .deliveries
            .iter()
            .filter(|(_, cached)| now - cached.inserted_at >= self.ttl)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            if let Some(cached) = self.deliveries.remove(&key) {
                self.nonces.remove(&cached.nonce_key);
            }
        }
        self.nonces
            .retain(|_, seen| now - seen.inserted_at < self.ttl);
    }

    fn enforce_capacity(&mut self) {
        while self.deliveries.len() > self.max_entries {
            let oldest = self
                .deliveries
                .iter()
                .min_by_key(|(_, cached)| cached.inserted_at)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                if let Some(cached) = self.deliveries.remove(&oldest) {
                    self.nonces.remove(&cached.nonce_key);
                }
            }
        }
        while self.nonces.len() > self.max_entries {
            let oldest = self
                .nonces
                .iter()
                .min_by_key(|(_, seen)| seen.inserted_at)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.nonces.remove(&oldest);
            }
        }
    }
}

fn shutdown_compaction_threshold(max_entries: usize, live: usize) -> usize {
    COMPACTION_MIN_RECORDS
        .max(max_entries.saturating_mul(2))
        .max(live.saturating_mul(2) + 128)
}

//! Star-control asynchronous long-running job engine (`async_jobs.rs`).
//!
//! Tracks long-running cross-node executions (`controlled_agent`, `transfer`,
//! `compute`) with a deterministic state machine:
//! `queued -> waiting_approval -> running -> verifying -> completed | failed | cancelled | expired`
//!
//! Exposes real-time progress notifications (`job.progress`) for Control API
//! SSE streams and supports bilateral cancellation (Control API or remote
//! `op = "job.cancel"`) with automatic tokio task abort & resource cleanup.

use crate::support::{empty_signature, hex_encode, sign_excluding};
use crate::surfaces::executor::{SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind};
use a2a_protocol::{ErrorCode, Signature};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::sync::{watch, Notify};
use tokio::task::AbortHandle;

pub const MAX_RETAINED_ASYNC_JOBS: usize = 256;
pub const MAX_ACTIVE_ASYNC_JOBS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncJobKind {
    ControlledAgent,
    Transfer,
    Compute,
}

impl AsyncJobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ControlledAgent => "controlled_agent",
            Self::Transfer => "transfer",
            Self::Compute => "compute",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncJobState {
    Queued,
    WaitingApproval,
    Running,
    Verifying,
    Completed,
    Failed,
    Cancelled,
    Expired,
}

impl AsyncJobState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Expired
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsyncJobProgress {
    pub bytes_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsyncJobRecord {
    pub job_id: String,
    pub trace_id: String,
    pub kind: AsyncJobKind,
    pub caller_org_id: String,
    pub target_summary: String,
    pub state: AsyncJobState,
    pub progress: AsyncJobProgress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_signature: Option<Signature>,
}

struct JobEntry {
    record: AsyncJobRecord,
    cancel_tx: Option<watch::Sender<bool>>,
    abort_handle: Option<AbortHandle>,
}

/// Manages asynchronous cross-node jobs, cancellation handles, and SSE progress
/// notifications.
pub struct AsyncJobManager {
    jobs: Mutex<BTreeMap<String, JobEntry>>,
    signing_ctx: Option<(SigningKey, String)>,
    state_version: AtomicU64,
    notify: Arc<Notify>,
}

impl Default for AsyncJobManager {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AsyncJobManager {
    pub fn new(signing_ctx: Option<(SigningKey, String)>) -> Self {
        Self {
            jobs: Mutex::new(BTreeMap::new()),
            signing_ctx,
            state_version: AtomicU64::new(1),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn state_version(&self) -> u64 {
        self.state_version.load(Ordering::SeqCst)
    }

    pub fn notify(&self) -> &Arc<Notify> {
        &self.notify
    }

    fn bump(&self) {
        self.state_version.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// Create a queued async job enforcing bounded active & retained job
    /// capacity (fail-closed with `ErrorCode::PolicyDenied` when active jobs
    /// reach `MAX_ACTIVE_ASYNC_JOBS` or no terminal job can be evicted).
    pub fn try_create_job(
        &self,
        kind: AsyncJobKind,
        trace_id: impl Into<String>,
        caller_org_id: impl Into<String>,
        target_summary: impl Into<String>,
    ) -> Result<(AsyncJobRecord, watch::Receiver<bool>), ErrorCode> {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        let active_count = guard
            .values()
            .filter(|e| !e.record.state.is_terminal())
            .count();
        if active_count >= MAX_ACTIVE_ASYNC_JOBS {
            return Err(ErrorCode::PolicyDenied);
        }
        if guard.len() >= MAX_RETAINED_ASYNC_JOBS {
            // Evict oldest terminal job first; fail closed if none can be evicted.
            if let Some(evict_id) = guard
                .iter()
                .filter(|(_, e)| e.record.state.is_terminal())
                .min_by(|a, b| a.1.record.created_at.cmp(&b.1.record.created_at))
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_id);
            } else {
                return Err(ErrorCode::PolicyDenied);
            }
        }

        let mut rnd = [0u8; 10];
        OsRng.fill_bytes(&mut rnd);
        let job_id = format!("job-{}", hex_encode(&rnd));
        let now = now_rfc3339();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let mut record = AsyncJobRecord {
            job_id: job_id.clone(),
            trace_id: trace_id.into(),
            kind,
            caller_org_id: caller_org_id.into(),
            target_summary: target_summary.into(),
            state: AsyncJobState::Queued,
            progress: AsyncJobProgress {
                bytes_done: 0,
                total_bytes: None,
                speed_bps: 0,
                stage: "queued".into(),
                sha256: None,
            },
            result: None,
            error: None,
            created_at: now.clone(),
            updated_at: now,
            completed_at: None,
            receipt_signature: None,
        };
        if let Some((ref key, ref key_id)) = self.signing_ctx {
            record.receipt_signature = Some(empty_signature(key_id));
            if let Ok(sig) = sign_excluding(&record, &["receipt_signature"], key, key_id) {
                record.receipt_signature = Some(sig);
            }
        }

        guard.insert(
            job_id,
            JobEntry {
                record: record.clone(),
                cancel_tx: Some(cancel_tx),
                abort_handle: None,
            },
        );
        drop(guard);
        self.bump();
        Ok((record, cancel_rx))
    }

    /// Create a queued async job (infallible convenience wrapper for local/test
    /// callers when capacity is known available; panics only if called past
    /// `MAX_ACTIVE_ASYNC_JOBS`). Production request paths MUST use [`Self::try_create_job`].
    pub fn create_job(
        &self,
        kind: AsyncJobKind,
        trace_id: impl Into<String>,
        caller_org_id: impl Into<String>,
        target_summary: impl Into<String>,
    ) -> (AsyncJobRecord, watch::Receiver<bool>) {
        self.try_create_job(kind, trace_id, caller_org_id, target_summary)
            .expect("async job capacity exceeded")
    }

    pub fn attach_abort_handle(&self, job_id: &str, handle: AbortHandle) {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        if let Some(entry) = guard.get_mut(job_id) {
            if entry.record.state == AsyncJobState::Cancelled {
                handle.abort();
            } else {
                entry.abort_handle = Some(handle);
            }
        }
    }

    pub fn set_state(&self, job_id: &str, state: AsyncJobState, stage: impl Into<String>) {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        if let Some(entry) = guard.get_mut(job_id) {
            if entry.record.state.is_terminal() {
                return;
            }
            entry.record.state = state;
            entry.record.progress.stage = stage.into();
            entry.record.updated_at = now_rfc3339();
            if state.is_terminal() {
                entry.record.completed_at = Some(entry.record.updated_at.clone());
                entry.cancel_tx = None;
                entry.abort_handle = None;
            }
        }
        drop(guard);
        self.bump();
    }

    pub fn update_progress(
        &self,
        job_id: &str,
        bytes_done: u64,
        total_bytes: Option<u64>,
        speed_bps: u64,
        stage: impl Into<String>,
        sha256: Option<String>,
    ) {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        if let Some(entry) = guard.get_mut(job_id) {
            if entry.record.state.is_terminal() {
                return;
            }
            entry.record.progress.bytes_done = bytes_done;
            if total_bytes.is_some() {
                entry.record.progress.total_bytes = total_bytes;
            }
            entry.record.progress.speed_bps = speed_bps;
            entry.record.progress.stage = stage.into();
            if sha256.is_some() {
                entry.record.progress.sha256 = sha256;
            }
            entry.record.updated_at = now_rfc3339();
        }
        drop(guard);
        self.bump();
    }

    pub fn complete_job(&self, job_id: &str, result: Value, sha256: Option<String>) {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        if let Some(entry) = guard.get_mut(job_id) {
            if entry.record.state == AsyncJobState::Cancelled {
                return;
            }
            entry.record.state = AsyncJobState::Completed;
            entry.record.progress.stage = "completed".into();
            if sha256.is_some() {
                entry.record.progress.sha256 = sha256;
            }
            entry.record.result = Some(result);
            entry.record.updated_at = now_rfc3339();
            entry.record.completed_at = Some(entry.record.updated_at.clone());
            entry.cancel_tx = None;
            entry.abort_handle = None;
        }
        drop(guard);
        self.bump();
    }

    pub fn fail_job(&self, job_id: &str, error: impl Into<String>) {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        if let Some(entry) = guard.get_mut(job_id) {
            if entry.record.state == AsyncJobState::Cancelled {
                return;
            }
            entry.record.state = AsyncJobState::Failed;
            entry.record.progress.stage = "failed".into();
            entry.record.error = Some(error.into());
            entry.record.updated_at = now_rfc3339();
            entry.record.completed_at = Some(entry.record.updated_at.clone());
            entry.cancel_tx = None;
            entry.abort_handle = None;
        }
        drop(guard);
        self.bump();
    }

    /// Cancel a running or queued job (bilateral: local Control API passes
    /// `caller_org_id = None`; remote callers must match `record.caller_org_id`).
    pub fn cancel_job(
        &self,
        job_id: &str,
        caller_org_id: Option<&str>,
    ) -> Result<AsyncJobRecord, ErrorCode> {
        let mut guard = self.jobs.lock().expect("async jobs lock");
        let entry = guard.get_mut(job_id).ok_or(ErrorCode::PolicyDenied)?;
        if let Some(caller) = caller_org_id {
            if entry.record.caller_org_id != caller {
                return Err(ErrorCode::PolicyDenied);
            }
        }
        if !entry.record.state.is_terminal() {
            if let Some(tx) = entry.cancel_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(handle) = entry.abort_handle.take() {
                handle.abort();
            }
            entry.record.state = AsyncJobState::Cancelled;
            entry.record.progress.stage = "cancelled".into();
            entry.record.error = Some("cancelled".into());
            entry.record.updated_at = now_rfc3339();
            entry.record.completed_at = Some(entry.record.updated_at.clone());
        }
        let snapshot = entry.record.clone();
        drop(guard);
        self.bump();
        Ok(snapshot)
    }

    pub fn get_job(
        &self,
        job_id: &str,
        caller_org_id: Option<&str>,
    ) -> Result<AsyncJobRecord, ErrorCode> {
        let guard = self.jobs.lock().expect("async jobs lock");
        let entry = guard.get(job_id).ok_or(ErrorCode::PolicyDenied)?;
        if let Some(caller) = caller_org_id {
            if entry.record.caller_org_id != caller {
                return Err(ErrorCode::PolicyDenied);
            }
        }
        Ok(entry.record.clone())
    }

    pub fn list_jobs(&self) -> Vec<AsyncJobRecord> {
        let guard = self.jobs.lock().expect("async jobs lock");
        let mut items: Vec<AsyncJobRecord> =
            guard.values().map(|entry| entry.record.clone()).collect();
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        items
    }

    pub fn active_count(&self) -> usize {
        let guard = self.jobs.lock().expect("async jobs lock");
        guard
            .values()
            .filter(|entry| !entry.record.state.is_terminal())
            .count()
    }
}

/// Surface executor handling remote `job.status` and `job.cancel` control queries.
pub struct AsyncJobsSurfaceExecutor {
    manager: Arc<AsyncJobManager>,
}

impl AsyncJobsSurfaceExecutor {
    pub fn new(manager: Arc<AsyncJobManager>) -> Self {
        Self { manager }
    }
}

#[async_trait]
impl SurfaceExecutor for AsyncJobsSurfaceExecutor {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::AsyncJobs
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        matches!(
            parameters.get("op").and_then(Value::as_str),
            Some("job.status" | "job.cancel")
        )
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        let obj = request
            .parameters
            .as_object()
            .ok_or(ErrorCode::PolicyDenied)?;
        let op = obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::PolicyDenied)?;
        let job_id = obj
            .get("job_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ErrorCode::PolicyDenied)?;
        let caller_org = request.caller.as_ref().map(|c| c.org_id);
        match op {
            "job.status" => {
                let record = self.manager.get_job(job_id, caller_org)?;
                Ok(json!({
                    "operation": "job.status",
                    "job": record,
                }))
            }
            "job.cancel" => {
                let record = self.manager.cancel_job(job_id, caller_org)?;
                Ok(json!({
                    "operation": "job.cancel",
                    "job": record,
                }))
            }
            _ => Err(ErrorCode::PolicyDenied),
        }
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

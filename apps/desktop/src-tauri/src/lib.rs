#![forbid(unsafe_code)]

use a2a_desktop_core::{
    default_state_dir, discover_local_control_api, inspect_bootstrap_state,
    resolve_sidecar_binaries, validate_loopback_control_url, BootstrapStatus, ControlApiDiscovery,
    ControlClient, ControlError, ControlToken, ManagedNodeSupervisor, SecretPassphrase,
    SetupStartRequest, SseEvent, StartupMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime, State, Theme, WindowEvent, Wry};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as AutostartManagerExt};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::{watch, RwLock};

const TRAY_ICON_NORMAL: &[u8] = include_bytes!("../icons/tray-normal.png");
const TRAY_ICON_PENDING: &[u8] = include_bytes!("../icons/tray-pending.png");
const TRAY_ICON_PAUSED: &[u8] = include_bytes!("../icons/tray-paused.png");

const MENU_OPEN_ID: &str = "open_main";
const MENU_KILL_TOGGLE_ID: &str = "toggle_kill";
const MENU_QUIT_ID: &str = "quit_app";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrayVisualStatus {
    Normal,
    Pending(usize),
    Paused,
    Stopped,
}

struct DesktopState {
    client: RwLock<Option<ControlClient>>,
    discovery: RwLock<Option<ControlApiDiscovery>>,
    sse_cancel: Mutex<Option<watch::Sender<bool>>>,
    tray_icon: Mutex<Option<TrayIcon<Wry>>>,
    tray_kill_item: Mutex<Option<MenuItem<Wry>>>,
    supervisor: Arc<Mutex<ManagedNodeSupervisor>>,
    minimize_to_tray: AtomicBool,
    kill_active: AtomicBool,
    max_audit_seq: AtomicUsize,
    notified_approvals: Mutex<HashSet<String>>,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            client: RwLock::new(None),
            discovery: RwLock::new(None),
            sse_cancel: Mutex::new(None),
            tray_icon: Mutex::new(None),
            tray_kill_item: Mutex::new(None),
            supervisor: Arc::new(Mutex::new(ManagedNodeSupervisor::default())),
            minimize_to_tray: AtomicBool::new(true),
            kill_active: AtomicBool::new(false),
            max_audit_seq: AtomicUsize::new(0),
            notified_approvals: Mutex::new(HashSet::new()),
        }
    }
}

#[derive(Debug, Serialize)]
struct ConnectionProbeResult {
    connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<ControlApiDiscovery>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn map_control_err(err: ControlError) -> String {
    err.to_string()
}

async fn current_client(state: &DesktopState) -> Result<ControlClient, String> {
    let guard = state.client.read().await;
    guard
        .as_ref()
        .cloned()
        .ok_or_else(|| "未连接到本机 a2a-node 控制面".to_owned())
}

fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = app.emit("a2a://window-focused", json!({}));
    }
}

fn apply_tray_visual(state: &DesktopState, status: TrayVisualStatus) {
    let (icon_bytes, tooltip, kill_label, kill_enabled) = match status {
        TrayVisualStatus::Paused => (
            TRAY_ICON_PAUSED,
            "A2A-Link · 已暂停 (PAUSED)".to_owned(),
            "恢复连接",
            true,
        ),
        TrayVisualStatus::Pending(count) if count > 0 => (
            TRAY_ICON_PENDING,
            format!("A2A-Link · 待审批 {count} 项"),
            "暂停节点",
            true,
        ),
        TrayVisualStatus::Stopped => (
            TRAY_ICON_NORMAL,
            "A2A-Link · 节点未启动".to_owned(),
            "暂停节点",
            false,
        ),
        _ => (
            TRAY_ICON_NORMAL,
            "A2A-Link · 运行正常".to_owned(),
            "暂停节点",
            true,
        ),
    };

    state
        .kill_active
        .store(matches!(status, TrayVisualStatus::Paused), Ordering::SeqCst);

    if let Ok(guard) = state.tray_icon.lock() {
        if let Some(ref tray) = *guard {
            if let Ok(img) = Image::from_bytes(icon_bytes) {
                let _ = tray.set_icon(Some(img));
            }
            let _ = tray.set_tooltip(Some(tooltip));
        }
    }

    if let Ok(guard) = state.tray_kill_item.lock() {
        if let Some(ref item) = *guard {
            let _ = item.set_text(kill_label);
            let _ = item.set_enabled(kill_enabled);
        }
    }
}

fn sync_tray_from_status_payload(state: &DesktopState, status: &Value) {
    let kill_active = status
        .get("kill_switch")
        .and_then(|ks| ks.get("active"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let pending = status
        .get("counts")
        .and_then(|c| c.get("pending_approvals"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;

    let visual = if kill_active {
        TrayVisualStatus::Paused
    } else if pending > 0 {
        TrayVisualStatus::Pending(pending)
    } else {
        TrayVisualStatus::Normal
    };
    apply_tray_visual(state, visual);
}

fn notify_new_approvals(app: &AppHandle<Wry>, state: &DesktopState, pending: &[Value]) {
    let mut seen = match state.notified_approvals.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let active_ids: HashSet<String> = pending
        .iter()
        .filter_map(|item| {
            item.get("approval_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .collect();
    seen.retain(|id| active_ids.contains(id));

    for item in pending {
        let Some(id) = item.get("approval_id").and_then(|v| v.as_str()) else {
            continue;
        };
        if !seen.insert(id.to_owned()) {
            continue;
        }
        let caller = item
            .get("caller_org_id")
            .and_then(|v| v.as_str())
            .unwrap_or("未知设备");
        let job = item
            .get("job_id")
            .and_then(|v| v.as_str())
            .or_else(|| item.get("operation").and_then(|v| v.as_str()))
            .unwrap_or("高危操作");

        let _ = app
            .notification()
            .builder()
            .title("A2A-Link · 需要人工审批")
            .body(format!("{caller} 请求执行 {job}"))
            .show();
    }
}

fn stop_sse_stream(state: &DesktopState) {
    if let Ok(mut guard) = state.sse_cancel.lock() {
        if let Some(tx) = guard.take() {
            let _ = tx.send(true);
        }
    }
}

fn update_max_seq_from_audit(state: &DesktopState, audit_payload: &Value) {
    let max_seq = audit_payload
        .get("events")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|row| row.get("sequence").and_then(|s| s.as_u64()))
        .max()
        .unwrap_or(0) as usize;
    if max_seq > 0 {
        state.max_audit_seq.fetch_max(max_seq, Ordering::SeqCst);
    }
}

fn start_sse_stream(app: AppHandle<Wry>, state: Arc<DesktopState>, client: ControlClient) {
    stop_sse_stream(&state);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    if let Ok(mut guard) = state.sse_cancel.lock() {
        *guard = Some(cancel_tx);
    }

    tauri::async_runtime::spawn(async move {
        let mut after_seq: usize = state.max_audit_seq.load(Ordering::SeqCst);
        loop {
            if *cancel_rx.borrow() {
                break;
            }
            let app_conn = app.clone();
            let app_ref = app.clone();
            let state_ref = Arc::clone(&state);

            let res = client
                .stream_events(
                    after_seq,
                    cancel_rx.clone(),
                    move || {
                        let _ = app_conn.emit("a2a://sse-status", json!({ "state": "connected" }));
                    },
                    |ev| match ev {
                        SseEvent::Audit(payload) => {
                            if let Some(seq) = payload.get("sequence").and_then(|v| v.as_u64()) {
                                let seq_usize = seq as usize;
                                after_seq = after_seq.max(seq_usize);
                                state_ref
                                    .max_audit_seq
                                    .fetch_max(seq_usize, Ordering::SeqCst);
                            }
                            let _ = app_ref.emit("a2a://sse-audit", payload);
                        }
                        SseEvent::Approval(payload) => {
                            if let Some(pending) = payload.get("pending").and_then(|v| v.as_array())
                            {
                                notify_new_approvals(&app_ref, &state_ref, pending);
                                let visual = if state_ref.kill_active.load(Ordering::SeqCst) {
                                    TrayVisualStatus::Paused
                                } else if !pending.is_empty() {
                                    TrayVisualStatus::Pending(pending.len())
                                } else {
                                    TrayVisualStatus::Normal
                                };
                                apply_tray_visual(&state_ref, visual);
                            }
                            let _ = app_ref.emit("a2a://sse-approval", payload);
                        }
                        SseEvent::Knock(payload) => {
                            let _ = app_ref.emit("a2a://sse-knock", payload);
                        }
                        SseEvent::Job(payload) => {
                            let _ = app_ref.emit("a2a://sse-job", payload);
                        }
                        SseEvent::Error(payload) => {
                            let _ = app_ref.emit("a2a://sse-error", payload);
                        }
                    },
                )
                .await;

            if *cancel_rx.borrow() {
                break;
            }
            match res {
                Ok(()) => {
                    let _ = app.emit("a2a://sse-status", json!({ "state": "reconnecting" }));
                }
                Err(ControlError::Api(api_err)) if api_err.status == 401 => {
                    let _ = app.emit("a2a://sse-status", json!({ "state": "unauthorized" }));
                    break;
                }
                Err(_) => {
                    let _ = app.emit("a2a://sse-status", json!({ "state": "reconnecting" }));
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    });
}

async fn connect_discovered_local_node(
    app: &AppHandle<Wry>,
    state: &Arc<DesktopState>,
) -> Result<ConnectionProbeResult, String> {
    let discovered = match discover_local_control_api(None) {
        Ok(conn) => conn,
        Err(err) => {
            stop_sse_stream(state);
            *state.client.write().await = None;
            *state.discovery.write().await = None;
            return Ok(ConnectionProbeResult {
                connected: false,
                url: None,
                discovery: None,
                status: None,
                error: Some(err.to_string()),
            });
        }
    };

    let client = ControlClient::new(discovered.url.clone(), discovered.token.clone())
        .map_err(map_control_err)?;
    match client.get_status().await {
        Ok(status) => {
            if let Ok(latest_audit) = client.get_audit(1).await {
                update_max_seq_from_audit(state, &latest_audit);
            }
            sync_tray_from_status_payload(state, &status);
            *state.client.write().await = Some(client.clone());
            *state.discovery.write().await = Some(discovered.meta.clone());
            start_sse_stream(app.clone(), Arc::clone(state), client);
            Ok(ConnectionProbeResult {
                connected: true,
                url: Some(discovered.url.as_str().to_owned()),
                discovery: Some(discovered.meta),
                status: Some(status),
                error: None,
            })
        }
        Err(err) => {
            stop_sse_stream(state);
            *state.client.write().await = None;
            *state.discovery.write().await = Some(discovered.meta.clone());
            Ok(ConnectionProbeResult {
                connected: false,
                url: Some(discovered.url.as_str().to_owned()),
                discovery: Some(discovered.meta),
                status: None,
                error: Some(err.to_string()),
            })
        }
    }
}

#[tauri::command]
async fn probe_local_node(
    app: AppHandle<Wry>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<ConnectionProbeResult, String> {
    connect_discovered_local_node(&app, state.inner()).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetupNodePayload {
    org: String,
    principal: String,
    mode: StartupMode,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    allow_insecure_loopback: bool,
    passphrase: SecretPassphrase,
}

async fn ensure_no_external_node_conflict(
    state_dir: &std::path::Path,
    state: &DesktopState,
) -> Result<(), String> {
    let managed_serve = {
        let mut sup = state
            .supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sup.is_serve_running()
    };
    if managed_serve {
        return Ok(());
    }
    if let Ok(discovered) = discover_local_control_api(Some(state_dir)) {
        if let Ok(client) = ControlClient::new(discovered.url, discovered.token) {
            if client.get_status().await.is_ok() {
                return Err(
                    "检测到外部 a2a-node 正在运行并占用当前状态目录，请先停止外部节点后再由桌面端托管启动"
                        .to_owned(),
                );
            }
        }
    }
    Ok(())
}

#[tauri::command]
async fn get_bootstrap_status(
    state: State<'_, Arc<DesktopState>>,
) -> Result<BootstrapStatus, String> {
    let live_connected = state.client.read().await.is_some();
    let (managed_running, managed_relay_running, managed_relay_url) = {
        let mut sup = state
            .supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (
            sup.is_serve_running(),
            sup.is_relay_running(),
            sup.managed_relay_url(),
        )
    };
    let state_dir = default_state_dir();
    Ok(inspect_bootstrap_state(
        &state_dir,
        live_connected,
        managed_running,
        managed_relay_running,
        managed_relay_url.as_deref(),
    ))
}

#[tauri::command]
async fn setup_and_start_node(
    payload: SetupNodePayload,
    app: AppHandle<Wry>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<ConnectionProbeResult, String> {
    let state_dir = default_state_dir();
    ensure_no_external_node_conflict(&state_dir, &state).await?;
    let sidecars = resolve_sidecar_binaries()?;
    let supervisor = Arc::clone(&state.supervisor);

    let start_res = tokio::task::spawn_blocking(move || {
        let mut sup = supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sup.setup_and_start(
            &state_dir,
            &sidecars,
            SetupStartRequest {
                org: &payload.org,
                principal: &payload.principal,
                mode: payload.mode,
                relay_url: payload.relay_url.as_deref(),
                allow_insecure_loopback: payload.allow_insecure_loopback,
            },
            &payload.passphrase,
        )
    })
    .await
    .map_err(|e| format!("后台启动任务异常: {e}"))?;

    if let Err(err) = start_res {
        let still_running = state
            .supervisor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_serve_running();
        if !still_running {
            stop_sse_stream(&state);
            *state.client.write().await = None;
        }
        return Err(err);
    }

    stop_sse_stream(&state);
    *state.client.write().await = None;
    let probe = connect_discovered_local_node(&app, state.inner()).await?;
    if !probe.connected {
        let supervisor = Arc::clone(&state.supervisor);
        let _ = tokio::task::spawn_blocking(move || {
            let mut sup = supervisor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sup.stop_all();
        })
        .await;
        return Err(probe
            .error
            .unwrap_or_else(|| "已拉起节点但无法连接控制面".to_owned()));
    }
    Ok(probe)
}

#[tauri::command]
async fn unlock_and_start_node(
    passphrase: SecretPassphrase,
    relay_url: Option<String>,
    allow_insecure_loopback: Option<bool>,
    relay_mode: Option<StartupMode>,
    app: AppHandle<Wry>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<ConnectionProbeResult, String> {
    let state_dir = default_state_dir();
    ensure_no_external_node_conflict(&state_dir, &state).await?;
    let sidecars = resolve_sidecar_binaries()?;
    let supervisor = Arc::clone(&state.supervisor);

    let start_res = tokio::task::spawn_blocking(move || {
        let mut sup = supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let override_ref = relay_url
            .as_deref()
            .map(|r| (r, allow_insecure_loopback.unwrap_or(false)));
        sup.unlock_and_start_with_mode(&state_dir, &sidecars, &passphrase, override_ref, relay_mode)
    })
    .await
    .map_err(|e| format!("后台解锁任务异常: {e}"))?;

    if let Err(err) = start_res {
        let still_running = state
            .supervisor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_serve_running();
        if !still_running {
            stop_sse_stream(&state);
            *state.client.write().await = None;
        }
        return Err(err);
    }

    stop_sse_stream(&state);
    *state.client.write().await = None;
    let probe = connect_discovered_local_node(&app, state.inner()).await?;
    if !probe.connected {
        let supervisor = Arc::clone(&state.supervisor);
        let _ = tokio::task::spawn_blocking(move || {
            let mut sup = supervisor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sup.stop_all();
        })
        .await;
        return Err(probe
            .error
            .unwrap_or_else(|| "已解锁节点但无法连接控制面".to_owned()));
    }
    Ok(probe)
}

#[tauri::command]
async fn stop_managed_node(state: State<'_, Arc<DesktopState>>) -> Result<(), String> {
    stop_sse_stream(&state);
    state.max_audit_seq.store(0, Ordering::SeqCst);
    *state.client.write().await = None;
    *state.discovery.write().await = None;
    let supervisor = Arc::clone(&state.supervisor);
    tokio::task::spawn_blocking(move || {
        let mut sup = supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sup.stop_all();
    })
    .await
    .map_err(|e| format!("停止节点任务异常: {e}"))?;
    apply_tray_visual(&state, TrayVisualStatus::Stopped);
    Ok(())
}

#[tauri::command]
async fn connect_manual(
    url: String,
    token: String,
    app: AppHandle<Wry>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<ConnectionProbeResult, String> {
    let validated_url = validate_loopback_control_url(&url).map_err(|e| e.to_string())?;
    let parsed_token = ControlToken::parse(&token).map_err(|e| e.to_string())?;
    let client =
        ControlClient::new(validated_url.clone(), parsed_token).map_err(map_control_err)?;
    let status = client.get_status().await.map_err(map_control_err)?;

    if let Ok(latest_audit) = client.get_audit(1).await {
        update_max_seq_from_audit(&state, &latest_audit);
    }
    sync_tray_from_status_payload(&state, &status);
    *state.client.write().await = Some(client.clone());
    *state.discovery.write().await = None;
    start_sse_stream(app, Arc::clone(state.inner()), client);

    Ok(ConnectionProbeResult {
        connected: true,
        url: Some(validated_url.as_str().to_owned()),
        discovery: None,
        status: Some(status),
        error: None,
    })
}

#[tauri::command]
async fn disconnect_node(state: State<'_, Arc<DesktopState>>) -> Result<(), String> {
    stop_sse_stream(&state);
    state.max_audit_seq.store(0, Ordering::SeqCst);
    *state.client.write().await = None;
    apply_tray_visual(&state, TrayVisualStatus::Stopped);
    Ok(())
}

#[tauri::command]
async fn control_status(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    let status = client.get_status().await.map_err(map_control_err)?;
    sync_tray_from_status_payload(&state, &status);
    Ok(status)
}

#[tauri::command]
async fn control_kill(
    reason: Option<String>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    let res = client
        .kill_switch(reason.as_deref())
        .await
        .map_err(map_control_err)?;
    apply_tray_visual(&state, TrayVisualStatus::Paused);
    Ok(res)
}

#[tauri::command]
async fn control_resume(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    let res = client.resume_node().await.map_err(map_control_err)?;
    apply_tray_visual(&state, TrayVisualStatus::Normal);
    Ok(res)
}

#[tauri::command]
async fn control_peers(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.list_peers().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_revoke_peer(
    org_id: String,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.revoke_peer(&org_id).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_update_peer_policy(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .update_peer_policy(payload)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_create_scoped_pairing(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .create_scoped_pairing(payload)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_knocks(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_knocks().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_decide_knock(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.decide_knock(payload).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_doorbell(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_doorbell().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_put_doorbell(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.put_doorbell(payload).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_controlled_agents(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .get_controlled_agents()
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_put_controlled_agents(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .put_controlled_agents(payload)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_transfer(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_transfer().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_put_transfer(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.put_transfer(payload).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_storage_drop(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_storage_drop().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_put_storage_drop(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .put_storage_drop(payload)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_jobs(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_jobs().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_cancel_job(
    job_id: String,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.cancel_job(&job_id).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_pairings(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.list_pairings().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_create_pairing(
    ttl: String,
    allow_insecure_loopback: bool,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .create_pairing(&ttl, allow_insecure_loopback)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_start_pairing(
    ttl: String,
    allow_insecure_loopback: bool,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .start_pairing(&ttl, allow_insecure_loopback)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_poll_pairing(
    pairing_id: String,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .poll_pairing(&pairing_id)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_confirm_pairing(
    pairing_id: String,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .confirm_pairing(&pairing_id)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_lookup_pairing(
    short_code: String,
    allow_insecure_loopback: bool,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .lookup_pairing(&short_code, allow_insecure_loopback)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_respond_pairing(
    pairing_id: String,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .respond_pairing(&pairing_id)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_accept_pairing(
    code: String,
    allow_insecure_loopback: bool,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .accept_pairing(&code, allow_insecure_loopback)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_revoke_pairing(
    pairing_id: String,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .revoke_pairing(&pairing_id)
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_agents(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.list_agents().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_select_agents(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.select_agents(payload).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_surfaces(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_surfaces().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_put_surfaces(
    payload: Value,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.put_surfaces(payload).await.map_err(map_control_err)
}

#[tauri::command]
async fn control_compute(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_compute().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_approvals(state: State<'_, Arc<DesktopState>>) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client.get_approvals().await.map_err(map_control_err)
}

#[tauri::command]
async fn control_decide_approval(
    approval_id: String,
    decision: String,
    reason: Option<String>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    client
        .decide_approval(&approval_id, &decision, reason.as_deref())
        .await
        .map_err(map_control_err)
}

#[tauri::command]
async fn control_audit(
    limit: Option<usize>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<Value, String> {
    let client = current_client(&state).await?;
    let payload = client
        .get_audit(limit.unwrap_or(200))
        .await
        .map_err(map_control_err)?;
    update_max_seq_from_audit(&state, &payload);
    Ok(payload)
}

#[tauri::command]
async fn set_tray_state(
    connected: bool,
    pending_count: usize,
    kill_active: bool,
    state: State<'_, Arc<DesktopState>>,
) -> Result<(), String> {
    let visual = if !connected {
        TrayVisualStatus::Stopped
    } else if kill_active {
        TrayVisualStatus::Paused
    } else if pending_count > 0 {
        TrayVisualStatus::Pending(pending_count)
    } else {
        TrayVisualStatus::Normal
    };
    apply_tray_visual(&state, visual);
    Ok(())
}

#[tauri::command]
async fn notify_approval(
    approval_id: String,
    title: String,
    body: String,
    app: AppHandle<Wry>,
    state: State<'_, Arc<DesktopState>>,
) -> Result<(), String> {
    let should_notify = {
        let mut seen = state
            .notified_approvals
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        seen.insert(approval_id)
    };
    if should_notify {
        app.notification()
            .builder()
            .title(title)
            .body(body)
            .show()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn set_window_theme(app: AppHandle<Wry>, theme: String) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("main") {
        let target = if theme.eq_ignore_ascii_case("dark") {
            Some(Theme::Dark)
        } else {
            Some(Theme::Light)
        };
        let _ = window.set_theme(target);
    }
    Ok(())
}

#[tauri::command]
async fn get_minimize_to_tray(state: State<'_, Arc<DesktopState>>) -> Result<bool, String> {
    Ok(state.minimize_to_tray.load(Ordering::SeqCst))
}

#[tauri::command]
async fn set_minimize_to_tray(
    enabled: bool,
    state: State<'_, Arc<DesktopState>>,
) -> Result<(), String> {
    state.minimize_to_tray.store(enabled, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
async fn get_autostart(app: AppHandle<Wry>) -> Result<bool, String> {
    app.autolaunch().is_enabled().map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_autostart(enabled: bool, app: AppHandle<Wry>) -> Result<(), String> {
    let manager = app.autolaunch();
    if enabled {
        manager.enable().map_err(|e| e.to_string())
    } else {
        manager.disable().map_err(|e| e.to_string())
    }
}

fn setup_tray(app: &AppHandle<Wry>, state: &Arc<DesktopState>) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(
        app,
        MENU_OPEN_ID,
        "打开 A2A-Link 控制台",
        true,
        None::<&str>,
    )?;
    let kill_item = MenuItem::with_id(app, MENU_KILL_TOGGLE_ID, "暂停节点", false, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT_ID, "退出 A2A-Link", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&open_item, &kill_item, &sep, &quit_item])?;
    let icon = Image::from_bytes(TRAY_ICON_NORMAL)?;

    let state_for_menu = Arc::clone(state);
    let tray = TrayIconBuilder::with_id("a2a-link-tray")
        .icon(icon)
        .tooltip("A2A-Link · 节点未启动")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id.as_ref() {
            MENU_OPEN_ID => show_main_window(app),
            MENU_KILL_TOGGLE_ID => {
                let is_active = state_for_menu.kill_active.load(Ordering::SeqCst);
                let _ = app.emit(
                    "a2a://tray-toggle-kill",
                    json!({ "target_active": !is_active }),
                );
                let state_bg = Arc::clone(&state_for_menu);
                let app_bg = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(client) = state_bg.client.read().await.clone() {
                        let res = if is_active {
                            client.resume_node().await
                        } else {
                            client.kill_switch(Some("triggered from system tray")).await
                        };
                        if res.is_ok() {
                            let visual = if is_active {
                                TrayVisualStatus::Normal
                            } else {
                                TrayVisualStatus::Paused
                            };
                            apply_tray_visual(&state_bg, visual);
                            let _ = app_bg.emit("a2a://refresh-requested", json!({}));
                        }
                    }
                });
            }
            MENU_QUIT_ID => {
                stop_sse_stream(&state_for_menu);
                state_for_menu
                    .supervisor
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .stop_all();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    if let Ok(mut guard) = state.tray_icon.lock() {
        *guard = Some(tray);
    }
    if let Ok(mut guard) = state.tray_kill_item.lock() {
        *guard = Some(kill_item);
    }
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let desktop_state = Arc::new(DesktopState::default());
    let state_for_setup = Arc::clone(&desktop_state);
    let state_for_window = Arc::clone(&desktop_state);
    let state_for_exit = Arc::clone(&desktop_state);

    let app = tauri::Builder::default()
        .manage(desktop_state)
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .setup(move |app| {
            setup_tray(app.handle(), &state_for_setup)?;
            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    if state_for_window.minimize_to_tray.load(Ordering::SeqCst) {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            probe_local_node,
            get_bootstrap_status,
            setup_and_start_node,
            unlock_and_start_node,
            stop_managed_node,
            connect_manual,
            disconnect_node,
            control_status,
            control_kill,
            control_resume,
            control_peers,
            control_revoke_peer,
            control_update_peer_policy,
            control_pairings,
            control_create_pairing,
            control_create_scoped_pairing,
            control_start_pairing,
            control_poll_pairing,
            control_confirm_pairing,
            control_lookup_pairing,
            control_respond_pairing,
            control_accept_pairing,
            control_revoke_pairing,
            control_knocks,
            control_decide_knock,
            control_doorbell,
            control_put_doorbell,
            control_agents,
            control_select_agents,
            control_controlled_agents,
            control_put_controlled_agents,
            control_surfaces,
            control_put_surfaces,
            control_transfer,
            control_put_transfer,
            control_storage_drop,
            control_put_storage_drop,
            control_compute,
            control_jobs,
            control_cancel_job,
            control_approvals,
            control_decide_approval,
            control_audit,
            set_tray_state,
            set_window_theme,
            notify_approval,
            get_minimize_to_tray,
            set_minimize_to_tray,
            get_autostart,
            set_autostart,
        ])
        .build(tauri::generate_context!())
        .expect("error while building A2A-Link Desktop");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            stop_sse_stream(&state_for_exit);
            state_for_exit
                .supervisor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .stop_all();
        }
    });
}

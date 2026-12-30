#![forbid(unsafe_code)]

//! Thin MCP (Model Context Protocol) stdio server for A2A-Link v0.7.1.
//!
//! Framing is standard JSON-RPC 2.0 over newline-delimited stdio. Exposes:
//! - `a2a_find`: verified local + peer discovery with `circle` & `surface_kind` filtering
//! - `a2a_ask_peer` / `a2a_list_files` / `a2a_read_file`: high-level L0 A-class peer helpers
//! - `a2a_call`: low-level A-class `resource.read` locally or over blind relay (`a2a-session-aead-v1`)
//! - `a2a_audit`: local signed audit log verification
//! - `a2a_operate`: invoke Node A's universal controlled agent surface
//! - `a2a_drop_create`: request a one-time sealed drop slot on Node C
//! - `a2a_drop_claim`: verify dual `sha256_cipher`, pull ciphertext from Node C,
//!   decrypt locally using the in-memory `K_data` (never written to disk or sent
//!   to Node C), verify `sha256_plain`, and write to a safe output path
//! - `a2a_transfer_run`: run `direct_return` or `sealed_drop` transfers on Node B
//!   (auto-generating ephemeral `K_data` locally for `sealed_drop`)
//! - `a2a_job_status` / `a2a_job_cancel`: monitor or cancel cross-node async jobs

use a2a_protocol::{Action, CapabilityCard, RiskClass, SideEffect, StandardSurfaceKind};
use a2a_runtime::{
    audit, call, decrypt_sealed_bytes, find_with_peers_filtered, load_node_profile, load_peers,
    node_profile_path, L0CardFormat, NodeClient, PeerBundle, PersistentSessionClient, TrustCircle,
};
use a2a_transport::{validate_gateway_url, ClientConfig, SESSION_EXTENSION_NAMESPACE};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use rand08::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use zeroize::Zeroizing;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "a2a-mcp";
pub const DEFAULT_MCP_POOL_SIZE: usize = 4;
pub const MAX_MCP_POOL_SIZE: usize = 64;
pub const MAX_MCP_CLIENT_CACHE_ENTRIES: usize = 16;
const MAX_EPHEMERAL_DROP_KEYS: usize = 128;

/// Server configuration for `a2a-mcp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfig {
    pub state_dir: PathBuf,
    /// When `false` (the default), tool arguments attempting to override
    /// `state_dir` are rejected with `isError: true`.
    pub allow_state_dir_override: bool,
    /// Optional default blind relay WebSocket URL (`wss://` required unless
    /// `allow_insecure_loopback` is enabled for loopback IP literals).
    pub default_relay: Option<String>,
    /// When `false` (the default) and `default_relay` is set, tool arguments
    /// attempting to override `relay` are rejected with `isError: true`.
    pub allow_relay_override: bool,
    /// Permits `ws://127.0.0.1` / `ws://[::1]` IP literals for local tests.
    pub allow_insecure_loopback: bool,
    /// Optional environment variable name supplying the keystore passphrase.
    pub passphrase_env: Option<String>,
    /// Pooled WebSocket connection limit per `(state_dir, relay)` pair.
    pub pool_size: usize,
    /// Optional safe root directory restricting where `a2a_drop_claim` may write
    /// decrypted output files. Defaults to `<state_dir>/claimed` when omitted.
    pub claim_output_dir: Option<PathBuf>,
    /// When `true` (or when `default_relay` is `None`), dynamically reads
    /// `default_relay_url` and `allow_insecure_loopback` from
    /// `<state_dir>/node-profile.json` whenever its mtime changes.
    pub follow_profile: bool,
}

impl McpConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            allow_state_dir_override: false,
            default_relay: None,
            allow_relay_override: false,
            allow_insecure_loopback: false,
            passphrase_env: None,
            pool_size: DEFAULT_MCP_POOL_SIZE,
            claim_output_dir: None,
            follow_profile: false,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.pool_size == 0 || self.pool_size > MAX_MCP_POOL_SIZE {
            return Err(format!(
                "pool_size must be between 1 and {MAX_MCP_POOL_SIZE}"
            ));
        }
        if let Some(ref var) = self.passphrase_env {
            validate_env_var_name(var)?;
        }
        if let Some(ref relay) = self.default_relay {
            validate_relay_url(relay, self.allow_insecure_loopback)?;
        }
        Ok(())
    }
}

/// Validate an environment variable selector name without touching its value.
pub fn validate_env_var_name(var: &str) -> Result<(), String> {
    if var.is_empty()
        || !var
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return Err(format!("invalid --passphrase-env `{var}`"));
    }
    Ok(())
}

fn validate_relay_url(url: &str, allow_insecure_loopback: bool) -> Result<(), String> {
    if url.is_empty() {
        return Err("relay URL must not be empty".into());
    }
    let config = ClientConfig {
        allow_insecure_loopback,
    };
    validate_gateway_url(url, config).map_err(|error| error.to_string())
}

#[derive(Debug, Clone)]
struct CachedProfileRelay {
    modified: Option<SystemTime>,
    relay: Option<(String, bool)>,
}

/// Stateful stdio MCP server holding a warm [`NodeClient`], pooled
/// [`PersistentSessionClient`] connections, and in-memory-only ephemeral
/// `K_data` keys for Sealed Drop decryption (never persisted to disk).
pub struct McpServer {
    config: McpConfig,
    runtime: tokio::runtime::Runtime,
    node_clients: HashMap<PathBuf, Arc<NodeClient>>,
    node_client_order: VecDeque<PathBuf>,
    session_clients: HashMap<(PathBuf, String, bool), Arc<PersistentSessionClient>>,
    session_client_order: VecDeque<(PathBuf, String, bool)>,
    ephemeral_drop_keys: HashMap<String, Zeroizing<[u8; 32]>>,
    ephemeral_drop_key_order: VecDeque<String>,
    profile_relays: HashMap<PathBuf, CachedProfileRelay>,
}

impl McpServer {
    pub fn new(config: McpConfig) -> Result<Self, String> {
        config.validate()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| format!("failed to build async runtime: {error}"))?;
        Ok(Self {
            config,
            runtime,
            node_clients: HashMap::new(),
            node_client_order: VecDeque::new(),
            session_clients: HashMap::new(),
            session_client_order: VecDeque::new(),
            ephemeral_drop_keys: HashMap::new(),
            ephemeral_drop_key_order: VecDeque::new(),
            profile_relays: HashMap::new(),
        })
    }

    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    fn store_ephemeral_drop_key(&mut self, claim_id: &str, key: Zeroizing<[u8; 32]>) {
        if self.ephemeral_drop_keys.len() >= MAX_EPHEMERAL_DROP_KEYS {
            if let Some(oldest) = self.ephemeral_drop_key_order.pop_front() {
                self.ephemeral_drop_keys.remove(&oldest);
            }
        }
        self.ephemeral_drop_key_order
            .push_back(claim_id.to_string());
        self.ephemeral_drop_keys.insert(claim_id.to_string(), key);
    }

    /// Handle one JSON-RPC message using this server's warm session cache.
    /// Returns `None` for notifications (no response).
    pub fn handle_request(&mut self, request: &Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str);
        let is_notification = id.is_none();
        let result = match method {
            Some("initialize") => Ok(initialize_result()),
            Some("tools/list") => Ok(json!({ "tools": tool_defs_for_config(&self.config) })),
            Some("tools/call") => self.tools_call(request.get("params").unwrap_or(&Value::Null)),
            Some("ping") => Ok(json!({})),
            Some(other) => Err(rpc_error(-32601, format!("method not found: {other}"))),
            None => Err(rpc_error(-32600, "invalid request: missing method".into())),
        };
        if is_notification {
            return None;
        }
        let id = id.unwrap_or(Value::Null);
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
        })
    }

    fn read_profile_relay(&mut self, dir: &Path) -> Result<Option<(String, bool)>, String> {
        let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let profile_path = node_profile_path(dir);
        let modified = std::fs::metadata(&profile_path)
            .ok()
            .and_then(|meta| meta.modified().ok());
        if let Some(cached) = self.profile_relays.get(&canonical_dir) {
            if cached.modified == modified {
                return Ok(cached.relay.clone());
            }
        }
        let relay = if profile_path.exists() {
            match load_node_profile(dir) {
                Ok(Some(profile)) => profile
                    .default_relay_url
                    .map(|url| url.trim().to_string())
                    .filter(|url| !url.is_empty())
                    .map(|url| (url, profile.allow_insecure_loopback)),
                Ok(None) => None,
                Err(error) => return Err(format!("invalid node-profile.json: {error}")),
            }
        } else {
            None
        };
        if let Some((ref url, allow_lb)) = relay {
            validate_relay_url(url, allow_lb || self.config.allow_insecure_loopback)?;
        }
        self.profile_relays.insert(
            canonical_dir,
            CachedProfileRelay {
                modified,
                relay: relay.clone(),
            },
        );
        Ok(relay)
    }

    fn resolve_effective_relay(
        &mut self,
        dir: &Path,
        arguments: &Value,
        prefer_profile_when_unset: bool,
    ) -> Result<Option<(String, bool)>, String> {
        if let Some(raw_relay) = arguments.get("relay").filter(|v| !v.is_null()) {
            if !self.config.allow_relay_override {
                return Err(
                    "relay override is disabled: pass --allow-relay-override to permit per-call relay arguments"
                        .into(),
                );
            }
            let Some(url) = raw_relay.as_str() else {
                return Err("relay must be a string".into());
            };
            validate_relay_url(url, self.config.allow_insecure_loopback)?;
            return Ok(Some((url.to_string(), self.config.allow_insecure_loopback)));
        }

        if self.config.follow_profile {
            if let Some((url, allow_lb)) = self.read_profile_relay(dir)? {
                return Ok(Some((url, allow_lb || self.config.allow_insecure_loopback)));
            }
        }

        if let Some(ref default_relay) = self.config.default_relay {
            validate_relay_url(default_relay, self.config.allow_insecure_loopback)?;
            return Ok(Some((
                default_relay.clone(),
                self.config.allow_insecure_loopback,
            )));
        }

        if prefer_profile_when_unset {
            if let Some((url, allow_lb)) = self.read_profile_relay(dir)? {
                return Ok(Some((url, allow_lb || self.config.allow_insecure_loopback)));
            }
        }

        Ok(None)
    }

    fn warm_session_client(
        &mut self,
        dir: &Path,
        relay_url: &str,
        allow_insecure_loopback: bool,
    ) -> Result<Arc<PersistentSessionClient>, String> {
        let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let session_key = (
            canonical_dir.clone(),
            relay_url.to_string(),
            allow_insecure_loopback,
        );
        if let Some(existing) = self.session_clients.get(&session_key) {
            return Ok(Arc::clone(existing));
        }
        let node_client = if let Some(existing) = self.node_clients.get(&canonical_dir) {
            Arc::clone(existing)
        } else {
            let loaded = Arc::new(NodeClient::load(dir).map_err(|error| error.to_string())?);
            if self.node_clients.len() >= MAX_MCP_CLIENT_CACHE_ENTRIES {
                if let Some(oldest) = self.node_client_order.pop_front() {
                    self.node_clients.remove(&oldest);
                }
            }
            self.node_client_order.push_back(canonical_dir.clone());
            self.node_clients
                .insert(canonical_dir.clone(), Arc::clone(&loaded));
            loaded
        };
        let client_config = ClientConfig {
            allow_insecure_loopback,
        };
        let persistent = Arc::new(
            PersistentSessionClient::new(
                node_client,
                relay_url,
                client_config,
                self.config.pool_size.clamp(1, MAX_MCP_POOL_SIZE),
            )
            .map_err(|error| format!("relay transport error: {error}"))?,
        );
        if self.session_clients.len() >= MAX_MCP_CLIENT_CACHE_ENTRIES {
            if let Some(oldest) = self.session_client_order.pop_front() {
                self.session_clients.remove(&oldest);
            }
        }
        self.session_client_order.push_back(session_key.clone());
        self.session_clients
            .insert(session_key, Arc::clone(&persistent));
        Ok(persistent)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_remote_surface_op(
        &mut self,
        dir: &Path,
        relay_url: &str,
        allow_insecure_loopback: bool,
        peer: Option<&str>,
        capability: &str,
        resource: &str,
        params: &Value,
    ) -> Result<(String, Value), String> {
        let now = now_rfc3339()?;
        let params_text =
            serde_json::to_string(params).map_err(|e| format!("invalid params: {e}"))?;
        let persistent = self.warm_session_client(dir, relay_url, allow_insecure_loopback)?;
        let remote = self
            .runtime
            .block_on(persistent.call(
                peer,
                capability,
                "resource.read",
                resource,
                &params_text,
                &now,
            ))
            .map_err(|error| format_remote_call_error(dir, peer, relay_url, &error.to_string()))?;
        Ok((remote.peer_org_id, remote.call.result))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_remote_peer_read(
        &mut self,
        dir: &Path,
        peer: Option<&str>,
        capability: &str,
        resource: &str,
        params_text: &str,
        relay_url: &str,
        allow_insecure_loopback: bool,
        now: &str,
    ) -> Result<String, String> {
        let persistent = self.warm_session_client(dir, relay_url, allow_insecure_loopback)?;
        let remote = self
            .runtime
            .block_on(persistent.call(
                peer,
                capability,
                "resource.read",
                resource,
                params_text,
                now,
            ))
            .map_err(|error| format_remote_call_error(dir, peer, relay_url, &error.to_string()))?;
        Ok(serde_json::to_string_pretty(&json!({
            "relay": relay_url,
            "session_mode": SESSION_EXTENSION_NAMESPACE,
            "peer_org_id": remote.peer_org_id,
            "capability": remote.call.capability_id,
            "operation": remote.call.operation,
            "resource": remote.call.resource,
            "task_id": remote.call.task_id,
            "receipt": remote.call.receipt,
            "result": remote.call.result,
        }))
        .unwrap_or_else(|_| "{}".into()))
    }

    fn tools_call(&mut self, params: &Value) -> Result<Value, Value> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| rpc_error(-32602, "tools/call requires params.name".into()))?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let outcome: Result<String, String> = (|| {
            let args_obj = match &arguments {
                Value::Object(map) => map,
                Value::Null => {
                    return self.dispatch_tool(name, &serde_json::Map::new(), &json!({}));
                }
                _ => return Err("tool arguments must be a JSON object".into()),
            };
            self.dispatch_tool(name, args_obj, &arguments)
        })();
        match outcome {
            Ok(text) => Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            })),
            Err(error) => Ok(json!({
                "content": [{ "type": "text", "text": error }],
                "isError": true
            })),
        }
    }

    fn dispatch_tool(
        &mut self,
        name: &str,
        args_obj: &serde_json::Map<String, Value>,
        arguments: &Value,
    ) -> Result<String, String> {
        match name {
            "a2a_find" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "format",
                        "include_peers",
                        "circle",
                        "surface_kind",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let format = match arguments.get("format") {
                    None | Some(Value::Null) => L0CardFormat::Json,
                    Some(Value::String(val)) => match val.as_str() {
                        "json" => L0CardFormat::Json,
                        "a2a-agent-card" => L0CardFormat::A2aAgentCard,
                        other => {
                            return Err(format!(
                                "unknown format `{other}`; expected json or a2a-agent-card"
                            ))
                        }
                    },
                    Some(_) => return Err("format must be a string".into()),
                };
                let include_peers = optional_bool(arguments, "include_peers", false)?;
                let circle_filter = match arguments.get("circle") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(TrustCircle::parse(s).ok_or_else(|| {
                        format!("unknown circle `{s}`; expected self_device, friend, or guest")
                    })?),
                    Some(_) => return Err("circle must be a string".into()),
                };
                let surface_kind_filter = match arguments.get("surface_kind") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => {
                        Some(StandardSurfaceKind::parse(s).ok_or_else(|| {
                            format!(
                                "unknown surface_kind `{s}`; expected data, controlled_agent, transfer, storage_drop, or compute"
                            )
                        })?)
                    }
                    Some(_) => return Err("surface_kind must be a string".into()),
                };
                find_with_peers_filtered(
                    &dir,
                    format,
                    include_peers,
                    circle_filter,
                    surface_kind_filter,
                )
                .map_err(|error| error.to_string())
            }
            "a2a_ask_peer" => {
                validate_allowed_keys(
                    args_obj,
                    &["peer", "prompt", "agent", "relay", "state_dir"],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let peer = required_arg(arguments, "peer")?.trim();
                let prompt = required_arg(arguments, "prompt")?;
                let agent = match arguments.get("agent") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
                    Some(Value::String(_)) => return Err("agent must not be empty".into()),
                    Some(_) => return Err("agent must be a string".into()),
                };
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_ask_peer requires a relay: configure node-profile.json (via A2A-Link desktop/CLI) or pass --relay"
                            .to_string()
                    })?;
                let card = resolve_peer_read_card(&dir, peer, &relay_url)?;
                let mut params = json!({
                    "op": "ask",
                    "prompt": prompt,
                });
                if let Some(agent_id) = agent {
                    params["agent"] = Value::String(agent_id.to_string());
                }
                let params_text = serde_json::to_string(&params)
                    .map_err(|error| format!("invalid params: {error}"))?;
                let now = now_rfc3339()?;
                self.execute_remote_peer_read(
                    &dir,
                    Some(peer),
                    &card.card_id,
                    &card.resource,
                    &params_text,
                    &relay_url,
                    allow_lb,
                    &now,
                )
            }
            "a2a_list_files" => {
                validate_allowed_keys(args_obj, &["peer", "path", "relay", "state_dir"])?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let peer = required_arg(arguments, "peer")?.trim();
                let path = match arguments.get("path") {
                    None | Some(Value::Null) => ".",
                    Some(Value::String(s)) if !s.trim().is_empty() => s.as_str(),
                    Some(Value::String(_)) => ".",
                    Some(_) => return Err("path must be a string".into()),
                };
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_list_files requires a relay: configure node-profile.json (via A2A-Link desktop/CLI) or pass --relay"
                            .to_string()
                    })?;
                let card = resolve_peer_read_card(&dir, peer, &relay_url)?;
                let params_text = serde_json::to_string(&json!({
                    "op": "list",
                    "path": path,
                }))
                .map_err(|error| format!("invalid params: {error}"))?;
                let now = now_rfc3339()?;
                self.execute_remote_peer_read(
                    &dir,
                    Some(peer),
                    &card.card_id,
                    &card.resource,
                    &params_text,
                    &relay_url,
                    allow_lb,
                    &now,
                )
            }
            "a2a_read_file" => {
                validate_allowed_keys(args_obj, &["peer", "path", "relay", "state_dir"])?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let peer = required_arg(arguments, "peer")?.trim();
                let path = required_arg(arguments, "path")?;
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_read_file requires a relay: configure node-profile.json (via A2A-Link desktop/CLI) or pass --relay"
                            .to_string()
                    })?;
                let card = resolve_peer_read_card(&dir, peer, &relay_url)?;
                let params_text = serde_json::to_string(&json!({
                    "op": "read",
                    "path": path,
                }))
                .map_err(|error| format!("invalid params: {error}"))?;
                let now = now_rfc3339()?;
                self.execute_remote_peer_read(
                    &dir,
                    Some(peer),
                    &card.card_id,
                    &card.resource,
                    &params_text,
                    &relay_url,
                    allow_lb,
                    &now,
                )
            }
            "a2a_call" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "capability",
                        "operation",
                        "resource",
                        "params",
                        "peer",
                        "relay",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let capability = required_arg(arguments, "capability")?;
                let resource = required_arg(arguments, "resource")?;
                let operation = match arguments.get("operation") {
                    None | Some(Value::Null) => "resource.read",
                    Some(Value::String(op)) => op.as_str(),
                    Some(_) => return Err("operation must be a string".into()),
                };
                let params_text = match arguments.get("params") {
                    None | Some(Value::Null) => "{}".to_string(),
                    Some(Value::String(text)) => text.clone(),
                    Some(value @ Value::Object(_)) => serde_json::to_string(value)
                        .map_err(|error| format!("invalid params: {error}"))?,
                    Some(_) => {
                        return Err("params must be a JSON object or JSON object string".into())
                    }
                };
                let peer = optional_peer(arguments)?;
                let relay = self.resolve_effective_relay(&dir, arguments, peer.is_some())?;
                let now = now_rfc3339()?;

                if let Some((relay_url, allow_lb)) = relay {
                    // Enforce L0 A-class gate fail-closed before touching the network.
                    if operation != "resource.read" {
                        let hint = match operation {
                            "ask" => " Hint: use `a2a_ask_peer` directly, or pass `operation: \"resource.read\"` with `params: {\"op\":\"ask\",\"prompt\":\"...\"}`.",
                            "list" => " Hint: use `a2a_list_files` directly, or pass `operation: \"resource.read\"` with `params: {\"op\":\"list\",\"path\":\".\"}`.",
                            "read" => " Hint: use `a2a_read_file` directly, or pass `operation: \"resource.read\"` with `params: {\"op\":\"read\",\"path\":\"...\"}`.",
                            _ => " Hint: for agent questions or read-only files, use `a2a_ask_peer`, `a2a_list_files`, `a2a_read_file`, or `operation: \"resource.read\"` with `params.op`.",
                        };
                        return Err(format!(
                            "refusing `{operation}` on `{capability}` (relay={relay_url}): L0 only executes A-class `resource.read`. \
                             B/C or side-effecting operations require the L1 dual-human approval path and a \
                             CapabilityGrant; discovery cards never authorize execution.{hint}"
                        ));
                    }
                    self.execute_remote_peer_read(
                        &dir,
                        peer.as_deref(),
                        capability,
                        resource,
                        &params_text,
                        &relay_url,
                        allow_lb,
                        &now,
                    )
                } else {
                    if peer.is_some() {
                        return Err(
                            "remote peer call requires startup --relay, node-profile.json default_relay_url, or a `relay` argument"
                                .into(),
                        );
                    }
                    if operation != "resource.read" && matches!(operation, "ask" | "list" | "read")
                    {
                        return Err(format!(
                            "refusing `{operation}` on `{capability}`: L0 only executes A-class `resource.read`. \
                             Hint: use `a2a_ask_peer` / `a2a_list_files` / `a2a_read_file`, or set `operation: \"resource.read\"` with `params: {{\"op\":\"{operation}\",...}}`."
                        ));
                    }
                    call(&dir, capability, operation, resource, &params_text, &now)
                        .map_err(|error| error.to_string())
                        .map(|summary| {
                            serde_json::to_string_pretty(&json!({
                                "capability": summary.capability_id,
                                "operation": summary.operation,
                                "resource": summary.resource,
                                "task_id": summary.task_id,
                                "receipt": summary.receipt,
                                "result": summary.result,
                            }))
                            .unwrap_or_else(|_| "{}".into())
                        })
                }
            }
            "a2a_audit" => {
                validate_allowed_keys(args_obj, &["verify", "state_dir"])?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let verify = optional_bool(arguments, "verify", true)?;
                audit(&dir, verify)
                    .map_err(|error| error.to_string())
                    .map(|(summary, events)| {
                        serde_json::to_string_pretty(&json!({
                            "events": summary.events,
                            "verified": summary.verified,
                            "last_event_hash": summary.last_event_hash,
                            "log": events,
                        }))
                        .unwrap_or_else(|_| "{}".into())
                    })
            }
            "a2a_operate" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "peer",
                        "capability",
                        "resource",
                        "profile_id",
                        "intent",
                        "output_schema",
                        "relay",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_operate requires startup --relay, node-profile.json default_relay_url, or `relay`"
                            .to_string()
                    })?;
                let peer = optional_peer(arguments)?;
                let capability = required_arg(arguments, "capability")?;
                let resource = required_arg(arguments, "resource")?;
                let profile_id = required_arg(arguments, "profile_id")?;
                let intent = required_arg(arguments, "intent")?;
                let mut params = json!({
                    "op": "operate",
                    "profile_id": profile_id,
                    "intent": intent,
                });
                if let Some(schema) = arguments.get("output_schema").filter(|v| !v.is_null()) {
                    params["output_schema"] = schema.clone();
                }
                let (peer_org, result) = self.execute_remote_surface_op(
                    &dir,
                    &relay_url,
                    allow_lb,
                    peer.as_deref(),
                    capability,
                    resource,
                    &params,
                )?;
                Ok(serde_json::to_string_pretty(&json!({
                    "peer_org_id": peer_org,
                    "result": result,
                }))
                .unwrap_or_else(|_| "{}".into()))
            }
            "a2a_drop_create" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "peer",
                        "capability",
                        "resource",
                        "max_bytes",
                        "ttl_secs",
                        "relay",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_drop_create requires startup --relay, node-profile.json default_relay_url, or `relay`"
                            .to_string()
                    })?;
                let peer = optional_peer(arguments)?;
                let capability = required_arg(arguments, "capability")?;
                let resource = required_arg(arguments, "resource")?;
                let mut params = json!({ "op": "drop.create" });
                if let Some(max_bytes) = arguments.get("max_bytes").and_then(Value::as_u64) {
                    params["max_bytes"] = json!(max_bytes);
                }
                if let Some(ttl_secs) = arguments.get("ttl_secs").and_then(Value::as_u64) {
                    params["ttl_secs"] = json!(ttl_secs);
                }
                let (peer_org, result) = self.execute_remote_surface_op(
                    &dir,
                    &relay_url,
                    allow_lb,
                    peer.as_deref(),
                    capability,
                    resource,
                    &params,
                )?;
                Ok(serde_json::to_string_pretty(&json!({
                    "peer_org_id": peer_org,
                    "result": result,
                }))
                .unwrap_or_else(|_| "{}".into()))
            }
            "a2a_transfer_run" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "peer",
                        "capability",
                        "resource",
                        "source_url",
                        "mode",
                        "claim_id",
                        "upload_endpoint",
                        "upload_token",
                        "chunk_size",
                        "max_bytes",
                        "async",
                        "relay",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_transfer_run requires startup --relay, node-profile.json default_relay_url, or `relay`"
                            .to_string()
                    })?;
                let peer = optional_peer(arguments)?;
                let capability = required_arg(arguments, "capability")?;
                let resource = required_arg(arguments, "resource")?;
                let source_url = required_arg(arguments, "source_url")?;
                let mode = arguments
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("direct_return");
                let is_async = optional_bool(arguments, "async", false)?;

                let mut params = json!({
                    "op": "transfer.run",
                    "source_url": source_url,
                    "mode": mode,
                    "async": is_async,
                });
                if let Some(max_bytes) = arguments.get("max_bytes").and_then(Value::as_u64) {
                    params["max_bytes"] = json!(max_bytes);
                }
                let mut key_held_locally = false;
                if matches!(mode, "sealed_drop" | "push_sealed") {
                    let claim_id = required_arg(arguments, "claim_id")?;
                    let upload_endpoint = required_arg(arguments, "upload_endpoint")?;
                    let upload_token = required_arg(arguments, "upload_token")?;
                    // Generate a fresh 256-bit K_data locally; keep in memory
                    // only (never written to disk and never sent to Node C).
                    let mut raw_key = Zeroizing::new([0u8; 32]);
                    OsRng.fill_bytes(&mut *raw_key);
                    let key_b64 = Zeroizing::new(BASE64_STD.encode(*raw_key));
                    self.store_ephemeral_drop_key(claim_id, raw_key);
                    key_held_locally = true;

                    params["claim_id"] = json!(claim_id);
                    params["upload_endpoint"] = json!(upload_endpoint);
                    params["upload_token"] = json!(upload_token);
                    params["key_data_b64"] = json!(key_b64.as_str());
                    if let Some(cs) = arguments.get("chunk_size").and_then(Value::as_u64) {
                        params["chunk_size"] = json!(cs);
                    }
                } else if mode != "direct_return" {
                    return Err(format!(
                        "unknown transfer mode `{mode}`; expected direct_return or sealed_drop"
                    ));
                }

                let (peer_org, result) = self.execute_remote_surface_op(
                    &dir,
                    &relay_url,
                    allow_lb,
                    peer.as_deref(),
                    capability,
                    resource,
                    &params,
                )?;
                Ok(serde_json::to_string_pretty(&json!({
                    "peer_org_id": peer_org,
                    "mode": mode,
                    "key_held_locally": key_held_locally,
                    "result": result,
                }))
                .unwrap_or_else(|_| "{}".into()))
            }
            "a2a_drop_claim" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "peer",
                        "capability",
                        "resource",
                        "claim_id",
                        "expected_sha256_cipher",
                        "expected_sha256_plain",
                        "output_file",
                        "delete_after_claim",
                        "relay",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        "a2a_drop_claim requires startup --relay, node-profile.json default_relay_url, or `relay`"
                            .to_string()
                    })?;
                let peer = optional_peer(arguments)?;
                let capability = required_arg(arguments, "capability")?;
                let resource = required_arg(arguments, "resource")?;
                let claim_id = required_arg(arguments, "claim_id")?;
                let expected_cipher = arguments
                    .get("expected_sha256_cipher")
                    .and_then(Value::as_str);
                let expected_plain = arguments
                    .get("expected_sha256_plain")
                    .and_then(Value::as_str);
                let delete_after_claim = optional_bool(arguments, "delete_after_claim", true)?;

                let key_data = self.ephemeral_drop_keys.remove(claim_id).ok_or_else(|| {
                    format!(
                        "no local ephemeral K_data found for claim_id `{claim_id}`; run a2a_transfer_run(mode=\"sealed_drop\") in this session first"
                    )
                })?;

                // Stream-pull encrypted chunks from Node C via A2A-Link.
                let mut offset: u64 = 0;
                let mut sealed_bytes = Vec::new();
                let mut remote_sha256_cipher = String::new();
                let mut peer_org;
                let mut deleted;
                loop {
                    let params = json!({
                        "op": "drop.claim",
                        "claim_id": claim_id,
                        "offset": offset,
                        "max_bytes": 524_288u64,
                        "delete_after_claim": delete_after_claim,
                    });
                    let (org, resp) = self.execute_remote_surface_op(
                        &dir,
                        &relay_url,
                        allow_lb,
                        peer.as_deref(),
                        capability,
                        resource,
                        &params,
                    )?;
                    peer_org = org;
                    let claim_obj = resp
                        .get("data")
                        .and_then(|d| d.get("claim"))
                        .ok_or_else(|| "missing claim payload from storage node".to_string())?;
                    let chunk_b64 = claim_obj
                        .get("ciphertext_b64")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "missing ciphertext_b64 in claim response".to_string())?;
                    let chunk = BASE64_STD
                        .decode(chunk_b64)
                        .map_err(|_| "invalid base64 ciphertext chunk".to_string())?;
                    if let Some(sha) = claim_obj.get("sha256_cipher").and_then(Value::as_str) {
                        remote_sha256_cipher = sha.to_string();
                    }
                    deleted = claim_obj
                        .get("deleted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    offset = offset.saturating_add(chunk.len() as u64);
                    sealed_bytes.extend_from_slice(&chunk);
                    let eof = claim_obj
                        .get("eof")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    if eof || chunk.is_empty() {
                        break;
                    }
                }

                // Dual hash verification + local ChaCha20-Poly1305 AEAD decryption.
                let (plaintext, sha256_plain, sha256_cipher) =
                    decrypt_sealed_bytes(claim_id, &key_data, &sealed_bytes)
                        .map_err(|e| format!("sealed drop decryption failed: {e}"))?;
                if !remote_sha256_cipher.is_empty() && remote_sha256_cipher != sha256_cipher {
                    return Err(format!(
                        "sha256_cipher mismatch between Node C ({remote_sha256_cipher}) and downloaded bytes ({sha256_cipher})"
                    ));
                }
                if let Some(exp) = expected_cipher {
                    if exp != sha256_cipher {
                        return Err(format!(
                            "sha256_cipher mismatch against expected receipt ({exp} != {sha256_cipher})"
                        ));
                    }
                }
                if let Some(exp) = expected_plain {
                    if exp != sha256_plain {
                        return Err(format!(
                            "sha256_plain mismatch against expected receipt ({exp} != {sha256_plain})"
                        ));
                    }
                }

                let mut saved_path: Option<PathBuf> = None;
                if let Some(out_name) = arguments.get("output_file").and_then(Value::as_str) {
                    let safe_path = resolve_safe_claim_output_path(&self.config, &dir, out_name)?;
                    if let Some(parent) = safe_path.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create output dir: {e}"))?;
                    }
                    fs::write(&safe_path, &plaintext)
                        .map_err(|e| format!("failed to write decrypted output: {e}"))?;
                    saved_path = Some(safe_path);
                }

                let text_preview = if plaintext.len() <= 64 * 1024 {
                    std::str::from_utf8(&plaintext).ok().map(str::to_string)
                } else {
                    None
                };

                Ok(serde_json::to_string_pretty(&json!({
                    "peer_org_id": peer_org,
                    "claim_id": claim_id,
                    "verified": true,
                    "deleted_on_storage": deleted,
                    "plain_bytes": plaintext.len(),
                    "cipher_bytes": sealed_bytes.len(),
                    "sha256_plain": sha256_plain,
                    "sha256_cipher": sha256_cipher,
                    "output_path": saved_path,
                    "text": text_preview,
                    "plaintext_b64": if saved_path.is_none() && text_preview.is_none() {
                        Some(BASE64_STD.encode(&plaintext))
                    } else {
                        None
                    },
                }))
                .unwrap_or_else(|_| "{}".into()))
            }
            "a2a_job_status" | "a2a_job_cancel" => {
                validate_allowed_keys(
                    args_obj,
                    &[
                        "peer",
                        "capability",
                        "resource",
                        "job_id",
                        "relay",
                        "state_dir",
                    ],
                )?;
                let dir = resolve_state_dir(&self.config, arguments)?;
                let (relay_url, allow_lb) = self
                    .resolve_effective_relay(&dir, arguments, true)?
                    .ok_or_else(|| {
                        format!(
                            "{name} requires startup --relay, node-profile.json default_relay_url, or `relay`"
                        )
                    })?;
                let peer = optional_peer(arguments)?;
                let capability = required_arg(arguments, "capability")?;
                let resource = required_arg(arguments, "resource")?;
                let job_id = required_arg(arguments, "job_id")?;
                let op = if name == "a2a_job_status" {
                    "job.status"
                } else {
                    "job.cancel"
                };
                let (peer_org, result) = self.execute_remote_surface_op(
                    &dir,
                    &relay_url,
                    allow_lb,
                    peer.as_deref(),
                    capability,
                    resource,
                    &json!({ "op": op, "job_id": job_id }),
                )?;
                Ok(serde_json::to_string_pretty(&json!({
                    "peer_org_id": peer_org,
                    "result": result,
                }))
                .unwrap_or_else(|_| "{}".into()))
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }
}

fn resolve_safe_claim_output_path(
    config: &McpConfig,
    state_dir: &Path,
    relative_name: &str,
) -> Result<PathBuf, String> {
    let trimmed = relative_name.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("output_file must not be empty".into());
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err("output_file must be a safe relative filename without path traversal".into());
    }
    let base_dir = config
        .claim_output_dir
        .clone()
        .unwrap_or_else(|| state_dir.join("claimed"));
    Ok(base_dir.join(rel))
}

fn optional_peer(arguments: &Value) -> Result<Option<String>, String> {
    match arguments.get("peer") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(p)) if !p.trim().is_empty() => Ok(Some(p.trim().to_string())),
        Some(Value::String(_)) => Err("peer must not be empty".into()),
        Some(_) => Err("peer must be a string".into()),
    }
}

/// Handle one JSON-RPC message with the default locked `--state-dir` policy.
/// Returns `None` for notifications (no response).
pub fn handle_request(state_dir: &Path, request: &Value) -> Option<Value> {
    let config = McpConfig::new(state_dir);
    handle_request_with_config(&config, request)
}

/// Handle one JSON-RPC message using explicit [`McpConfig`].
/// Returns `None` for notifications (no response).
pub fn handle_request_with_config(config: &McpConfig, request: &Value) -> Option<Value> {
    let mut server = match McpServer::new(config.clone()) {
        Ok(server) => server,
        Err(error) => {
            let id = request.get("id").cloned()?;
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": rpc_error(-32602, error)
            }));
        }
    };
    server.handle_request(request)
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
        "instructions": "A2A-Link v0.7.0 server: three-circle discovery (a2a_find), A-class calls (a2a_call), \
                         universal controlled agent operation (a2a_operate), sealed drop slots (a2a_drop_create / \
                         a2a_drop_claim), native high-speed transfers (a2a_transfer_run), async job control \
                         (a2a_job_status / a2a_job_cancel), and audit verification (a2a_audit)."
    })
}

/// Tool descriptors advertised by `tools/list` under the default locked policy.
pub fn tool_defs() -> Value {
    tool_defs_with_config(false)
}

/// Tool descriptors advertised by `tools/list`, exposing `state_dir` only when
/// overrides are enabled.
pub fn tool_defs_with_config(allow_state_dir_override: bool) -> Value {
    let mut config = McpConfig::new("");
    config.allow_state_dir_override = allow_state_dir_override;
    tool_defs_for_config(&config)
}

/// Tool descriptors advertised by `tools/list` for a full [`McpConfig`].
pub fn tool_defs_for_config(config: &McpConfig) -> Value {
    let add_common_remote_props = |props: &mut serde_json::Map<String, Value>| {
        props.insert("capability".into(), json!({ "type": "string" }));
        props.insert("resource".into(), json!({ "type": "string" }));
        props.insert(
            "peer".into(),
            json!({
                "type": "string",
                "description": "Optional imported peer org_id for cross-device Relay calls."
            }),
        );
        if config.allow_relay_override {
            props.insert(
                "relay".into(),
                json!({
                    "type": "string",
                    "description": "Blind relay WebSocket URL (wss:// required; ws:// loopback IP literals only when --allow-insecure-loopback is enabled)."
                }),
            );
        }
        if config.allow_state_dir_override {
            props.insert("state_dir".into(), json!({ "type": "string" }));
        }
    };

    let mut find_props = serde_json::Map::from_iter([
        (
            "format".into(),
            json!({ "type": "string", "enum": ["json", "a2a-agent-card"] }),
        ),
        (
            "include_peers".into(),
            json!({
                "type": "boolean",
                "default": false,
                "description": "Include verified imported peer capability cards and surface/agent projections (discovery only)."
            }),
        ),
        (
            "circle".into(),
            json!({
                "type": "string",
                "enum": ["self_device", "friend", "guest"],
                "description": "Filter discovered nodes by trust circle."
            }),
        ),
        (
            "surface_kind".into(),
            json!({
                "type": "string",
                "enum": ["data", "controlled_agent", "transfer", "storage_drop", "compute"],
                "description": "Filter discovered nodes by standard surface kind."
            }),
        ),
    ]);
    let mut call_props = serde_json::Map::from_iter([
        (
            "capability".into(),
            json!({
                "type": "string",
                "description": "Target capability `card_id` discovered via `a2a_find` (e.g. `cap-org-peer-harness`). For most peer tasks prefer `a2a_ask_peer`, `a2a_list_files`, or `a2a_read_file`."
            }),
        ),
        (
            "operation".into(),
            json!({
                "type": "string",
                "default": "resource.read",
                "enum": ["resource.read"],
                "description": "Must be `resource.read` for L0 A-class calls. Pass the surface sub-operation (`ask`, `list`, `read`) inside `params.op`, NOT here."
            }),
        ),
        (
            "resource".into(),
            json!({
                "type": "string",
                "description": "Exact resource URI bound to the target capability card (e.g. `a2a://org-peer.local`)."
            }),
        ),
        (
            "params".into(),
            json!({
                "description": "JSON object parameters specifying the L0 surface sub-operation, e.g. {\"op\":\"list\",\"path\":\".\"}, {\"op\":\"read\",\"path\":\"README.md\"}, or {\"op\":\"ask\",\"prompt\":\"...\",\"agent\":\"codex\"}."
            }),
        ),
        (
            "peer".into(),
            json!({
                "type": "string",
                "description": "Optional imported peer `org_id` for cross-device Relay calls."
            }),
        ),
    ]);
    let mut ask_props = serde_json::Map::from_iter([
        (
            "peer".into(),
            json!({
                "type": "string",
                "description": "Trusted peer `org_id` (discoverable via `a2a_find` with `include_peers: true`)."
            }),
        ),
        (
            "prompt".into(),
            json!({
                "type": "string",
                "description": "Question or task prompt to send to the remote peer's allowlisted CLI agent."
            }),
        ),
        (
            "agent".into(),
            json!({
                "type": "string",
                "description": "Optional allowlisted agent ID on the peer (e.g. `codex`, `agy`, `gemini`, `claude`). Defaults to the peer's default agent."
            }),
        ),
    ]);
    let mut list_props = serde_json::Map::from_iter([
        (
            "peer".into(),
            json!({
                "type": "string",
                "description": "Trusted peer `org_id`."
            }),
        ),
        (
            "path".into(),
            json!({
                "type": "string",
                "default": ".",
                "description": "Relative directory path inside the peer's read-only shared folders (defaults to `.`)."
            }),
        ),
    ]);
    let mut read_props = serde_json::Map::from_iter([
        (
            "peer".into(),
            json!({
                "type": "string",
                "description": "Trusted peer `org_id`."
            }),
        ),
        (
            "path".into(),
            json!({
                "type": "string",
                "description": "Relative file path inside the peer's read-only shared folders."
            }),
        ),
    ]);
    if config.allow_relay_override {
        let relay_schema = json!({
            "type": "string",
            "description": "Blind relay WebSocket URL (wss:// required; ws:// loopback IP literals only when --allow-insecure-loopback is enabled)."
        });
        call_props.insert("relay".into(), relay_schema.clone());
        ask_props.insert("relay".into(), relay_schema.clone());
        list_props.insert("relay".into(), relay_schema.clone());
        read_props.insert("relay".into(), relay_schema);
    }
    let mut audit_props = serde_json::Map::from_iter([(
        "verify".into(),
        json!({ "type": "boolean", "default": true }),
    )]);
    if config.allow_state_dir_override {
        let sd_schema =
            json!({ "type": "string", "description": "Override the L0 state directory." });
        find_props.insert("state_dir".into(), sd_schema.clone());
        call_props.insert("state_dir".into(), sd_schema.clone());
        ask_props.insert("state_dir".into(), sd_schema.clone());
        list_props.insert("state_dir".into(), sd_schema.clone());
        read_props.insert("state_dir".into(), sd_schema.clone());
        audit_props.insert("state_dir".into(), sd_schema);
    }

    let mut operate_props = serde_json::Map::from_iter([
        (
            "profile_id".into(),
            json!({ "type": "string", "description": "Controlled agent profile ID on the remote node." }),
        ),
        (
            "intent".into(),
            json!({ "type": "string", "description": "Natural-language task intent to run under the profile's guardrails and egress proxy." }),
        ),
        (
            "output_schema".into(),
            json!({ "description": "Optional JSON schema constraining the structured output." }),
        ),
    ]);
    add_common_remote_props(&mut operate_props);

    let mut drop_create_props = serde_json::Map::from_iter([
        (
            "max_bytes".into(),
            json!({ "type": "integer", "minimum": 1 }),
        ),
        (
            "ttl_secs".into(),
            json!({ "type": "integer", "minimum": 1, "maximum": 86400 }),
        ),
    ]);
    add_common_remote_props(&mut drop_create_props);

    let mut drop_claim_props = serde_json::Map::from_iter([
        ("claim_id".into(), json!({ "type": "string" })),
        ("expected_sha256_cipher".into(), json!({ "type": "string" })),
        ("expected_sha256_plain".into(), json!({ "type": "string" })),
        (
            "output_file".into(),
            json!({ "type": "string", "description": "Optional safe relative output filename inside the local claimed directory." }),
        ),
        (
            "delete_after_claim".into(),
            json!({ "type": "boolean", "default": true }),
        ),
    ]);
    add_common_remote_props(&mut drop_claim_props);

    let mut transfer_props = serde_json::Map::from_iter([
        ("source_url".into(), json!({ "type": "string" })),
        (
            "mode".into(),
            json!({ "type": "string", "enum": ["direct_return", "sealed_drop"], "default": "direct_return" }),
        ),
        ("claim_id".into(), json!({ "type": "string" })),
        ("upload_endpoint".into(), json!({ "type": "string" })),
        ("upload_token".into(), json!({ "type": "string" })),
        (
            "chunk_size".into(),
            json!({ "type": "integer", "minimum": 1024 }),
        ),
        (
            "max_bytes".into(),
            json!({ "type": "integer", "minimum": 1 }),
        ),
        (
            "async".into(),
            json!({ "type": "boolean", "default": false }),
        ),
    ]);
    add_common_remote_props(&mut transfer_props);

    let mut job_props =
        serde_json::Map::from_iter([("job_id".into(), json!({ "type": "string" }))]);
    add_common_remote_props(&mut job_props);

    json!([
        {
            "name": "a2a_find",
            "description": "Verify and list locally registered and imported peer A2A-Link discovery cards, with optional circle and surface_kind filters.",
            "inputSchema": {
                "type": "object",
                "properties": find_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_ask_peer",
            "description": "Ask a trusted remote peer's allowlisted local CLI agent over the encrypted blind Relay (L0 A-class resource.read). Automatically resolves the peer's capability card and resource.",
            "inputSchema": {
                "type": "object",
                "required": ["peer", "prompt"],
                "properties": ask_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_list_files",
            "description": "List files in a trusted remote peer's read-only shared folders over the encrypted blind Relay (L0 A-class resource.read). Automatically resolves the peer's capability card and resource.",
            "inputSchema": {
                "type": "object",
                "required": ["peer"],
                "properties": list_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_read_file",
            "description": "Read a file from a trusted remote peer's read-only shared folders over the encrypted blind Relay (L0 A-class resource.read). Automatically resolves the peer's capability card and resource.",
            "inputSchema": {
                "type": "object",
                "required": ["peer", "path"],
                "properties": read_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_call",
            "description": "Low-level L0 A-class resource.read invocation (local or across a blind Relay). For asking a peer agent or browsing/reading peer files, prefer `a2a_ask_peer`, `a2a_list_files`, or `a2a_read_file`. B/C operations fail closed.",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource"],
                "properties": call_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_audit",
            "description": "Show the local signed audit log and optionally verify every signature and the hash chain.",
            "inputSchema": {
                "type": "object",
                "properties": audit_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_operate",
            "description": "Invoke a remote node's Universal Controlled Agent Surface under its isolated profile, local anti-SSRF egress proxy, approval gate, and output credential redaction.",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource", "profile_id", "intent"],
                "properties": operate_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_drop_create",
            "description": "Allocate a one-time owner-bound encrypted blind drop slot on a remote Storage Drop node (Node C).",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource"],
                "properties": drop_create_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_drop_claim",
            "description": "Pull sealed ciphertext from a remote Storage Drop node (Node C), verify dual sha256_cipher digests, and decrypt locally using the session's ephemeral in-memory K_data.",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource", "claim_id"],
                "properties": drop_claim_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_transfer_run",
            "description": "Run a remote HTTP/HTTPS transfer on a Transfer node (Node B) in direct_return or sealed_drop mode (auto-generating ephemeral K_data locally for sealed_drop).",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource", "source_url"],
                "properties": transfer_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_job_status",
            "description": "Query the real-time status and progress of an asynchronous job on a remote node.",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource", "job_id"],
                "properties": job_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_job_cancel",
            "description": "Cancel an active asynchronous job on a remote node and release its resources.",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource", "job_id"],
                "properties": job_props,
                "additionalProperties": false
            }
        }
    ])
}

fn resolve_peer_read_card(
    dir: &Path,
    peer_org: &str,
    relay_url: &str,
) -> Result<CapabilityCard, String> {
    let peers = load_peers(dir).map_err(|error| error.to_string())?;
    let Some(bundle) = peers.iter().find(|p| p.org_id == peer_org) else {
        let known: Vec<&str> = peers.iter().map(|p| p.org_id.as_str()).collect();
        return Err(format!(
            "unknown peer `{peer_org}` (relay={relay_url}); paired peers: [{}]. Call `a2a_find` with `include_peers: true` to inspect trusted peers.",
            known.join(", ")
        ));
    };
    bundle
        .cards
        .iter()
        .find(|card| {
            card.risk_class == RiskClass::A
                && card.side_effect == SideEffect::None
                && !card.requires_human_approval
                && card.actions.contains(&Action::Read)
        })
        .cloned()
        .ok_or_else(|| {
            let cards_desc = format_peer_cards(bundle);
            format!(
                "peer `{peer_org}` (relay={relay_url}) has no A-class `resource.read` capability card; available cards: [{cards_desc}]"
            )
        })
}

fn format_peer_cards(bundle: &PeerBundle) -> String {
    bundle
        .cards
        .iter()
        .map(|c| format!("{} ({})", c.card_id, c.resource))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_remote_call_error(
    dir: &Path,
    peer_org: Option<&str>,
    relay_url: &str,
    raw_error: &str,
) -> String {
    let Ok(peers) = load_peers(dir) else {
        return format!("{raw_error} [relay={relay_url}]");
    };
    if let Some(target) = peer_org {
        if let Some(bundle) = peers.iter().find(|p| p.org_id == target) {
            return format!(
                "{raw_error} [relay={relay_url}; peer `{target}` cards: [{}]]",
                format_peer_cards(bundle)
            );
        }
        let known: Vec<&str> = peers.iter().map(|p| p.org_id.as_str()).collect();
        return format!(
            "{raw_error} [relay={relay_url}; known peers: [{}]]",
            known.join(", ")
        );
    }
    let summary: Vec<String> = peers
        .iter()
        .map(|p| format!("{}: [{}]", p.org_id, format_peer_cards(p)))
        .collect();
    format!(
        "{raw_error} [relay={relay_url}; available peer cards: {}]",
        summary.join("; ")
    )
}

fn validate_allowed_keys(
    args_obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), String> {
    for key in args_obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unsupported argument `{key}`"));
        }
    }
    Ok(())
}

fn resolve_state_dir(config: &McpConfig, arguments: &Value) -> Result<PathBuf, String> {
    match arguments.get("state_dir") {
        None | Some(Value::Null) => Ok(config.state_dir.clone()),
        Some(_) if !config.allow_state_dir_override => Err(
            "state_dir override is disabled: server is locked to startup --state-dir \
             (pass --allow-state-dir-override to permit per-call state_dir overrides)"
                .into(),
        ),
        Some(Value::String(path)) if !path.trim().is_empty() => Ok(PathBuf::from(path)),
        Some(Value::String(_)) => Err("state_dir must not be empty".into()),
        Some(_) => Err("state_dir must be a string".into()),
    }
}

fn optional_bool(arguments: &Value, key: &str, default: bool) -> Result<bool, String> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn required_arg<'a>(arguments: &'a Value, key: &str) -> Result<&'a str, String> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("missing required argument `{key}`"))
}

fn rpc_error(code: i32, message: String) -> Value {
    json!({ "code": code, "message": message })
}

fn now_rfc3339() -> Result<String, String> {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| "failed to read clock".to_string())
}

/// Serve newline-delimited JSON-RPC 2.0 on stdin/stdout until EOF with the
/// default locked `--state-dir` policy.
pub fn serve_stdio(state_dir: PathBuf) -> std::io::Result<()> {
    serve_stdio_with_config(McpConfig::new(state_dir))
}

/// Serve newline-delimited JSON-RPC 2.0 on stdin/stdout until EOF using
/// explicit [`McpConfig`].
pub fn serve_stdio_with_config(config: McpConfig) -> std::io::Result<()> {
    let mut server = McpServer::new(config)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(request) => server.handle_request(&request),
            Err(error) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("parse error: {error}") }
            })),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut out, &response)?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
    Ok(())
}

#![forbid(unsafe_code)]

//! Thin MCP (Model Context Protocol) stdio server for A2A-Link L0.
//!
//! Framing is standard JSON-RPC 2.0 over newline-delimited stdio. The server
//! exposes three tools (`a2a_find`, `a2a_call`, `a2a_audit`) and deliberately
//! only supports L0 A-class reads (local, remote read-only data surface, and
//! allowlisted remote local-agent `ask`): B/C operations are reported as tool
//! errors and never executed.

use a2a_runtime::{
    audit, call, find_with_peers, L0CardFormat, NodeClient, PersistentSessionClient,
};
use a2a_transport::{validate_gateway_url, ClientConfig, SESSION_EXTENSION_NAMESPACE};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "a2a-mcp";
pub const DEFAULT_MCP_POOL_SIZE: usize = 4;
pub const MAX_MCP_POOL_SIZE: usize = 64;
pub const MAX_MCP_CLIENT_CACHE_ENTRIES: usize = 16;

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

/// Stateful stdio MCP server holding a warm [`NodeClient`] and pooled
/// [`PersistentSessionClient`] connections across tool calls.
pub struct McpServer {
    config: McpConfig,
    runtime: tokio::runtime::Runtime,
    node_clients: HashMap<PathBuf, Arc<NodeClient>>,
    node_client_order: VecDeque<PathBuf>,
    session_clients: HashMap<(PathBuf, String), Arc<PersistentSessionClient>>,
    session_client_order: VecDeque<(PathBuf, String)>,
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
        })
    }

    pub fn config(&self) -> &McpConfig {
        &self.config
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

    fn warm_session_client(
        &mut self,
        dir: &Path,
        relay_url: &str,
    ) -> Result<Arc<PersistentSessionClient>, String> {
        let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let session_key = (canonical_dir.clone(), relay_url.to_string());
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
            allow_insecure_loopback: self.config.allow_insecure_loopback,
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
                validate_allowed_keys(args_obj, &["format", "include_peers", "state_dir"])?;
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
                find_with_peers(&dir, format, include_peers).map_err(|error| error.to_string())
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
                let peer = match arguments.get("peer") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(p)) if !p.trim().is_empty() => Some(p.trim().to_string()),
                    Some(Value::String(_)) => return Err("peer must not be empty".into()),
                    Some(_) => return Err("peer must be a string".into()),
                };
                let relay = resolve_relay(&self.config, arguments)?;
                let now = now_rfc3339()?;

                if let Some(relay_url) = relay {
                    // Enforce L0 A-class gate fail-closed before touching the network.
                    if operation != "resource.read" {
                        return Err(format!(
                            "refusing `{operation}` on `{capability}`: L0 only executes A-class `resource.read`. \
                             B/C or side-effecting operations require the L1 dual-human approval path and a \
                             CapabilityGrant; discovery cards never authorize execution."
                        ));
                    }
                    let persistent = self.warm_session_client(&dir, &relay_url)?;
                    let remote = self
                        .runtime
                        .block_on(persistent.call(
                            peer.as_deref(),
                            capability,
                            operation,
                            resource,
                            &params_text,
                            &now,
                        ))
                        .map_err(|error| error.to_string())?;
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
                } else {
                    if peer.is_some() {
                        return Err(
                            "remote peer call requires startup --relay or a `relay` argument"
                                .into(),
                        );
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
            other => Err(format!("unknown tool: {other}")),
        }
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
        "instructions": "A2A-Link L0 server: discovery (local and verified peers) plus A-class resource.read \
                         (local, remote read-only data surface list/read, and allowlisted remote agent ask). \
                         B/C or side-effecting operations are refused; use the L1 dual-human approval path."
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
    ]);
    let mut call_props = serde_json::Map::from_iter([
        ("capability".into(), json!({ "type": "string" })),
        (
            "operation".into(),
            json!({ "type": "string", "default": "resource.read" }),
        ),
        ("resource".into(), json!({ "type": "string" })),
        (
            "params".into(),
            json!({
                "description": "JSON object parameters, e.g. {\"op\":\"list\",\"path\":\".\"}, {\"op\":\"read\",\"path\":\"...\"}, or {\"op\":\"ask\",\"prompt\":\"...\",\"agent\":\"...\"}."
            }),
        ),
        (
            "peer".into(),
            json!({
                "type": "string",
                "description": "Optional imported peer org_id for cross-device Relay calls."
            }),
        ),
    ]);
    if config.allow_relay_override {
        call_props.insert(
            "relay".into(),
            json!({
                "type": "string",
                "description": "Blind relay WebSocket URL (wss:// required; ws:// loopback IP literals only when --allow-insecure-loopback is enabled)."
            }),
        );
    }
    let mut audit_props = serde_json::Map::from_iter([(
        "verify".into(),
        json!({ "type": "boolean", "default": true }),
    )]);
    if config.allow_state_dir_override {
        find_props.insert(
            "state_dir".into(),
            json!({ "type": "string", "description": "Override the L0 state directory." }),
        );
        call_props.insert("state_dir".into(), json!({ "type": "string" }));
        audit_props.insert("state_dir".into(), json!({ "type": "string" }));
    }
    json!([
        {
            "name": "a2a_find",
            "description": "Verify and list locally registered (and optionally imported peer) A2A-Link capability discovery cards. Discovery cards are not execution grants.",
            "inputSchema": {
                "type": "object",
                "properties": find_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_call",
            "description": "Execute an A-class resource.read locally or across a blind Relay (read-only file surface or allowlisted agent ask) through the signed lightweight gateway. B/C operations fail closed.",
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
        }
    ])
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

fn resolve_relay(config: &McpConfig, arguments: &Value) -> Result<Option<String>, String> {
    match arguments.get("relay") {
        None | Some(Value::Null) => {
            if let Some(ref default_relay) = config.default_relay {
                validate_relay_url(default_relay, config.allow_insecure_loopback)?;
                Ok(Some(default_relay.clone()))
            } else {
                Ok(None)
            }
        }
        Some(_) if !config.allow_relay_override => Err(
            "relay override is disabled: pass --allow-relay-override to permit per-call relay arguments"
                .into(),
        ),
        Some(Value::String(url)) => {
            validate_relay_url(url, config.allow_insecure_loopback)?;
            Ok(Some(url.clone()))
        }
        Some(_) => Err("relay must be a string".into()),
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

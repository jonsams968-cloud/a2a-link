#![forbid(unsafe_code)]

//! Thin MCP (Model Context Protocol) stdio server for A2A-Link L0.
//!
//! Framing is standard JSON-RPC 2.0 over newline-delimited stdio. The server
//! exposes three tools (`a2a_find`, `a2a_call`, `a2a_audit`) and deliberately
//! only supports L0 A-class reads: B/C operations are reported as tool errors
//! and never executed.

use a2a_runtime::{audit, call, find, L0CardFormat};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "a2a-mcp";

/// Server configuration for `a2a-mcp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfig {
    pub state_dir: PathBuf,
    /// When `false` (the default), tool arguments attempting to override
    /// `state_dir` are rejected with `isError: true`.
    pub allow_state_dir_override: bool,
}

impl McpConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            allow_state_dir_override: false,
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
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str);
    let is_notification = id.is_none();
    let result = match method {
        Some("initialize") => Ok(initialize_result()),
        Some("tools/list") => {
            Ok(json!({ "tools": tool_defs_with_config(config.allow_state_dir_override) }))
        }
        Some("tools/call") => tools_call(config, request.get("params").unwrap_or(&Value::Null)),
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

fn initialize_result() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
        "instructions": "A2A-Link L0 server: discovery plus A-class resource.read only. \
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
    let mut find_props = serde_json::Map::from_iter([(
        "format".into(),
        json!({ "type": "string", "enum": ["json", "a2a-agent-card"] }),
    )]);
    let mut call_props = serde_json::Map::from_iter([
        ("capability".into(), json!({ "type": "string" })),
        (
            "operation".into(),
            json!({ "type": "string", "default": "resource.read" }),
        ),
        ("resource".into(), json!({ "type": "string" })),
        ("params".into(), json!({})),
    ]);
    let mut audit_props = serde_json::Map::from_iter([(
        "verify".into(),
        json!({ "type": "boolean", "default": true }),
    )]);
    if allow_state_dir_override {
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
            "description": "Verify and list locally registered A2A-Link capability discovery cards. Discovery cards are not execution grants.",
            "inputSchema": {
                "type": "object",
                "properties": find_props,
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_call",
            "description": "Execute an A-class resource.read through the signed lightweight gateway. B/C operations fail closed.",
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

fn tools_call(config: &McpConfig, params: &Value) -> Result<Value, Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(-32602, "tools/call requires params.name".into()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let outcome: Result<String, String> = (|| {
        let dir = resolve_state_dir(config, &arguments)?;
        match name {
            "a2a_find" => {
                let format = match arguments
                    .get("format")
                    .and_then(Value::as_str)
                    .unwrap_or("json")
                {
                    "json" => L0CardFormat::Json,
                    "a2a-agent-card" => L0CardFormat::A2aAgentCard,
                    other => {
                        return Err(format!(
                            "unknown format `{other}`; expected json or a2a-agent-card"
                        ))
                    }
                };
                find(&dir, format).map_err(|error| error.to_string())
            }
            "a2a_call" => {
                let capability = required_arg(&arguments, "capability")?;
                let resource = required_arg(&arguments, "resource")?;
                let operation = arguments
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("resource.read");
                let params_text = match arguments.get("params") {
                    None | Some(Value::Null) => "{}".to_string(),
                    Some(Value::String(text)) => text.clone(),
                    Some(value) => serde_json::to_string(value)
                        .map_err(|error| format!("invalid params: {error}"))?,
                };
                let now = now_rfc3339()?;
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
            "a2a_audit" => {
                let verify = arguments
                    .get("verify")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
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
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle_request_with_config(&config, &request),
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

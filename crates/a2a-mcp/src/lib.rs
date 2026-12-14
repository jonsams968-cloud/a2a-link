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

/// Handle one JSON-RPC message. Returns `None` for notifications (no response).
pub fn handle_request(state_dir: &Path, request: &Value) -> Option<Value> {
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str);
    let is_notification = id.is_none();
    let result = match method {
        Some("initialize") => Ok(initialize_result()),
        Some("tools/list") => Ok(json!({ "tools": tool_defs() })),
        Some("tools/call") => tools_call(state_dir, request.get("params").unwrap_or(&Value::Null)),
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

/// Tool descriptors advertised by `tools/list`.
pub fn tool_defs() -> Value {
    json!([
        {
            "name": "a2a_find",
            "description": "Verify and list locally registered A2A-Link capability discovery cards. Discovery cards are not execution grants.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "state_dir": { "type": "string", "description": "Override the L0 state directory." },
                    "format": { "type": "string", "enum": ["json", "a2a-agent-card"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_call",
            "description": "Execute an A-class resource.read through the signed lightweight gateway. B/C operations fail closed.",
            "inputSchema": {
                "type": "object",
                "required": ["capability", "resource"],
                "properties": {
                    "capability": { "type": "string" },
                    "operation": { "type": "string", "default": "resource.read" },
                    "resource": { "type": "string" },
                    "params": {},
                    "state_dir": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "a2a_audit",
            "description": "Show the local signed audit log and optionally verify every signature and the hash chain.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "state_dir": { "type": "string" },
                    "verify": { "type": "boolean", "default": true }
                },
                "additionalProperties": false
            }
        }
    ])
}

fn tools_call(default_dir: &Path, params: &Value) -> Result<Value, Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(-32602, "tools/call requires params.name".into()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let dir = arguments
        .get("state_dir")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| default_dir.to_path_buf());
    let outcome: Result<String, String> = (|| match name {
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

/// Serve newline-delimited JSON-RPC 2.0 on stdin/stdout until EOF.
pub fn serve_stdio(state_dir: PathBuf) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle_request(&state_dir, &request),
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

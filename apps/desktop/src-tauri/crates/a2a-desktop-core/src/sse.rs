use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum SseEvent {
    Audit(Value),
    Approval(Value),
    Error(Value),
}

#[derive(Debug, Default)]
pub struct SseParser {
    buffer: String,
    event_name: String,
    data_lines: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            buffer: String::new(),
            event_name: "message".to_owned(),
            data_lines: Vec::new(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &str) -> Vec<SseEvent> {
        self.buffer.push_str(chunk);
        let mut events = Vec::new();

        while let Some(pos) = self.buffer.find('\n') {
            let mut line = self.buffer[..pos].to_owned();
            self.buffer.drain(..=pos);
            if line.ends_with('\r') {
                line.pop();
            }
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            let event_name = std::mem::replace(&mut self.event_name, "message".to_owned());
            if self.data_lines.is_empty() {
                return None;
            }
            let raw_data = self.data_lines.join("\n");
            self.data_lines.clear();
            let parsed: Value = serde_json::from_str(&raw_data).ok()?;
            return match event_name.as_str() {
                "audit" => Some(SseEvent::Audit(parsed)),
                "approval" => Some(SseEvent::Approval(parsed)),
                "error" => Some(SseEvent::Error(parsed)),
                _ => None,
            };
        }

        if line.starts_with(':') {
            return None;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            self.event_name = rest.trim().to_owned();
            return None;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            self.data_lines.push(rest.trim_start().to_owned());
            return None;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_sse_frames_and_ignores_keepalives() {
        let mut parser = SseParser::new();
        assert!(parser.push_chunk(": keepalive\n\n").is_empty());

        let first_half = "id: 7\nevent: approval\ndata: {\"version\":1,";
        assert!(parser.push_chunk(first_half).is_empty());

        let second_half = "\"pending\":[{\"approval_id\":\"apr-1\"}]}\n\n";
        let events = parser.push_chunk(second_half);
        assert_eq!(events.len(), 1);
        match &events[0] {
            SseEvent::Approval(v) => {
                assert_eq!(v["version"], 1);
                assert_eq!(v["pending"][0]["approval_id"], "apr-1");
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let audit_crlf = "event: audit\r\ndata: {\"sequence\":8}\r\n\r\n";
        let events2 = parser.push_chunk(audit_crlf);
        assert_eq!(events2.len(), 1);
        assert!(matches!(events2[0], SseEvent::Audit(_)));
    }
}

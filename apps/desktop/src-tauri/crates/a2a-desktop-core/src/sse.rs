use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_SSE_BUFFER_BYTES: usize = 2 * 1024 * 1024;
const MAX_SSE_DATA_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum SseEvent {
    Audit(Value),
    Approval(Value),
    Knock(Value),
    Job(Value),
    Error(Value),
}

#[derive(Debug, Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    event_name: String,
    data_lines: Vec<String>,
    data_bytes: usize,
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            event_name: "message".to_owned(),
            data_lines: Vec::new(),
            data_bytes: 0,
        }
    }

    pub fn push_chunk(&mut self, chunk: &str) -> Vec<SseEvent> {
        self.push_bytes(chunk.as_bytes())
    }

    /// Buffers raw network bytes until complete `\n` line boundaries before decoding UTF-8,
    /// preventing multi-byte characters (such as Chinese labels) from being corrupted across
    /// TCP/HTTP chunk boundaries.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        if self.buffer.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            self.buffer.clear();
            self.data_lines.clear();
            self.data_bytes = 0;
            self.event_name = "message".to_owned();
            return Vec::new();
        }
        self.buffer.extend_from_slice(chunk);

        let mut events = Vec::new();
        while let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
            let mut line_bytes = self.buffer[..pos].to_vec();
            self.buffer.drain(..=pos);
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            let event_name = std::mem::replace(&mut self.event_name, "message".to_owned());
            self.data_bytes = 0;
            if self.data_lines.is_empty() {
                return None;
            }
            let raw_data = self.data_lines.join("\n");
            self.data_lines.clear();
            let parsed: Value = serde_json::from_str(&raw_data).ok()?;
            return match event_name.as_str() {
                "audit" => Some(SseEvent::Audit(parsed)),
                "approval" => Some(SseEvent::Approval(parsed)),
                "knock" => Some(SseEvent::Knock(parsed)),
                "job" => Some(SseEvent::Job(parsed)),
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
            let slice = rest.trim_start();
            if self.data_bytes.saturating_add(slice.len()) <= MAX_SSE_DATA_BYTES {
                self.data_bytes += slice.len();
                self.data_lines.push(slice.to_owned());
            } else {
                self.data_lines.clear();
                self.data_bytes = 0;
            }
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

        let knock_and_job = "event: knock\ndata: {\"pending\":[{\"knock_id\":\"kn-1\"}]}\n\nevent: job\ndata: {\"jobs\":[{\"job_id\":\"job-1\",\"state\":\"running\"}]}\n\n";
        let events3 = parser.push_chunk(knock_and_job);
        assert_eq!(events3.len(), 2);
        match &events3[0] {
            SseEvent::Knock(v) => assert_eq!(v["pending"][0]["knock_id"], "kn-1"),
            other => panic!("expected Knock event, got {other:?}"),
        }
        match &events3[1] {
            SseEvent::Job(v) => assert_eq!(v["jobs"][0]["job_id"], "job-1"),
            other => panic!("expected Job event, got {other:?}"),
        }
    }

    #[test]
    fn preserves_multibyte_utf8_characters_split_across_chunks() {
        let mut parser = SseParser::new();
        let frame = "event: approval\ndata: {\"device_label\":\"本机算力显卡 · 中文测试\"}\n\n";
        let raw = frame.as_bytes();
        // Split right in the middle of the 3-byte UTF-8 character '中'
        let idx = frame.find("中文").unwrap() + 1;
        assert!(parser.push_bytes(&raw[..idx]).is_empty());
        let events = parser.push_bytes(&raw[idx..]);
        assert_eq!(events.len(), 1);
        match &events[0] {
            SseEvent::Approval(v) => {
                assert_eq!(v["device_label"], "本机算力显卡 · 中文测试");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}

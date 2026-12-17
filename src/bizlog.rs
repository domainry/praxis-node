use serde_json::{Map, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

tokio::task_local! {
    pub(crate) static CURRENT_TRACE_ID: String;
}

pub(crate) fn current_trace_id() -> Option<String> {
    CURRENT_TRACE_ID
        .try_with(|s| s.clone())
        .ok()
        .filter(|s| !s.is_empty())
}

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "prompt",
    "transcript",
    "private_key",
    "api_key",
    "credential",
    "ciphertext",
    "plaintext",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_TOKENS
        .iter()
        .any(|needle| lower.contains(needle))
}

fn redact_secret_substrings(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let markers = [
        "bearer ",
        "postgres://",
        "postgresql://",
        "cookie:",
        "sk-",
        "x-amz-signature=",
        "password=",
        "secret=",
        "token=",
    ];
    if !markers.iter().any(|m| lower.contains(m)) {
        return input.to_string();
    }
    let mut out = Vec::new();
    let mut redact_next = false;
    for part in input.split_whitespace() {
        let lp = part.to_ascii_lowercase();
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if lp == "bearer" || lp == "cookie:" {
            out.push(part.to_string());
            redact_next = true;
            continue;
        }
        if lp.starts_with("postgres://")
            || lp.starts_with("postgresql://")
            || lp.starts_with("sk-")
            || lp.contains("x-amz-signature=")
            || lp.contains("password=")
            || lp.contains("secret=")
            || lp.contains("token=")
        {
            out.push("[REDACTED]".to_string());
        } else {
            out.push(part.to_string());
        }
    }
    out.join(" ")
}

fn sanitize_ascii_str(key: &str, input: &str) -> String {
    let redacted = redact_secret_substrings(input);
    if redacted.bytes().all(|b| (0x20..=0x7E).contains(&b) || b == b'\t') {
        return redacted;
    }
    let mut out = String::with_capacity(redacted.len());
    let mut last_space = false;
    for ch in redacted.chars() {
        if ch.is_ascii() && (ch as u32) >= 0x20 && (ch as u32) <= 0x7E {
            if ch == ' ' {
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            } else {
                out.push(ch);
                last_space = false;
            }
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    let cleaned = out.trim();
    if !cleaned.is_empty() {
        return cleaned.to_string();
    }
    let lk = key.to_ascii_lowercase();
    if lk.contains("error") || lk.contains("reason") {
        "localized_error".to_string()
    } else {
        "non_ascii_redacted".to_string()
    }
}

fn sanitize_value_depth(key: &str, value: &Value, depth: usize) -> Value {
    if depth > 6 {
        return Value::String("[TRUNCATED]".to_string());
    }
    match value {
        Value::String(s) => Value::String(sanitize_ascii_str(key, s)),
        Value::Object(map) => {
            let mut clean = Map::new();
            for (nk, nv) in map {
                if nk.is_empty() || is_sensitive_key(nk) {
                    continue;
                }
                clean.insert(nk.clone(), sanitize_value_depth(nk, nv, depth + 1));
            }
            Value::Object(clean)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| sanitize_value_depth(key, item, depth + 1))
                .collect(),
        ),
        _ => value.clone(),
    }
}

pub(crate) fn format_biz_event(
    level: &str,
    service: &str,
    event: &str,
    trace_id: Option<&str>,
    fields: &[(&str, Value)],
) -> String {
    let mut obj = Map::new();
    let ts = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default();
    obj.insert("ts".to_string(), Value::String(ts));
    obj.insert("level".to_string(), Value::String(sanitize_ascii_str("level", level)));
    obj.insert("service".to_string(), Value::String(sanitize_ascii_str("service", service)));
    obj.insert("event".to_string(), Value::String(sanitize_ascii_str("event", event)));
    if let Some(tid) = trace_id.filter(|s| !s.is_empty()) {
        obj.insert("trace_id".to_string(), Value::String(sanitize_ascii_str("trace_id", tid)));
    }
    for (k, v) in fields {
        if k.is_empty() || is_sensitive_key(k) {
            continue;
        }
        obj.insert((*k).to_string(), sanitize_value_depth(k, v, 0));
    }
    Value::Object(obj).to_string()
}

pub(crate) fn log_biz_event(
    level: &str,
    service: &str,
    event: &str,
    trace_id: Option<&str>,
    fields: &[(&str, Value)],
) {
    let line = format_biz_event(level, service, event, trace_id, fields);
    println!("{line}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn formats_json_and_strips_sensitive_keys() {
        let line = format_biz_event(
            "ERROR",
            "praxis-node",
            "node.runtime.command_failed",
            None,
            &[
                ("node_id", json!("node-1")),
                ("runtime_id", json!("rt-1")),
                ("command", json!("start")),
                ("secret_key", json!("should-drop")),
                ("access_token", json!("should-drop")),
                ("duration_ms", json!(420)),
            ],
        );
        let parsed: Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(parsed["level"], "ERROR");
        assert_eq!(parsed["service"], "praxis-node");
        assert_eq!(parsed["event"], "node.runtime.command_failed");
        assert_eq!(parsed["node_id"], "node-1");
        assert_eq!(parsed["runtime_id"], "rt-1");
        assert_eq!(parsed["duration_ms"], 420);
        assert!(parsed.get("secret_key").is_none());
        assert!(parsed.get("access_token").is_none());
    }

    #[test]
    fn redacts_nested_objects_and_inline_secret_substrings() {
        let line = format_biz_event(
            "ERROR",
            "praxis-node",
            "node.runtime.command_failed",
            None,
            &[
                ("error_code", json!("failed Bearer eyJsecret123 with postgres://u:pw@db/praxis")),
                ("nested", json!({"safe": "ok", "api_key": "sk-drop9999", "msg": "rejected sk-inline8888"})),
            ],
        );
        assert!(!line.contains("eyJsecret123"));
        assert!(!line.contains("u:pw@db"));
        assert!(!line.contains("sk-drop9999"));
        assert!(!line.contains("sk-inline8888"));
        assert!(line.contains("[REDACTED]"));
    }

    #[test]
    fn strips_non_ascii_from_log_values() {
        let line = format_biz_event(
            "ERROR",
            "praxis-node",
            "node.runtime.command_failed",
            None,
            &[
                ("error_code", json!("\u{4e2d}\u{6587}\u{9519}\u{8bef}")),
                ("stage", json!("start \u{5931}\u{8d25}")),
            ],
        );
        assert!(line.is_ascii(), "log line must be pure ASCII: {line}");
        let parsed: Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(parsed["error_code"], "localized_error");
        assert_eq!(parsed["stage"], "start");
    }

    #[tokio::test]
    async fn propagates_task_local_trace_id() {
        assert!(current_trace_id().is_none());
        let observed = CURRENT_TRACE_ID
            .scope("4bf92f3577b34da6a3ce929d0e0e4736".to_string(), async {
                current_trace_id()
            })
            .await;
        assert_eq!(
            observed.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
    }
}

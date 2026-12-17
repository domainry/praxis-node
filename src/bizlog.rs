use serde_json::{Map, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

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
    obj.insert("level".to_string(), Value::String(level.to_string()));
    obj.insert("service".to_string(), Value::String(service.to_string()));
    obj.insert("event".to_string(), Value::String(event.to_string()));
    if let Some(tid) = trace_id.filter(|s| !s.is_empty()) {
        obj.insert("trace_id".to_string(), Value::String(tid.to_string()));
    }
    for (k, v) in fields {
        if k.is_empty() || is_sensitive_key(k) {
            continue;
        }
        obj.insert((*k).to_string(), v.clone());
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
}

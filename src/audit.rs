use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub task_id: String,
    pub sequence: u64,
    pub timestamp: DateTime<Utc>,
    pub event: String,
    pub details: serde_json::Value,
    pub previous_checksum: String,
    pub checksum: String,
}

pub trait AuditSink: Send + Sync {
    fn append(&self, event: &AuditEvent) -> anyhow::Result<()>;
}

/// Redacts known secret values and fields whose names conventionally contain
/// secrets before data is persisted or exported.
pub fn redact_json(value: &serde_json::Value, known_secrets: &[String]) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => object
            .iter()
            .map(|(key, value)| {
                let sensitive = ["secret", "token", "password", "api_key", "credential"]
                    .iter()
                    .any(|needle| key.to_ascii_lowercase().contains(needle));
                (
                    key.clone(),
                    if sensitive {
                        serde_json::Value::String("[REDACTED]".into())
                    } else {
                        redact_json(value, known_secrets)
                    },
                )
            })
            .collect(),
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .iter()
                .map(|value| redact_json(value, known_secrets))
                .collect(),
        ),
        serde_json::Value::String(text) => {
            if known_secrets
                .iter()
                .any(|secret| !secret.is_empty() && text.contains(secret))
            {
                serde_json::Value::String("[REDACTED]".into())
            } else {
                serde_json::Value::String(redact_sensitive_assignments(text))
            }
        }
        _ => value.clone(),
    }
}

fn redact_sensitive_assignments(text: &str) -> String {
    text.split_whitespace()
        .map(|token| {
            let separator = token.find('=').or_else(|| token.find(':'));
            let Some(index) = separator else {
                return token.to_owned();
            };
            let key = &token[..index];
            let sensitive = ["secret", "token", "password", "api_key", "credential"]
                .iter()
                .any(|needle| key.to_ascii_lowercase().contains(needle));
            if sensitive {
                format!("{}[REDACTED]", &token[..=index])
            } else {
                token.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::redact_json;

    #[test]
    fn redacts_sensitive_assignments_inside_strings() {
        let value = serde_json::json!({"stdout": "ok token=abc123 user=alice password:letmein"});
        let redacted = redact_json(&value, &[]);
        assert_eq!(
            redacted["stdout"],
            "ok token=[REDACTED] user=alice password:[REDACTED]"
        );
    }

    #[test]
    fn redaction_handles_worker_like_output() {
        let value =
            serde_json::json!({"exit_code": 0, "stdout": "token=abc password:xyz", "stderr": "ok"});
        let redacted = redact_json(&value, &[]);
        assert_eq!(redacted["stdout"], "token=[REDACTED] password:[REDACTED]");
    }
}

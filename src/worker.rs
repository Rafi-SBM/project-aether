//! Versioned, bounded worker protocol. Transport authentication is supplied by
//! the platform IPC endpoint; this module rejects malformed or oversized input
//! before it becomes an execution request.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEnvelope {
    pub protocol_version: u16,
    pub task_id: String,
    pub step_id: String,
    pub transaction_id: String,
    pub auth_nonce: String,
    pub capability: String,
    pub capability_version: u32,
    pub arguments: Value,
    pub permissions: Vec<String>,
    pub path_tokens: Vec<String>,
    pub environment: Vec<String>,
    pub secret_handles: Vec<String>,
    pub resource_profile: String,
    pub deadline_unix_ms: i64,
}

impl ExecutionEnvelope {
    pub fn validate(&self) -> Result<()> {
        if self.protocol_version != PROTOCOL_VERSION {
            bail!(
                "unsupported worker protocol version {}",
                self.protocol_version
            );
        }
        for (name, value) in [
            ("task_id", &self.task_id),
            ("step_id", &self.step_id),
            ("transaction_id", &self.transaction_id),
            ("capability", &self.capability),
            ("resource_profile", &self.resource_profile),
            ("auth_nonce", &self.auth_nonce),
        ] {
            if value.trim().is_empty() {
                bail!("worker envelope {name} cannot be empty");
            }
        }
        if self.capability_version == 0 {
            bail!("worker envelope capability_version must be positive");
        }
        if self.deadline_unix_ms <= chrono::Utc::now().timestamp_millis() {
            bail!("worker envelope deadline has expired");
        }
        if self.environment.iter().any(|item| !item.contains('=')) {
            bail!("worker environment entries must use NAME=value form");
        }
        for entry in &self.environment {
            let (name, _) = entry.split_once('=').expect("validated environment entry");
            if !matches!(
                name,
                "LANG" | "LC_ALL" | "LC_CTYPE" | "LC_MESSAGES" | "TERM" | "TZ"
            ) {
                bail!("worker environment variable {name} is not allowlisted");
            }
        }
        if !self.secret_handles.is_empty() {
            bail!("secret handles require an authenticated secret broker session");
        }
        if self.resource_profile == "untrusted-code"
            && !matches!(
                std::env::var("AETH_SANDBOX_LEVEL").as_deref(),
                Ok("A") | Ok("B")
            )
        {
            bail!("untrusted-code requires a level A or B sandbox backend");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerRequest {
    Execute { envelope: Box<ExecutionEnvelope> },
    Cancel { task_id: String },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerResponse {
    Started { task_id: String },
    Progress { task_id: String, message: String },
    Completed { task_id: String, output: Value },
    Failed { task_id: String, error: String },
    Pong,
}

pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_FRAME_BYTES {
        bail!("worker message exceeds maximum frame size");
    }
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame<T: for<'de> Deserialize<'de>>(frame: &[u8]) -> Result<T> {
    if frame.len() < 4 {
        bail!("worker frame is missing its length prefix");
    }
    let length =
        u32::from_be_bytes(frame[..4].try_into().expect("slice is exactly four bytes")) as usize;
    if length > MAX_FRAME_BYTES || frame.len() != length + 4 {
        bail!("invalid worker frame length");
    }
    serde_json::from_slice(&frame[4..]).context("invalid worker protocol message")
}

#[cfg(test)]
mod tests {
    use super::{decode_frame, encode_frame, ExecutionEnvelope, WorkerRequest, PROTOCOL_VERSION};

    fn envelope() -> ExecutionEnvelope {
        ExecutionEnvelope {
            protocol_version: PROTOCOL_VERSION,
            task_id: "task".into(),
            step_id: "step".into(),
            transaction_id: "transaction".into(),
            auth_nonce: "nonce".into(),
            capability: "filesystem.scan".into(),
            capability_version: 1,
            arguments: serde_json::json!({}),
            permissions: vec!["filesystem.read".into()],
            path_tokens: vec!["path-token".into()],
            environment: vec!["LANG=C".into()],
            secret_handles: vec![],
            resource_profile: "inspect".into(),
            deadline_unix_ms: chrono::Utc::now().timestamp_millis() + 60_000,
        }
    }

    #[test]
    fn frame_round_trip_and_validation_work() {
        let request = WorkerRequest::Execute {
            envelope: Box::new(envelope()),
        };
        let frame = encode_frame(&request).unwrap();
        let decoded: WorkerRequest = decode_frame(&frame).unwrap();
        match decoded {
            WorkerRequest::Execute { envelope } => envelope.validate().unwrap(),
            _ => panic!("wrong request"),
        }
    }

    #[test]
    fn unknown_privileged_fields_are_rejected() {
        let frame = br#"{"type":"execute","envelope":{"protocol_version":1,"task_id":"task","step_id":"step","transaction_id":"transaction","capability":"filesystem.scan","capability_version":1,"arguments":{},"permissions":[],"path_tokens":[],"environment":[],"secret_handles":[],"resource_profile":"inspect","deadline_unix_ms":1,"injected":true}}"#;
        let mut prefixed = (frame.len() as u32).to_be_bytes().to_vec();
        prefixed.extend_from_slice(frame);
        assert!(decode_frame::<WorkerRequest>(&prefixed).is_err());
    }

    #[test]
    fn authentication_nonce_is_required() {
        let mut value = envelope();
        value.auth_nonce.clear();
        assert!(value.validate().is_err());
    }

    #[test]
    fn untrusted_code_fails_closed_without_strong_sandbox() {
        let mut value = envelope();
        value.resource_profile = "untrusted-code".into();
        if !matches!(
            std::env::var("AETH_SANDBOX_LEVEL").as_deref(),
            Ok("A") | Ok("B")
        ) {
            assert!(value.validate().is_err());
        }
    }

    #[test]
    fn environment_allowlist_rejects_loader_and_secret_variables() {
        let mut value = envelope();
        value.environment = vec!["LD_PRELOAD=/tmp/evil.so".into()];
        assert!(value.validate().is_err());
        value.environment = vec!["API_TOKEN=secret".into()];
        assert!(value.validate().is_err());
    }

    #[test]
    fn secret_handles_fail_closed_without_broker_session() {
        let mut value = envelope();
        value.secret_handles = vec!["secret_test".into()];
        assert!(value.validate().is_err());
    }

    #[test]
    fn expired_deadline_is_rejected() {
        let mut value = envelope();
        value.deadline_unix_ms = 1;
        assert!(value.validate().is_err());
    }
}

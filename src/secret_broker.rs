use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{bail, Result};
use uuid::Uuid;

struct SecretEntry {
    value: Vec<u8>,
    expires_at: Instant,
}

/// In-process secret broker. Callers receive opaque one-time handles; secret
/// values are never placed in workflow JSON, worker envelopes, or audit data.
pub struct SecretBroker {
    entries: Mutex<HashMap<String, SecretEntry>>,
    default_ttl: Duration,
}

impl SecretBroker {
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            default_ttl,
        }
    }

    pub fn issue(&self, value: impl AsRef<[u8]>) -> Result<String> {
        if value.as_ref().is_empty() {
            bail!("cannot issue an empty secret");
        }
        let handle = format!("secret_{}", Uuid::new_v4());
        let entry = SecretEntry {
            value: value.as_ref().to_vec(),
            expires_at: Instant::now() + self.default_ttl,
        };
        self.entries
            .lock()
            .expect("secret broker mutex poisoned")
            .insert(handle.clone(), entry);
        Ok(handle)
    }

    pub fn consume(&self, handle: &str) -> Result<Vec<u8>> {
        let mut entries = self.entries.lock().expect("secret broker mutex poisoned");
        let entry = entries
            .remove(handle)
            .ok_or_else(|| anyhow::anyhow!("unknown or already-consumed secret handle"))?;
        if Instant::now() >= entry.expires_at {
            bail!("secret handle expired");
        }
        Ok(entry.value)
    }

    pub fn revoke(&self, handle: &str) {
        self.entries
            .lock()
            .expect("secret broker mutex poisoned")
            .remove(handle);
    }

    pub fn purge_expired(&self) {
        let now = Instant::now();
        self.entries
            .lock()
            .expect("secret broker mutex poisoned")
            .retain(|_, entry| entry.expires_at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBroker;
    use std::time::Duration;

    #[test]
    fn handles_are_opaque_and_one_time() {
        let broker = SecretBroker::new(Duration::from_secs(60));
        let handle = broker.issue("top-secret").unwrap();
        assert!(!handle.contains("top-secret"));
        assert_eq!(broker.consume(&handle).unwrap(), b"top-secret");
        assert!(broker.consume(&handle).is_err());
    }

    #[test]
    fn expired_and_empty_secrets_are_rejected() {
        let broker = SecretBroker::new(Duration::ZERO);
        assert!(broker.issue([]).is_err());
        let handle = broker.issue("expired").unwrap();
        assert!(broker.consume(&handle).is_err());
    }
}

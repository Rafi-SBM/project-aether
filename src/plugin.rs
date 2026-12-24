use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

const MAX_PLUGIN_STRING_BYTES: usize = 256;
const MAX_PLUGIN_CAPABILITIES: usize = 256;
const MAX_PLUGIN_PERMISSIONS: usize = 256;
const MAX_PLUGIN_PATHS: usize = 128;
const MAX_PLUGIN_NETWORK_HOSTS: usize = 128;
const MAX_PLUGIN_MANIFEST_BYTES: u64 = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub publisher: String,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub preopened_directories: Vec<String>,
    #[serde(default)]
    pub network_hosts: Vec<String>,
}

impl PluginManifest {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() || self.version.trim().is_empty() {
            bail!("plugin id and version cannot be empty");
        }
        for (label, value) in [
            ("plugin id", &self.id),
            ("plugin version", &self.version),
            ("plugin publisher", &self.publisher),
        ] {
            if value.len() > MAX_PLUGIN_STRING_BYTES {
                bail!("{label} exceeds {MAX_PLUGIN_STRING_BYTES} bytes");
            }
        }
        if self.publisher.trim().is_empty() {
            bail!("plugin publisher cannot be empty");
        }
        if self.capabilities.is_empty() || self.capabilities.len() > MAX_PLUGIN_CAPABILITIES {
            bail!(
                "plugin capabilities must contain between 1 and {MAX_PLUGIN_CAPABILITIES} entries"
            );
        }
        if self.permissions.len() > MAX_PLUGIN_PERMISSIONS {
            bail!("plugin permissions cannot exceed {MAX_PLUGIN_PERMISSIONS} entries");
        }
        if self.preopened_directories.len() > MAX_PLUGIN_PATHS {
            bail!("plugin preopened directories cannot exceed {MAX_PLUGIN_PATHS} entries");
        }
        if self.network_hosts.len() > MAX_PLUGIN_NETWORK_HOSTS {
            bail!("plugin network hosts cannot exceed {MAX_PLUGIN_NETWORK_HOSTS} entries");
        }
        if self.capabilities.is_empty() || self.capabilities.iter().any(|id| id.trim().is_empty()) {
            bail!("plugin must declare at least one non-empty capability");
        }
        if self.capabilities.iter().any(|id| !is_identifier(id)) {
            bail!("plugin capability identifiers must use dotted names");
        }
        if self.permissions.iter().any(|permission| {
            permission.trim().is_empty() || permission.len() > MAX_PLUGIN_STRING_BYTES
        }) {
            bail!("plugin permissions cannot contain empty entries");
        }
        if self.preopened_directories.iter().any(|path| {
            let candidate = std::path::Path::new(path);
            path.trim().is_empty()
                || path.len() > MAX_PLUGIN_STRING_BYTES
                || !candidate.is_absolute()
        }) {
            bail!("plugin preopened directories must be absolute paths");
        }
        if self.network_hosts.iter().any(|host| {
            host.trim().is_empty()
                || host.len() > MAX_PLUGIN_STRING_BYTES
                || host.contains('/')
                || host.contains('\\')
        }) {
            bail!("plugin network hosts must be non-empty host names");
        }
        Ok(())
    }
}

pub fn validate_file(path: &Path) -> Result<PluginManifest> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("failed reading plugin manifest metadata {}", path.display()))?;
    if !metadata.is_file() {
        bail!("plugin manifest is not a regular file: {}", path.display());
    }
    if metadata.len() > MAX_PLUGIN_MANIFEST_BYTES {
        bail!("plugin manifest exceeds {MAX_PLUGIN_MANIFEST_BYTES} bytes");
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed reading plugin manifest {}", path.display()))?;
    let manifest: PluginManifest = match path.extension().and_then(|extension| extension.to_str()) {
        Some("toml") => toml::from_str(&text)?,
        Some("json") => serde_json::from_str(&text)?,
        _ => bail!("plugin manifest must use .toml or .json"),
    };
    manifest.validate()?;
    Ok(manifest)
}

fn is_identifier(value: &str) -> bool {
    value.split('.').all(|part| {
        !part.is_empty()
            && part.chars().all(|character| {
                character.is_ascii_alphanumeric() || character == '_' || character == '-'
            })
    })
}

#[cfg(test)]
mod tests {
    use super::{validate_file, PluginManifest};
    use tempfile::tempdir;

    fn manifest() -> PluginManifest {
        // temp_dir() is an absolute path on every platform (unlike a hard-coded "/tmp/...",
        // which is not absolute on Windows and fails preopened-directory validation).
        let preopened = std::env::temp_dir()
            .join("aether-plugin-example")
            .to_string_lossy()
            .into_owned();
        PluginManifest {
            id: "example.plugin".into(),
            version: "1.0.0".into(),
            publisher: "Aether".into(),
            capabilities: vec!["example.read".into()],
            permissions: vec!["filesystem.read".into()],
            preopened_directories: vec![preopened],
            network_hosts: vec!["example.test".into()],
        }
    }

    #[test]
    fn valid_manifest_passes() {
        assert!(manifest().validate().is_ok());
    }

    #[test]
    fn invalid_manifest_is_rejected() {
        let mut value = manifest();
        value.capabilities = vec!["not a capability".into()];
        assert!(value.validate().is_err());
        value = manifest();
        value.preopened_directories = vec!["relative".into()];
        assert!(value.validate().is_err());
        value = manifest();
        value.network_hosts = vec!["https://example.test".into()];
        assert!(value.validate().is_err());
    }

    #[test]
    fn manifest_deserialization_rejects_unknown_fields() {
        let value = serde_json::json!({
            "id": "example.plugin",
            "version": "1.0.0",
            "publisher": "Aether",
            "capabilities": ["example.read"],
            "unexpected": true
        });
        assert!(serde_json::from_value::<PluginManifest>(value).is_err());
    }

    #[test]
    fn manifest_limits_reject_unbounded_lists_and_strings() {
        let mut value = manifest();
        value.capabilities = vec!["example.read".into(); 257];
        assert!(value.validate().is_err());
        value = manifest();
        value.publisher = "x".repeat(257);
        assert!(value.validate().is_err());
        value = manifest();
        value.permissions = vec!["filesystem.read".into(); 257];
        assert!(value.validate().is_err());
    }

    #[test]
    fn file_validation_is_bounded_and_format_aware() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("manifest.toml");
        std::fs::write(&path, toml::to_string(&manifest()).unwrap()).unwrap();
        assert_eq!(validate_file(&path).unwrap().id, "example.plugin");
        let oversized = directory.path().join("oversized.json");
        std::fs::write(&oversized, vec![b' '; (1 << 20) + 1]).unwrap();
        assert!(validate_file(&oversized).is_err());
    }
}

use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::types::RiskLevel;

const MAX_POLICY_ENTRIES: usize = 256;
const MAX_POLICY_STRING_BYTES: usize = 4096;
const MAX_POLICY_BYTES: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyExplanation {
    pub permission: String,
    pub decision: Decision,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub permissions: BTreeMap<String, Decision>,
    pub maximum_unattended_risk: RiskLevel,
    pub allow_shell_capability: bool,
    pub trusted_paths: Vec<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub denied_paths: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let mut permissions = BTreeMap::new();
        permissions.insert("filesystem.read".into(), Decision::Allow);
        permissions.insert("filesystem.create".into(), Decision::Ask);
        permissions.insert("filesystem.modify".into(), Decision::Ask);
        permissions.insert("filesystem.move".into(), Decision::Ask);
        permissions.insert("filesystem.delete".into(), Decision::Ask);
        permissions.insert("process.inspect".into(), Decision::Allow);
        permissions.insert("process.spawn".into(), Decision::Ask);
        permissions.insert("network.loopback".into(), Decision::Ask);
        permissions.insert("network.lan".into(), Decision::Deny);
        permissions.insert("network.internet".into(), Decision::Deny);
        permissions.insert("system.elevate".into(), Decision::Deny);
        permissions.insert("credentials.reveal".into(), Decision::Deny);

        Self {
            permissions,
            maximum_unattended_risk: RiskLevel::Low,
            allow_shell_capability: false,
            trusted_paths: Vec::new(),
            allowed_paths: Vec::new(),
            denied_paths: Vec::new(),
        }
    }
}

impl Policy {
    pub fn validate_file(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)
            .with_context(|| format!("failed reading policy metadata {}", path.display()))?;
        if !metadata.is_file() {
            bail!("policy path is not a regular file: {}", path.display());
        }
        if metadata.len() > MAX_POLICY_BYTES {
            bail!("policy exceeds {MAX_POLICY_BYTES} bytes");
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed reading policy {}", path.display()))?;
        let policy: Self = toml::from_str(&text)
            .with_context(|| format!("failed parsing policy {}", path.display()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.permissions.len() > MAX_POLICY_ENTRIES {
            bail!("policy permissions cannot exceed {MAX_POLICY_ENTRIES} entries");
        }
        if self.trusted_paths.len() > MAX_POLICY_ENTRIES
            || self.allowed_paths.len() > MAX_POLICY_ENTRIES
            || self.denied_paths.len() > MAX_POLICY_ENTRIES
        {
            bail!("policy path lists cannot exceed {MAX_POLICY_ENTRIES} entries");
        }
        for permission in self.permissions.keys() {
            if permission.is_empty() || permission.len() > MAX_POLICY_STRING_BYTES {
                bail!("policy permission entries must be 1-{MAX_POLICY_STRING_BYTES} bytes");
            }
        }
        for path in self
            .trusted_paths
            .iter()
            .chain(self.allowed_paths.iter())
            .chain(self.denied_paths.iter())
        {
            if path.is_empty() || path.len() > MAX_POLICY_STRING_BYTES {
                bail!("policy path entries must be 1-{MAX_POLICY_STRING_BYTES} bytes");
            }
        }
        Ok(())
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            let policy = Self::default();
            fs::write(path, toml::to_string_pretty(&policy)?)?;
            policy.validate()?;
            return Ok(policy);
        }
        Self::validate_file(path)
    }

    pub fn evaluate(&self, permissions: &[String]) -> Decision {
        let mut decision = Decision::Allow;
        for permission in permissions {
            match self
                .permissions
                .get(permission)
                .copied()
                .unwrap_or(Decision::Deny)
            {
                Decision::Deny => return Decision::Deny,
                Decision::Ask => decision = Decision::Ask,
                Decision::Allow => {}
            }
        }
        decision
    }

    pub fn explain(&self, permissions: &[String]) -> Vec<PolicyExplanation> {
        permissions
            .iter()
            .map(
                |permission| match self.permissions.get(permission).copied() {
                    Some(decision) => PolicyExplanation {
                        permission: permission.clone(),
                        decision,
                        reason: "explicit policy rule".into(),
                    },
                    None => PolicyExplanation {
                        permission: permission.clone(),
                        decision: Decision::Deny,
                        reason: "no matching policy rule (default deny)".into(),
                    },
                },
            )
            .collect()
    }

    /// Combines a project policy with its global parent. A project policy may
    /// only retain or strengthen a decision; it cannot grant a permission that
    /// the global policy denied or requires approval for.
    pub fn restricted_by(&self, project: &Policy) -> Policy {
        let mut merged = self.clone();
        for permission in self.permissions.keys().chain(project.permissions.keys()) {
            let global = self
                .permissions
                .get(permission)
                .copied()
                .unwrap_or(Decision::Deny);
            let local = project
                .permissions
                .get(permission)
                .copied()
                .unwrap_or(Decision::Deny);
            merged
                .permissions
                .insert(permission.clone(), stricter(global, local));
        }
        merged.maximum_unattended_risk = std::cmp::min(
            self.maximum_unattended_risk,
            project.maximum_unattended_risk,
        );
        merged.allow_shell_capability =
            self.allow_shell_capability && project.allow_shell_capability;
        merged.trusted_paths = self
            .trusted_paths
            .iter()
            .filter(|path| project.trusted_paths.contains(*path))
            .cloned()
            .collect();
        merged.allowed_paths = match (
            self.allowed_paths.is_empty(),
            project.allowed_paths.is_empty(),
        ) {
            (true, false) => project.allowed_paths.clone(),
            (false, true) => self.allowed_paths.clone(),
            (false, false) => self
                .allowed_paths
                .iter()
                .filter(|path| project.allowed_paths.contains(*path))
                .cloned()
                .collect(),
            (true, true) => Vec::new(),
        };
        merged.denied_paths = self
            .denied_paths
            .iter()
            .chain(project.denied_paths.iter())
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        merged
    }
}

fn stricter(left: Decision, right: Decision) -> Decision {
    match (left, right) {
        (Decision::Deny, _) | (_, Decision::Deny) => Decision::Deny,
        (Decision::Ask, _) | (_, Decision::Ask) => Decision::Ask,
        (Decision::Allow, Decision::Allow) => Decision::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, Policy};
    use tempfile::tempdir;

    #[test]
    fn project_policy_cannot_weaken_global_policy() {
        let global = Policy::default();
        let mut project = Policy::default();
        project
            .permissions
            .insert("network.internet".into(), Decision::Allow);
        project
            .permissions
            .insert("filesystem.read".into(), Decision::Deny);
        let effective = global.restricted_by(&project);
        assert_eq!(effective.permissions["network.internet"], Decision::Deny);
        assert_eq!(effective.permissions["filesystem.read"], Decision::Deny);
    }

    #[test]
    fn project_path_scope_can_only_narrow_global_scope() {
        let global = Policy {
            allowed_paths: vec!["/safe".into(), "/other".into()],
            ..Policy::default()
        };
        let project = Policy {
            allowed_paths: vec!["/safe".into(), "/outside".into()],
            ..Policy::default()
        };
        let effective = global.restricted_by(&project);
        assert_eq!(effective.allowed_paths, vec!["/safe"]);
    }

    #[test]
    fn omitted_path_scope_does_not_change_the_other_scope() {
        let global = Policy {
            allowed_paths: vec!["/safe".into()],
            ..Policy::default()
        };
        assert_eq!(
            global.restricted_by(&Policy::default()).allowed_paths,
            vec!["/safe"]
        );
        let project = Policy {
            allowed_paths: vec!["/project".into()],
            ..Policy::default()
        };
        assert_eq!(
            Policy::default().restricted_by(&project).allowed_paths,
            vec!["/project"]
        );
    }

    #[test]
    fn project_denied_paths_are_accumulated() {
        let global = Policy {
            denied_paths: vec!["/global-denied".into()],
            ..Policy::default()
        };
        let project = Policy {
            denied_paths: vec!["/project-denied".into()],
            ..Policy::default()
        };
        assert_eq!(
            global.restricted_by(&project).denied_paths,
            vec!["/global-denied", "/project-denied"]
        );
    }

    #[test]
    fn validation_rejects_unbounded_policy_entries() {
        let mut policy = Policy::default();
        for index in 0..=256 {
            policy
                .permissions
                .insert(format!("custom.{index}"), Decision::Allow);
        }
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.trusted_paths.push("x".repeat(4097));
        assert!(policy.validate().is_err());
    }

    #[test]
    fn validate_file_is_read_only_and_checks_toml() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        std::fs::write(&path, toml::to_string(&Policy::default()).unwrap()).unwrap();
        let validated = Policy::validate_file(&path).unwrap();
        assert_eq!(
            validated.permissions.len(),
            Policy::default().permissions.len()
        );
        assert!(Policy::validate_file(&directory.path().join("missing.toml")).is_err());
    }

    #[test]
    fn validate_file_rejects_oversized_input_before_parsing() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("oversized.toml");
        std::fs::write(&path, vec![b' '; (1 << 20) + 1]).unwrap();
        let error = Policy::validate_file(&path).unwrap_err();
        assert!(error.to_string().contains("policy exceeds"));
    }

    #[test]
    fn project_denied_paths_are_deduplicated_deterministically() {
        let global = Policy {
            denied_paths: vec!["/same".into(), "/global".into()],
            ..Policy::default()
        };
        let project = Policy {
            denied_paths: vec!["/same".into(), "/project".into()],
            ..Policy::default()
        };
        assert_eq!(
            global.restricted_by(&project).denied_paths,
            vec!["/global", "/project", "/same"]
        );
    }
}

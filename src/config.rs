use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub database_path: PathBuf,
    pub policy_path: PathBuf,
    pub quarantine_dir: PathBuf,
    pub staging_dir: PathBuf,
}

impl AppConfig {
    pub fn load(override_dir: Option<PathBuf>) -> Result<Self> {
        let data_dir = match override_dir {
            Some(path) => path,
            None => default_data_dir()?,
        };
        fs::create_dir_all(&data_dir)
            .with_context(|| format!("failed to create {}", data_dir.display()))?;

        let quarantine_dir = data_dir.join("quarantine");
        let staging_dir = data_dir.join("staging");
        fs::create_dir_all(&quarantine_dir)?;
        fs::create_dir_all(&staging_dir)?;

        Ok(Self {
            database_path: data_dir.join("aether.db"),
            policy_path: data_dir.join("policy.toml"),
            quarantine_dir,
            staging_dir,
            data_dir,
        })
    }
}

fn default_data_dir() -> Result<PathBuf> {
    if cfg!(target_os = "windows") {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .context("LOCALAPPDATA is not set")?;
        Ok(base.join("Aether"))
    } else if cfg!(target_os = "macos") {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("HOME is not set")?;
        Ok(home.join("Library/Application Support/Aether"))
    } else {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })
            .context("neither XDG_DATA_HOME nor HOME is set")?;
        Ok(base.join("aether"))
    }
}

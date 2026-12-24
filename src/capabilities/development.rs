use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf, process::Command};
use walkdir::WalkDir;

pub struct GitStatus;
pub struct SearchRepository;
pub struct DiscoverCommand;
pub struct TestCommand;
#[derive(Debug, Deserialize)]
struct GitArgs {
    repository: PathBuf,
}
#[derive(Debug, Deserialize)]
struct SearchArgs {
    repository: PathBuf,
    query: String,
    #[serde(default = "default_max_results")]
    max_results: usize,
}
#[derive(Debug, Deserialize)]
struct DiscoverArgs {
    command: String,
}
#[derive(Debug, Deserialize)]
struct CommandArgs {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    working_directory: Option<PathBuf>,
    #[serde(default = "default_test_timeout")]
    timeout_seconds: u64,
}
fn default_test_timeout() -> u64 {
    300
}
fn validate_command_args(args: &CommandArgs) -> Result<()> {
    if args.program.trim().is_empty() {
        bail!("test program cannot be empty");
    }
    if args.timeout_seconds == 0 || args.timeout_seconds > 86_400 {
        bail!("test timeout_seconds must be between 1 and 86400");
    }
    if let Some(directory) = &args.working_directory {
        if !directory.is_dir() {
            bail!("test working_directory is not a directory");
        }
    }
    if args.args.len() > 1024
        || args.args.iter().map(|arg| arg.len()).sum::<usize>() > 8 * 1024 * 1024
    {
        bail!("test arguments exceed bounded limits");
    }
    Ok(())
}
fn default_max_results() -> usize {
    1_000
}

#[async_trait]
impl Capability for GitStatus {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "development.git_status".into(),
            version: 1,
            description: "Inspect Git branch and working-tree status without mutation".into(),
            permissions: vec!["filesystem.read".into(), "process.inspect".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: GitArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Inspect Git status in {}", args.repository.display()),
            targets: vec![args.repository.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: GitArgs = serde_json::from_value(arguments.clone())?;
        if !args.repository.is_dir() {
            bail!(
                "Git repository path is not a directory: {}",
                args.repository.display()
            );
        }
        let output = Command::new("git")
            .args(["status", "--short", "--branch", "--porcelain=v1"])
            .current_dir(&args.repository)
            .env_clear()
            .output()
            .context("git executable is unavailable")?;
        if !output.status.success() {
            bail!(
                "git status failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let text = String::from_utf8(output.stdout).context("git output was not UTF-8")?;
        let mut branch = None;
        let mut changes = Vec::new();
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("## ") {
                branch = Some(value.to_owned());
            } else if line.len() >= 3 {
                changes.push(json!({"index": &line[0..1], "worktree": &line[1..2], "path": line[3..].to_owned()}));
            }
        }
        let mut result = StepOutput::empty();
        result.values.insert(
            "branch".into(),
            branch.map(Value::String).unwrap_or(Value::Null),
        );
        result
            .values
            .insert("changes".into(), Value::Array(changes));
        Ok(result)
    }
}

#[async_trait]
impl Capability for SearchRepository {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "development.search".into(),
            version: 1,
            description: "Search repository text literally with bounded results".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: SearchArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Search {} for literal text", args.repository.display()),
            targets: vec![args.repository.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: SearchArgs = serde_json::from_value(arguments.clone())?;
        if args.query.is_empty() {
            bail!("search query cannot be empty");
        }
        if args.max_results == 0 || args.max_results > 100_000 {
            bail!("max_results must be between 1 and 100000");
        }
        let mut matches = Vec::new();
        for entry in WalkDir::new(&args.repository)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| entry.file_name() != ".git")
        {
            let entry = entry?;
            if !entry.file_type().is_file() || entry.metadata()?.len() > 16 * 1024 * 1024 {
                continue;
            }
            let bytes = fs::read(entry.path())?;
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            for (line_index, line) in text.lines().enumerate() {
                let mut offset = 0;
                while let Some(found) = line[offset..].find(&args.query) {
                    let column = offset + found;
                    matches.push(json!({"path": entry.path().display().to_string(), "line": line_index + 1, "column": column + 1, "text": line}));
                    if matches.len() == args.max_results {
                        break;
                    }
                    offset = column + args.query.len();
                    if offset >= line.len() {
                        break;
                    }
                }
                if matches.len() == args.max_results {
                    break;
                }
            }
            if matches.len() == args.max_results {
                break;
            }
        }
        let mut output = StepOutput::empty();
        output
            .values
            .insert("matches".into(), Value::Array(matches));
        Ok(output)
    }
}

#[async_trait]
impl Capability for DiscoverCommand {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "development.which".into(),
            version: 1,
            description: "Discover an executable on the current PATH without running it".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: DiscoverArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Informational,
            reversibility: Reversibility::Reversible,
            summary: format!("Discover command {}", args.command),
            targets: Vec::new(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: DiscoverArgs = serde_json::from_value(arguments.clone())?;
        if args.command.trim().is_empty() || args.command.contains(std::path::MAIN_SEPARATOR) {
            bail!("command must be a non-empty executable name");
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut candidates = Vec::new();
        for directory in std::env::split_paths(&path) {
            let candidate = directory.join(&args.command);
            if candidate.is_file() {
                let canonical = std::fs::canonicalize(candidate)?;
                if !candidates.contains(&canonical) {
                    candidates.push(canonical);
                }
            }
            #[cfg(windows)]
            for extension in [".exe", ".cmd", ".bat"] {
                let candidate = directory.join(format!("{}{}", args.command, extension));
                if candidate.is_file() {
                    let canonical = std::fs::canonicalize(candidate)?;
                    if !candidates.contains(&canonical) {
                        candidates.push(canonical);
                    }
                }
            }
        }
        let mut output = StepOutput::empty();
        output.values.insert("candidates".into(), json!(candidates));
        output
            .values
            .insert("found".into(), json!(!candidates.is_empty()));
        Ok(output)
    }
}

#[async_trait]
impl Capability for TestCommand {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "development.test".into(),
            version: 1,
            description: "Run an explicitly named development verification command without a shell"
                .into(),
            permissions: vec!["process.spawn".into(), "filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CommandArgs = serde_json::from_value(arguments.clone())?;
        validate_command_args(&args)?;
        let mut targets = vec![args.program.clone()];
        if let Some(directory) = &args.working_directory {
            targets.push(directory.display().to_string());
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Compensatable,
            summary: format!("Run development verification '{}'", args.program),
            targets,
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        _arguments: &Value,
    ) -> Result<StepOutput> {
        anyhow::bail!("development.test requires the authenticated worker adapter")
    }
}

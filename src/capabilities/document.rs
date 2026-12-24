use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};

const MAX_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;

pub struct ExtractText;
pub struct SearchText;
pub struct Metadata;

#[derive(Debug, Deserialize)]
struct ExtractTextArgs {
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct SearchTextArgs {
    paths: Vec<PathBuf>,
    query: String,
    #[serde(default = "default_max_matches")]
    max_matches: usize,
}

fn default_max_matches() -> usize {
    1_000
}

fn format_for(path: &Path) -> Result<&'static str> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("txt") => Ok("text/plain"),
        Some("md") | Some("markdown") => Ok("text/markdown"),
        Some("html") | Some("htm") => Ok("text/html"),
        Some("xml") => Ok("application/xml"),
        Some("svg") => Ok("image/svg+xml"),
        Some("rst") => Ok("text/x-rst"),
        Some("csv") => Ok("text/csv"),
        Some("json") => Ok("application/json"),
        Some("toml") => Ok("application/toml"),
        Some("yaml") | Some("yml") => Ok("application/yaml"),
        Some("log") => Ok("text/plain"),
        _ => bail!(
            "unsupported document format for {} (supported UTF-8 text formats: txt, md, html, htm, xml, svg, rst, csv, json, toml, yaml, yml, log)",
            path.display()
        ),
    }
}

#[async_trait]
impl Capability for ExtractText {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "document.extract_text".into(),
            version: 1,
            description: "Extract bounded UTF-8 text from supported local documents".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ExtractTextArgs = serde_json::from_value(arguments.clone())?;
        let format = format_for(&args.path)?;
        let mut estimated = BTreeMap::new();
        estimated.insert("max_bytes".into(), json!(MAX_DOCUMENT_BYTES));
        estimated.insert("media_type".into(), json!(format));
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Extract UTF-8 text from {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated,
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ExtractTextArgs = serde_json::from_value(arguments.clone())?;
        let format = format_for(&args.path)?;
        let metadata = fs::metadata(&args.path)
            .with_context(|| format!("failed reading metadata for {}", args.path.display()))?;
        if !metadata.is_file() {
            bail!(
                "document target is not a regular file: {}",
                args.path.display()
            );
        }
        if metadata.len() > MAX_DOCUMENT_BYTES {
            bail!("document exceeds {MAX_DOCUMENT_BYTES} bytes");
        }
        let bytes = fs::read(&args.path)?;
        let text = String::from_utf8(bytes).context("document is not valid UTF-8")?;
        let mut output = StepOutput::empty();
        output.values.insert("text".into(), json!(text));
        output.values.insert("media_type".into(), json!(format));
        output.values.insert("bytes".into(), json!(metadata.len()));
        Ok(output)
    }
}

#[async_trait]
impl Capability for SearchText {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "document.search_text".into(),
            version: 1,
            description: "Search explicitly listed UTF-8 documents by line".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: SearchTextArgs = serde_json::from_value(arguments.clone())?;
        validate_search(&args)?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Search {} documents for a bounded query", args.paths.len()),
            targets: args
                .paths
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::from([
                ("max_files".into(), json!(100)),
                ("max_matches".into(), json!(args.max_matches)),
            ]),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: SearchTextArgs = serde_json::from_value(arguments.clone())?;
        validate_search(&args)?;
        let mut matches = Vec::new();
        for path in &args.paths {
            let metadata = fs::metadata(path)?;
            if !metadata.is_file() {
                bail!("search target is not a regular file: {}", path.display());
            }
            if metadata.len() > MAX_DOCUMENT_BYTES {
                bail!(
                    "document exceeds {MAX_DOCUMENT_BYTES} bytes: {}",
                    path.display()
                );
            }
            let text = String::from_utf8(fs::read(path)?)
                .with_context(|| format!("document is not valid UTF-8: {}", path.display()))?;
            for (line_index, line) in text.lines().enumerate() {
                if line.contains(&args.query) {
                    matches.push(json!({
                        "path": path,
                        "line": line_index + 1,
                        "text": line,
                    }));
                    if matches.len() == args.max_matches {
                        break;
                    }
                }
            }
            if matches.len() == args.max_matches {
                break;
            }
        }
        let mut output = StepOutput::empty();
        output.values.insert("query".into(), json!(args.query));
        output
            .values
            .insert("matches".into(), Value::Array(matches));
        Ok(output)
    }
}

#[async_trait]
impl Capability for Metadata {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "document.metadata".into(),
            version: 1,
            description: "Extract bounded metadata from a supported local document".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ExtractTextArgs = serde_json::from_value(arguments.clone())?;
        let media_type = format_for(&args.path)?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Informational,
            reversibility: Reversibility::Reversible,
            summary: format!("Inspect metadata for {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::from([("media_type".into(), json!(media_type))]),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ExtractTextArgs = serde_json::from_value(arguments.clone())?;
        let media_type = format_for(&args.path)?;
        let metadata = fs::metadata(&args.path)?;
        if !metadata.is_file() {
            bail!(
                "document target is not a regular file: {}",
                args.path.display()
            );
        }
        if metadata.len() > MAX_DOCUMENT_BYTES {
            bail!("document exceeds {MAX_DOCUMENT_BYTES} bytes");
        }
        let bytes = fs::read(&args.path)?;
        let text = String::from_utf8(bytes).context("document is not valid UTF-8")?;
        let mut output = StepOutput::empty();
        output.values.insert("path".into(), json!(args.path));
        output.values.insert("media_type".into(), json!(media_type));
        output.values.insert("bytes".into(), json!(metadata.len()));
        output
            .values
            .insert("lines".into(), json!(text.lines().count()));
        output.values.insert(
            "modified_unix_seconds".into(),
            json!(metadata
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs()),
        );
        Ok(output)
    }
}

fn validate_search(args: &SearchTextArgs) -> Result<()> {
    if args.paths.is_empty() || args.paths.len() > 100 {
        bail!("paths must contain between 1 and 100 files");
    }
    if args.query.is_empty() || args.query.len() > 4 * 1024 {
        bail!("query must be between 1 and 4096 bytes");
    }
    if args.max_matches == 0 || args.max_matches > 1_000 {
        bail!("max_matches must be between 1 and 1000");
    }
    Ok(())
}

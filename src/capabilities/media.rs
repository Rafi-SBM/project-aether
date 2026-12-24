use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use anyhow::Result;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};

/// Read-only media metadata through the authenticated worker's ffprobe adapter.
/// The worker owns the external process; this capability only validates and
/// previews the typed input.
pub struct Probe;
pub struct Convert;
pub struct ConvertBatch;

#[derive(Debug, Deserialize)]
struct ProbeArgs {
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct ConvertArgs {
    input: PathBuf,
    output: PathBuf,
    format: String,
    width: Option<u32>,
    height: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct BatchArgs {
    items: Vec<ConvertArgs>,
}

#[async_trait]
impl Capability for Probe {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "media.probe".into(),
            version: 1,
            description: "Inspect media streams and format metadata with ffprobe".into(),
            permissions: vec!["filesystem.read".into(), "process.spawn".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ProbeArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Inspect media metadata for {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        _arguments: &Value,
    ) -> Result<StepOutput> {
        anyhow::bail!("media.probe requires the authenticated worker adapter")
    }
}

#[async_trait]
impl Capability for Convert {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "media.convert".into(),
            version: 1,
            description: "Convert media with an explicit FFmpeg format adapter".into(),
            permissions: vec![
                "filesystem.read".into(),
                "filesystem.create".into(),
                "process.spawn".into(),
            ],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ConvertArgs = serde_json::from_value(arguments.clone())?;
        validate_format(&args.format)?;
        validate_dimensions(args.width, args.height)?;
        if args.input == args.output {
            anyhow::bail!("media input and output must differ");
        }
        if args.output.exists() {
            anyhow::bail!("media conversion refuses to overwrite an existing output");
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Irreversible,
            summary: format!(
                "Convert {} to {}",
                args.input.display(),
                args.output.display()
            ),
            targets: vec![
                args.input.display().to_string(),
                args.output.display().to_string(),
            ],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        _arguments: &Value,
    ) -> Result<StepOutput> {
        anyhow::bail!("media.convert requires the authenticated worker adapter")
    }
}

#[async_trait]
impl Capability for ConvertBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "media.convert_batch".into(),
            version: 1,
            description: "Convert a bounded batch of media files with per-item results".into(),
            permissions: vec![
                "filesystem.read".into(),
                "filesystem.create".into(),
                "process.spawn".into(),
            ],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: BatchArgs = serde_json::from_value(arguments.clone())?;
        if args.items.is_empty() || args.items.len() > 100 {
            anyhow::bail!("media batch requires 1 to 100 items");
        }
        let mut targets = Vec::with_capacity(args.items.len() * 2);
        let mut outputs = BTreeSet::new();
        for item in &args.items {
            validate_format(&item.format)?;
            validate_dimensions(item.width, item.height)?;
            if item.input == item.output || item.output.exists() {
                anyhow::bail!("media batch output must differ and not already exist");
            }
            let output_key = lexical_path_key(&item.output);
            if !outputs.insert(output_key) {
                anyhow::bail!("media batch outputs must be unique");
            }
            targets.push(item.input.display().to_string());
            targets.push(item.output.display().to_string());
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Irreversible,
            summary: format!("Convert {} media files", args.items.len()),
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
        anyhow::bail!("media.convert_batch requires the authenticated worker adapter")
    }
}

pub fn validate_format(format: &str) -> Result<()> {
    if !matches!(
        format.to_ascii_lowercase().as_str(),
        "mp4" | "webm" | "mkv" | "mp3" | "wav" | "png" | "jpg" | "jpeg" | "webp"
    ) {
        anyhow::bail!("unsupported media output format: {format}");
    }
    Ok(())
}

pub fn validate_dimensions(width: Option<u32>, height: Option<u32>) -> Result<()> {
    if width.is_some() != height.is_some() {
        anyhow::bail!("media resize requires both width and height");
    }
    if width.is_some_and(|value| !(1..=16_384).contains(&value))
        || height.is_some_and(|value| !(1..=16_384).contains(&value))
    {
        anyhow::bail!("media dimensions must be between 1 and 16384 pixels");
    }
    Ok(())
}

fn lexical_path_key(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::{lexical_path_key, validate_dimensions};
    use std::path::Path;

    #[test]
    fn resize_dimensions_are_bounded_and_paired() {
        assert!(validate_dimensions(Some(16), Some(16)).is_ok());
        assert!(validate_dimensions(Some(16), None).is_err());
        assert!(validate_dimensions(Some(16_385), Some(16)).is_err());
    }

    #[test]
    fn lexical_path_key_collapses_dot_segments() {
        assert_eq!(
            lexical_path_key(Path::new("out/./nested/../file.mp4")),
            Path::new("out/file.mp4")
        );
    }
}

use std::{collections::BTreeMap, path::PathBuf, time::Duration};

use anyhow::{bail, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::timeout,
};

const MAX_PROCESS_OUTPUT_BYTES: usize = 512 * 1024;

use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    platform::{Platform, UnsupportedPlatform},
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};

pub struct RunProcess;
pub struct ListProcesses;
pub struct ListPorts;
pub struct InspectResources;

#[async_trait]
impl Capability for ListProcesses {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "process.list".into(),
            version: 1,
            description: "List locally visible processes".into(),
            permissions: vec!["process.inspect".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, _arguments: &Value) -> Result<ImpactPreview> {
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Informational,
            reversibility: Reversibility::Reversible,
            summary: "List locally visible processes".into(),
            targets: Vec::new(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        _arguments: &Value,
    ) -> Result<StepOutput> {
        let processes = UnsupportedPlatform.list_processes()?;
        let mut output = StepOutput::empty();
        output.values.insert("processes".into(), json!(processes));
        Ok(output)
    }
}

#[async_trait]
impl Capability for ListPorts {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "process.ports".into(),
            version: 1,
            description: "Inspect locally owned network listeners and connections".into(),
            permissions: vec!["process.inspect".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, _arguments: &Value) -> Result<ImpactPreview> {
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Informational,
            reversibility: Reversibility::Reversible,
            summary: "Inspect local network port ownership".into(),
            targets: Vec::new(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        _arguments: &Value,
    ) -> Result<StepOutput> {
        let mut output = StepOutput::empty();
        output
            .values
            .insert("ports".into(), json!(UnsupportedPlatform.list_ports()?));
        Ok(output)
    }
}

#[derive(Debug, Deserialize)]
struct ResourceArgs {
    pid: Option<u32>,
}

#[async_trait]
impl Capability for InspectResources {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "process.resources".into(),
            version: 1,
            description: "Inspect process CPU and memory usage".into(),
            permissions: vec!["process.inspect".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ResourceArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Informational,
            reversibility: Reversibility::Reversible,
            summary: format!(
                "Inspect process resources{}",
                args.pid
                    .map(|pid| format!(" for {pid}"))
                    .unwrap_or_default()
            ),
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
        let args: ResourceArgs = serde_json::from_value(arguments.clone())?;
        let mut output = StepOutput::empty();
        output.values.insert(
            "resources".into(),
            json!(UnsupportedPlatform.inspect_resources(args.pid)?),
        );
        Ok(output)
    }
}

#[derive(Debug, Deserialize)]
struct RunArgs {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    working_directory: Option<PathBuf>,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
}

fn default_timeout() -> u64 {
    45
}

#[async_trait]
impl Capability for RunProcess {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "process.run".into(),
            version: 1,
            description: "Run an explicitly named program without a shell".into(),
            permissions: vec!["process.spawn".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: RunArgs = serde_json::from_value(arguments.clone())?;
        validate_run_args(&args)?;
        let mut targets = vec![args.program.clone()];
        if let Some(directory) = &args.working_directory {
            targets.push(directory.display().to_string());
        }
        let mut estimated = BTreeMap::new();
        estimated.insert("timeout_seconds".into(), json!(args.timeout_seconds));
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Compensatable,
            summary: format!(
                "Run program '{}' with {} arguments",
                args.program,
                args.args.len()
            ),
            targets,
            permissions: self.descriptor().permissions,
            estimated,
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: RunArgs = serde_json::from_value(arguments.clone())?;
        validate_run_args(&args)?;
        let mut command = Command::new(&args.program);
        command.args(&args.args);
        command.kill_on_drop(true);
        command.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        if let Some(directory) = args.working_directory {
            command.current_dir(directory);
        }

        let mut child = command.spawn()?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("failed capturing process stdout"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow::anyhow!("failed capturing process stderr"))?;
        let read_streams = async {
            let (stdout, stderr) =
                tokio::try_join!(read_bounded(&mut stdout), read_bounded(&mut stderr))?;
            Ok::<_, anyhow::Error>((stdout, stderr))
        };
        let result = timeout(Duration::from_secs(args.timeout_seconds), async {
            let streams = read_streams.await?;
            let status = child.wait().await?;
            Ok::<_, anyhow::Error>((status, streams))
        })
        .await;
        let (status, (stdout, stderr)) = match result {
            Ok(result) => result?,
            Err(_) => {
                let _ = child.kill().await;
                bail!("process timed out after {} seconds", args.timeout_seconds)
            }
        };

        let mut step_output = StepOutput::empty();
        step_output
            .values
            .insert("exit_code".into(), json!(status.code()));
        step_output.values.insert(
            "stdout".into(),
            json!(String::from_utf8_lossy(&stdout).to_string()),
        );
        step_output.values.insert(
            "stderr".into(),
            json!(String::from_utf8_lossy(&stderr).to_string()),
        );
        if !status.success() {
            bail!("program exited unsuccessfully: {:?}", status.code());
        }
        Ok(step_output)
    }
}

async fn read_bounded<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(MAX_PROCESS_OUTPUT_BYTES.min(8192));
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(output);
        }
        if output.len().saturating_add(read) > MAX_PROCESS_OUTPUT_BYTES {
            bail!("process output exceeds {MAX_PROCESS_OUTPUT_BYTES} bytes");
        }
        output.extend_from_slice(&buffer[..read]);
    }
}

fn validate_run_args(args: &RunArgs) -> Result<()> {
    if args.program.trim().is_empty() {
        bail!("program cannot be empty");
    }
    if args.program.len() > 4 * 1024 {
        bail!("program path exceeds 4096 bytes");
    }
    if args.timeout_seconds == 0 || args.timeout_seconds > 86_400 {
        bail!("process timeout_seconds must be between 1 and 86400");
    }
    if args.args.len() > 1024 {
        bail!("process arguments cannot contain more than 1024 entries");
    }
    if args.args.iter().any(|arg| arg.len() > 1024 * 1024) {
        bail!("a process argument exceeds 1 MiB");
    }
    let total_argument_bytes = args.args.iter().try_fold(0_usize, |total, arg| {
        total
            .checked_add(arg.len())
            .ok_or_else(|| anyhow::anyhow!("process argument size overflow"))
    })?;
    if total_argument_bytes > 8 * 1024 * 1024 {
        bail!("process arguments exceed the 8 MiB aggregate limit");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{read_bounded, validate_run_args, RunArgs};

    #[tokio::test]
    async fn output_reader_fails_closed_at_bound() {
        let mut stream = tokio::io::repeat(0_u8);
        let error = read_bounded(&mut stream).await.unwrap_err();
        assert!(error.to_string().contains("process output exceeds"));
    }

    #[test]
    fn argument_limits_reject_oversized_single_values() {
        let args = RunArgs {
            program: "tool".into(),
            args: vec!["x".repeat(1024 * 1024 + 1)],
            working_directory: None,
            timeout_seconds: 1,
        };
        assert!(validate_run_args(&args).is_err());
    }

    #[test]
    fn argument_limits_reject_oversized_program_paths() {
        let args = RunArgs {
            program: "x".repeat(4097),
            args: vec![],
            working_directory: None,
            timeout_seconds: 1,
        };
        assert!(validate_run_args(&args).is_err());
    }
}

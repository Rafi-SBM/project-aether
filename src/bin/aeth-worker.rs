use std::{io::Read, time::Duration};

use aether::worker::{decode_frame, encode_frame, WorkerRequest, WorkerResponse, MAX_FRAME_BYTES};
use anyhow::{bail, Result};
use serde::Deserialize;
use serde_json::json;
use tokio::{process::Command, time::timeout};

const MAX_PROCESS_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ProcessArguments {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    working_directory: Option<std::path::PathBuf>,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    verify_path: Option<std::path::PathBuf>,
    verify_program: Option<std::path::PathBuf>,
}

fn default_timeout() -> u64 {
    45
}

#[tokio::main]
async fn main() -> Result<()> {
    let input = read_bounded_frame(&mut std::io::stdin())?;
    let request: WorkerRequest = decode_frame(&input)?;
    let response = match request {
        WorkerRequest::Ping => WorkerResponse::Pong,
        WorkerRequest::Cancel { task_id } => WorkerResponse::Failed {
            task_id,
            error: "cancellation is only supported by the supervisor session".into(),
        },
        WorkerRequest::Execute { envelope } => {
            envelope.validate()?;
            let expected_nonce = std::env::var("AETH_WORKER_NONCE")
                .map_err(|_| anyhow::anyhow!("worker authentication nonce is missing"))?;
            if envelope.auth_nonce != expected_nonce {
                bail!("worker authentication failed");
            }
            if !matches!(
                envelope.capability.as_str(),
                "process.run" | "development.test" | "media.probe" | "media.convert"
            ) {
                bail!(
                    "worker does not implement capability {}",
                    envelope.capability
                );
            }
            let args: ProcessArguments = serde_json::from_value(envelope.arguments)?;
            if args.program.trim().is_empty() {
                bail!("program cannot be empty");
            }
            if args.args.len() > 1024 {
                bail!("process arguments cannot contain more than 1024 entries");
            }
            let total_argument_bytes: usize = args.args.iter().map(|arg| arg.len()).sum();
            if total_argument_bytes > 8 * 1024 * 1024 {
                bail!("process arguments exceed the 8 MiB aggregate limit");
            }
            if !std::path::Path::new(&args.program).is_absolute() {
                bail!("worker requires a supervisor-resolved absolute executable path");
            }
            let mut command = Command::new(&args.program);
            command.args(&args.args).env_clear().kill_on_drop(true);
            if let Some(path) = std::env::var_os("PATH") {
                command.env("PATH", path);
            }
            for entry in &envelope.environment {
                let (name, value) = entry.split_once('=').expect("validated environment entry");
                command.env(name, value);
            }
            if let Some(directory) = args.working_directory {
                command.current_dir(directory);
            }
            let remaining_ms =
                (envelope.deadline_unix_ms - chrono::Utc::now().timestamp_millis()).max(1) as u64;
            let timeout_ms = remaining_ms.min(args.timeout_seconds.saturating_mul(1000));
            match timeout(Duration::from_millis(timeout_ms), command.output()).await {
                Ok(Ok(output)) => {
                    if output.stdout.len() + output.stderr.len() > MAX_PROCESS_OUTPUT_BYTES {
                        if envelope.capability == "media.convert" {
                            if let Some(path) = args.verify_path.as_ref() {
                                let _ = std::fs::remove_file(path);
                            }
                        }
                        WorkerResponse::Failed {
                            task_id: envelope.task_id,
                            error: format!(
                                "process output exceeded {MAX_PROCESS_OUTPUT_BYTES} bytes"
                            ),
                        }
                    } else if !output.status.success() && envelope.capability != "development.test"
                    {
                        if envelope.capability == "media.convert" {
                            if let Some(path) = args.verify_path.as_ref() {
                                let _ = std::fs::remove_file(path);
                            }
                        }
                        WorkerResponse::Failed {
                            task_id: envelope.task_id,
                            error: format!(
                                "process exited unsuccessfully: {:?}",
                                output.status.code()
                            ),
                        }
                    } else {
                        if envelope.capability == "media.convert" {
                            let output_path = args.verify_path.as_ref().ok_or_else(|| {
                                anyhow::anyhow!("media.convert verification path is missing")
                            })?;
                            let metadata = std::fs::metadata(output_path).map_err(|error| {
                                anyhow::anyhow!("converted output verification failed: {error}")
                            })?;
                            if !metadata.is_file() || metadata.len() == 0 {
                                return Err(anyhow::anyhow!("converted output verification failed: output is empty or not a file"));
                            }
                            let probe_program =
                                args.verify_program.as_deref().ok_or_else(|| {
                                    anyhow::anyhow!("media.convert verification adapter is missing")
                                })?;
                            let probe = Command::new(probe_program)
                                .args([
                                    "-v",
                                    "error",
                                    "-show_entries",
                                    "format=filename",
                                    "-of",
                                    "default=noprint_wrappers=1:nokey=1",
                                ])
                                .arg(output_path)
                                .output()
                                .await
                                .map_err(|error| {
                                    anyhow::anyhow!(
                                        "converted output ffprobe verification failed: {error}"
                                    )
                                })?;
                            if !probe.status.success() {
                                return Err(anyhow::anyhow!(
                                    "converted output ffprobe verification failed"
                                ));
                            }
                        }
                        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                        if envelope.capability == "media.probe"
                            && stdout.len() > MAX_FRAME_BYTES / 2
                        {
                            WorkerResponse::Failed {
                                task_id: envelope.task_id,
                                error: "ffprobe metadata exceeds the bounded worker response limit"
                                    .into(),
                            }
                        } else {
                            let mut value = json!({"exit_code": output.status.code(), "stdout": stdout, "stderr": String::from_utf8_lossy(&output.stderr)});
                            if envelope.capability == "development.test" {
                                value["diagnostics"] = parse_diagnostics(
                                    value["stdout"].as_str().unwrap_or_default(),
                                    value["stderr"].as_str().unwrap_or_default(),
                                );
                            }
                            if envelope.capability == "media.probe" {
                                let parsed: serde_json::Value = serde_json::from_str(&stdout)
                                    .map_err(|error| {
                                        anyhow::anyhow!("ffprobe returned invalid JSON: {error}")
                                    })?;
                                value["probe"] = parsed;
                            }
                            let output = aether::audit::redact_json(&value, &[]);
                            WorkerResponse::Completed {
                                task_id: envelope.task_id,
                                output,
                            }
                        }
                    }
                }
                Ok(Err(error)) => WorkerResponse::Failed {
                    task_id: envelope.task_id,
                    error: error.to_string(),
                },
                Err(_) => WorkerResponse::Failed {
                    task_id: envelope.task_id,
                    error: format!("process timed out after {} ms", timeout_ms),
                },
            }
        }
    };
    std::io::Write::write_all(&mut std::io::stdout(), &encode_frame(&response)?)?;
    Ok(())
}

fn read_bounded_frame(reader: &mut impl Read) -> Result<Vec<u8>> {
    let mut prefix = [0_u8; 4];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > MAX_FRAME_BYTES {
        bail!("worker frame exceeds maximum size");
    }
    let mut frame = Vec::with_capacity(length + 4);
    frame.extend_from_slice(&prefix);
    frame
        .try_reserve_exact(length)
        .map_err(|_| anyhow::anyhow!("worker frame allocation failed"))?;
    frame.resize(length + 4, 0);
    reader.read_exact(&mut frame[4..])?;
    if reader.read(&mut [0_u8; 1])? != 0 {
        bail!("worker received trailing bytes after frame");
    }
    Ok(frame)
}

fn parse_diagnostics(stdout: &str, stderr: &str) -> serde_json::Value {
    let mut diagnostics = Vec::new();
    for line in stdout.lines().chain(stderr.lines()).take(10_000) {
        let trimmed = line.trim();
        let Some((location, message)) = trimmed.split_once(": ") else {
            continue;
        };
        let severity = if message.starts_with("error") {
            "error"
        } else if message.starts_with("warning") {
            "warning"
        } else {
            continue;
        };
        let mut location_parts = location.rsplitn(3, ':');
        let column = location_parts
            .next()
            .and_then(|value| value.parse::<u64>().ok());
        let line_number = location_parts
            .next()
            .and_then(|value| value.parse::<u64>().ok());
        let path = location_parts.next().unwrap_or(location);
        diagnostics.push(json!({
            "path": path,
            "line": line_number,
            "column": column,
            "severity": severity,
            "message": message,
        }));
    }
    serde_json::Value::Array(diagnostics)
}

#[cfg(test)]
mod tests {
    use super::read_bounded_frame;
    use aether::worker::MAX_FRAME_BYTES;
    use std::io::Cursor;

    #[test]
    fn oversized_prefix_is_rejected_before_payload_allocation() {
        let mut bytes = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0; 8]);
        assert!(read_bounded_frame(&mut Cursor::new(bytes)).is_err());
    }
}

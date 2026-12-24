use std::{
    collections::BTreeMap,
    io::Read,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use uuid::Uuid;

use crate::{
    capability::{CapabilityContext, CapabilityDescriptor, CapabilityRegistry},
    config::AppConfig,
    path_broker::PathBroker,
    policy::{Decision, Policy, PolicyExplanation},
    storage::sqlite::SqliteStore,
    transaction::Transaction,
    types::{ImpactPreview, TaskRecord, TaskStatus},
    worker::{
        decode_frame, encode_frame, ExecutionEnvelope, WorkerRequest, WorkerResponse,
        MAX_FRAME_BYTES, PROTOCOL_VERSION,
    },
    workflow::Workflow,
};

const MAX_PLAN_PARALLELISM: usize = 8;

pub struct Supervisor {
    config: AppConfig,
    policy: Policy,
    registry: CapabilityRegistry,
    store: SqliteStore,
    offline: bool,
}

const MAX_STEP_OUTPUT_BYTES: usize = 1 << 20;

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub data_directory: String,
    pub database: String,
    pub policy: String,
    pub platform: String,
    pub capabilities: usize,
    pub sandbox: SandboxReport,
    pub incomplete_transactions: Vec<crate::transaction::RecoveryRecord>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SandboxReport {
    pub level: String,
    pub network_isolation: bool,
    pub untrusted_code_allowed: bool,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub workflow: Workflow,
    pub previews: Vec<ImpactPreview>,
    pub execution_batches: Vec<Vec<String>>,
    pub approval_required: bool,
    pub policy_explanations: BTreeMap<String, Vec<PolicyExplanation>>,
    #[serde(default)]
    pub executable_provenance: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct RunResult {
    pub task_id: String,
    pub status: TaskStatus,
    pub outputs: BTreeMap<String, Value>,
    pub transaction_id: String,
}

impl Supervisor {
    pub fn new(
        config: AppConfig,
        policy: Policy,
        registry: CapabilityRegistry,
        store: SqliteStore,
    ) -> Self {
        Self::new_with_offline(config, policy, registry, store, false)
    }

    pub fn new_with_offline(
        config: AppConfig,
        policy: Policy,
        registry: CapabilityRegistry,
        store: SqliteStore,
        offline: bool,
    ) -> Self {
        Self {
            config,
            policy,
            registry,
            store,
            offline,
        }
    }

    pub async fn doctor(&self) -> Result<DoctorReport> {
        self.policy.validate()?;
        let mut warnings = vec![
            "Kernel sandbox backends are interface stubs in this foundation build".into(),
            "PTY, model inference, plugin runtime, and privilege broker are not implemented yet"
                .into(),
        ];
        if let Err(error) = self.registry.validate() {
            warnings.push(format!("capability registry validation failed: {error}"));
        }
        Ok(DoctorReport {
            data_directory: self.config.data_dir.display().to_string(),
            database: self.config.database_path.display().to_string(),
            policy: self.config.policy_path.display().to_string(),
            platform: std::env::consts::OS.into(),
            capabilities: self.registry.descriptors().len(),
            sandbox: SandboxReport {
                level: "C".into(),
                network_isolation: false,
                untrusted_code_allowed: false,
                reason: "native Level A/B sandbox backend is not installed".into(),
            },
            incomplete_transactions: Transaction::recover_incomplete(&self.config.staging_dir)?,
            warnings,
        })
    }

    pub fn policy(&self) -> Policy {
        self.policy.clone()
    }

    pub fn capabilities(&self) -> Vec<CapabilityDescriptor> {
        self.registry.descriptors()
    }

    pub fn capability(&self, id: &str) -> Result<CapabilityDescriptor> {
        Ok(self.registry.get(id)?.descriptor())
    }

    pub async fn plan(&self, workflow: Workflow) -> Result<Plan> {
        self.policy.validate()?;
        self.registry.validate()?;
        workflow.validate()?;
        let mut previews = Vec::new();
        let mut approval_required = false;
        let mut policy_explanations = BTreeMap::new();
        let mut executable_provenance = BTreeMap::new();
        for step in &workflow.steps {
            self.registry.require(&step.capability)?;
            let capability = self.registry.get(&step.capability)?;
            let preview = capability.preview(&step.arguments).await?;
            if !self.policy.allowed_paths.is_empty() || !self.policy.denied_paths.is_empty() {
                let broker = PathBroker::new_with_denied(
                    self.policy
                        .allowed_paths
                        .iter()
                        .map(std::path::PathBuf::from),
                    self.policy
                        .denied_paths
                        .iter()
                        .map(std::path::PathBuf::from),
                )?;
                for target in &preview.targets {
                    let target_path = std::path::Path::new(target);
                    if step.capability != "process.run"
                        || target_path.is_absolute()
                        || target_path.components().count() > 1
                    {
                        broker.resolve(target_path)?;
                    }
                }
            }
            if matches!(
                step.capability.as_str(),
                "media.probe" | "media.convert" | "media.convert_batch"
            ) {
                let adapter = if step.capability == "media.probe" {
                    "ffprobe"
                } else {
                    "ffmpeg"
                };
                let executable = resolve_executable(adapter).with_context(|| {
                    format!("{} requires {adapter} to be installed", step.capability)
                })?;
                executable_provenance.insert(step.id.clone(), hash_executable(&executable)?);
                if !self.policy.trusted_paths.is_empty() {
                    ensure_trusted_executable(&executable, &self.policy.trusted_paths)?;
                }
            } else if matches!(step.capability.as_str(), "process.run" | "development.test")
                && !self.policy.trusted_paths.is_empty()
            {
                let program = step
                    .arguments
                    .get("program")
                    .and_then(Value::as_str)
                    .context("process command requires a program")?;
                let executable = resolve_executable(program)?;
                ensure_trusted_executable(&executable, &self.policy.trusted_paths)?;
                executable_provenance.insert(step.id.clone(), hash_executable(&executable)?);
            }
            if self.offline
                && (denies_offline(&preview.permissions) || step.capability == "process.run")
            {
                bail!(
                    "offline mode denied step {} because process execution cannot be network-isolated by the available sandbox",
                    step.id
                );
            }
            match self.policy.evaluate(&preview.permissions) {
                Decision::Deny => bail!("policy denied step {} ({})", step.id, step.capability),
                Decision::Ask => approval_required = true,
                Decision::Allow => {}
            }
            policy_explanations.insert(step.id.clone(), self.policy.explain(&preview.permissions));
            if preview.risk > self.policy.maximum_unattended_risk {
                approval_required = true;
            }
            if preview.risk == crate::types::RiskLevel::Critical {
                bail!(
                    "critical-risk step {} requires an interactive approval channel",
                    step.id
                );
            }
            previews.push(preview);
        }
        let execution_batches = workflow
            .execution_batches(MAX_PLAN_PARALLELISM)?
            .into_iter()
            .map(|batch| {
                batch
                    .into_iter()
                    .map(|index| workflow.steps[index].id.clone())
                    .collect()
            })
            .collect();
        Ok(Plan {
            workflow,
            previews,
            execution_batches,
            approval_required,
            policy_explanations,
            executable_provenance,
        })
    }

    pub async fn run(
        &self,
        workflow: Workflow,
        dry_run: bool,
        approved: bool,
    ) -> Result<RunResult> {
        self.run_with_cancel(
            workflow,
            dry_run,
            approved,
            Arc::new(AtomicBool::new(false)),
        )
        .await
    }

    pub async fn run_with_cancel(
        &self,
        workflow: Workflow,
        dry_run: bool,
        approved: bool,
        cancelled: Arc<AtomicBool>,
    ) -> Result<RunResult> {
        let plan = self.plan(workflow.clone()).await?;
        if dry_run {
            return Ok(RunResult {
                task_id: "dry-run".into(),
                status: TaskStatus::Planned,
                outputs: BTreeMap::new(),
                transaction_id: "none".into(),
            });
        }
        if plan.approval_required && !approved {
            bail!("task requires approval; rerun with --yes after reviewing the plan");
        }

        let task_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let task = TaskRecord {
            task_id: task_id.clone(),
            workflow_name: workflow.name.clone(),
            status: TaskStatus::Running,
            created_at: now,
            updated_at: now,
            plan_json: serde_json::to_value(&plan)?,
            result_json: None,
            error: None,
        };
        self.store.insert_task(&task)?;
        self.store.append_audit(
            &task_id,
            "task_started",
            &json!({
                "workflow": workflow.name.clone(),
                "transaction_pending": true,
            }),
        )?;

        let mut transaction = Transaction::new(&self.config.staging_dir)?;
        let transaction_id = transaction.id.clone();
        self.store
            .upsert_transaction(&transaction_id, &task_id, transaction.state)?;
        let mut outputs = BTreeMap::new();
        let executable_provenance = plan.executable_provenance.clone();
        let mut active_step: Option<String> = None;

        let execution = async {
            transaction.transition(crate::transaction::TransactionState::Executing)?;
            self.store
                .upsert_transaction(&transaction_id, &task_id, transaction.state)?;
            for index in workflow.execution_order()? {
                if cancelled.load(Ordering::Acquire) {
                    bail!("task cancellation requested");
                }
                let step = &workflow.steps[index];
                active_step = Some(step.id.clone());
                if !crate::workflow::evaluate_condition(step.condition.as_deref(), &outputs)? {
                    self.store.append_audit(
                        &task_id,
                        "step_skipped",
                        &json!({"step_id": step.id.clone(), "condition": step.condition.clone()}),
                    )?;
                    continue;
                }
                let capability = self.registry.get(&step.capability)?;
                if let Some(expected_hash) = executable_provenance.get(&step.id) {
                    verify_executable_provenance(step, expected_hash)?;
                }
                self.store.append_audit(
                    &task_id,
                    "step_started",
                    &json!({
                        "step_id": step.id.clone(),
                        "capability": step.capability.clone(),
                        "timeout_seconds": step.timeout_seconds,
                    }),
                )?;
                let mut attempt = 0;
                let output_result: Result<crate::types::StepOutput> = loop {
                    attempt += 1;
                    self.store.append_audit(
                        &task_id,
                        "step_attempt_started",
                        &json!({
                            "step_id": step.id.clone(),
                            "attempt": attempt,
                            "max_attempts": step.max_attempts,
                        }),
                    )?;
                    let result = tokio::time::timeout(
                        std::time::Duration::from_secs(step.timeout_seconds),
                        async {
                            if step.capability == "media.convert_batch" {
                                execute_media_batch_worker(&task_id, &step.id, &transaction_id, &step.arguments, &mut transaction, Arc::clone(&cancelled)).await
                            } else if matches!(step.capability.as_str(), "process.run" | "development.test" | "media.probe" | "media.convert") {
                                execute_process_worker(&task_id, &step.id, &transaction_id, &step.capability, &step.arguments, &mut transaction, Arc::clone(&cancelled)).await
                            } else {
                                let mut context = CapabilityContext { config: &self.config, transaction: &mut transaction };
                                capability.execute(&mut context, &step.arguments).await
                            }
                        },
                    )
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("step {} timed out after {} seconds", step.id, step.timeout_seconds)));
                    match result {
                        Ok(output) => break Ok(output),
                        Err(error) if attempt < step.max_attempts => {
                            self.store.append_audit(&task_id, "step_retry", &json!({"step_id": step.id.clone(), "attempt": attempt, "error": error.to_string()}))?;
                            if step.retry_backoff_ms > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(step.retry_backoff_ms)).await;
                            }
                        }
                        Err(error) => break Err(error),
                    }
                };
                let output = output_result?;
                capability.verify(&step.arguments, &output).await?;
                let output_json = serde_json::to_value(&output)?;
                let output_bytes = serde_json::to_vec(&output_json)?.len();
                if output_bytes > MAX_STEP_OUTPUT_BYTES {
                    bail!(
                        "step {} output exceeds {} bytes",
                        step.id,
                        MAX_STEP_OUTPUT_BYTES
                    );
                }
                self.store.append_audit(
                    &task_id,
                    "step_verified",
                    &json!({
                        "step_id": step.id.clone(),
                        "capability": step.capability.clone(),
                        "output": output_json,
                    }),
                )?;
                self.store.record_checkpoint(
                    &task_id,
                    &step.id,
                    &transaction_id,
                    &output_json,
                )?;
                outputs.insert(step.id.clone(), output_json);
            }
            transaction.commit()?;
            self.store
                .upsert_transaction(&transaction_id, &task_id, transaction.state)?;
            Result::<()>::Ok(())
        }
        .await;

        match execution {
            Ok(()) => {
                let result = json!({"outputs": outputs, "transaction_id": transaction_id});
                self.store
                    .update_task(&task_id, TaskStatus::Committed, Some(&result), None)?;
                self.store
                    .append_audit(&task_id, "task_committed", &result)?;
                Ok(RunResult {
                    task_id,
                    status: TaskStatus::Committed,
                    outputs,
                    transaction_id,
                })
            }
            Err(error) => {
                if let Err(audit_error) = self.store.append_audit(
                    &task_id,
                    "step_failed",
                    &json!({
                        "step_id": active_step,
                        "error": error.to_string(),
                        "cancelled": cancelled.load(Ordering::Acquire),
                    }),
                ) {
                    tracing::error!(task_id = %task_id, error = %audit_error, "failed to persist step_failed audit event; continuing to rollback");
                }
                if let Err(audit_error) = self.store.append_audit(
                    &task_id,
                    "rollback_started",
                    &json!({"transaction_id": transaction_id}),
                ) {
                    tracing::error!(task_id = %task_id, error = %audit_error, "failed to persist rollback_started audit event");
                }
                let rollback_error = transaction.rollback().err();
                if let Err(audit_error) = self.store.append_audit(
                    &task_id,
                    "rollback_completed",
                    &json!({
                        "transaction_id": transaction_id,
                        "success": rollback_error.is_none(),
                    }),
                ) {
                    tracing::error!(task_id = %task_id, error = %audit_error, "failed to persist rollback_completed audit event");
                }
                self.store
                    .upsert_transaction(&transaction_id, &task_id, transaction.state)?;
                let was_cancelled = cancelled.load(Ordering::Acquire);
                let message = match rollback_error {
                    Some(rollback) => format!("{error}; rollback also failed: {rollback}"),
                    None => error.to_string(),
                };
                self.store.update_task(
                    &task_id,
                    if was_cancelled {
                        TaskStatus::Cancelled
                    } else {
                        TaskStatus::Failed
                    },
                    None,
                    Some(&message),
                )?;
                self.store.append_audit(
                    &task_id,
                    if was_cancelled {
                        "task_cancelled"
                    } else {
                        "task_failed"
                    },
                    &json!({"error": message.clone()}),
                )?;
                bail!(message)
            }
        }
    }

    pub fn task(&self, task_id: &str) -> Result<Option<TaskRecord>> {
        self.store.task(task_id)
    }

    pub fn tasks(&self) -> Result<Vec<TaskRecord>> {
        self.store.tasks()
    }

    pub fn tasks_limited(&self, limit: usize) -> Result<Vec<TaskRecord>> {
        self.store.tasks_limited(Some(limit))
    }

    pub fn checkpoints(
        &self,
        task_id: &str,
    ) -> Result<Vec<crate::storage::sqlite::TaskCheckpoint>> {
        if self.store.task(task_id)?.is_none() {
            bail!("unknown task: {task_id}");
        }
        self.store.checkpoints(task_id)
    }

    pub fn audit(&self, task_id: &str) -> Result<Vec<crate::audit::AuditEvent>> {
        if self.store.task(task_id)?.is_none() {
            bail!("unknown task: {task_id}");
        }
        self.store.audit_events(task_id)
    }

    pub fn recoveries(&self) -> Result<Vec<crate::transaction::RecoveryRecord>> {
        Transaction::recover_incomplete(&self.config.staging_dir)
    }

    pub fn verify_journals(&self) -> Result<Value> {
        let journals = Transaction::verify_all_journals(&self.config.staging_dir)?;
        let invalid: Vec<_> = journals
            .iter()
            .filter(|record| !record.journal_valid)
            .map(|record| record.transaction_id.clone())
            .collect();
        if !invalid.is_empty() {
            bail!(
                "transaction journal integrity verification failed: {}",
                invalid.join(", ")
            );
        }
        Ok(json!({
            "valid": true,
            "journals": journals.len(),
            "incomplete_transactions": journals.iter().filter(|record| {
                record.state != crate::transaction::TransactionState::Committed
                    && record.state != crate::transaction::TransactionState::RolledBack
            }).count(),
        }))
    }

    pub fn explain(&self, task_id: &str) -> Result<Value> {
        self.store
            .task(task_id)?
            .map(|task| task.plan_json)
            .ok_or_else(|| anyhow::anyhow!("unknown task: {task_id}"))
    }

    pub fn undo(&self, task_id: &str) -> Result<()> {
        let task = self
            .store
            .task(task_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown task: {task_id}"))?;
        if task.status != TaskStatus::Committed {
            bail!("only committed tasks can be undone");
        }
        let transaction_id = task
            .result_json
            .as_ref()
            .and_then(|result| result.get("transaction_id"))
            .and_then(Value::as_str)
            .context("task does not contain a transaction id")?;
        Transaction::undo_committed(&self.config.staging_dir, transaction_id)?;
        self.store
            .update_task(task_id, TaskStatus::Undone, task.result_json.as_ref(), None)?;
        self.store.append_audit(
            task_id,
            "task_undone",
            &json!({"transaction_id": transaction_id}),
        )?;
        Ok(())
    }

    pub async fn redo(&self, task_id: &str, approved: bool) -> Result<RunResult> {
        let task = self
            .store
            .task(task_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown task: {task_id}"))?;
        if !matches!(task.status, TaskStatus::Committed | TaskStatus::Undone) {
            bail!("only committed tasks can be redone");
        }
        let workflow: Workflow = serde_json::from_value(
            task.plan_json
                .get("workflow")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("task plan has no workflow"))?,
        )
        .context("persisted task workflow is invalid")?;
        self.run(workflow, false, approved).await
    }

    /// Rebuilds a persisted task's plan without executing any capability.
    pub async fn replay_plan(&self, task_id: &str) -> Result<Plan> {
        let task = self
            .store
            .task(task_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown task: {task_id}"))?;
        let workflow: Workflow = serde_json::from_value(
            task.plan_json
                .get("workflow")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("task plan has no workflow"))?,
        )
        .context("persisted task workflow is invalid")?;
        self.plan(workflow).await
    }

    /// Re-executes a failed or cancelled task from its persisted workflow.
    /// This is an explicit replay, not checkpoint resume; all normal policy,
    /// preview, transaction, and audit paths run again.
    pub async fn retry(&self, task_id: &str, approved: bool) -> Result<RunResult> {
        let task = self
            .store
            .task(task_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown task: {task_id}"))?;
        if !matches!(task.status, TaskStatus::Failed | TaskStatus::Cancelled) {
            bail!("only failed or cancelled tasks can be retried");
        }
        let workflow: Workflow = serde_json::from_value(
            task.plan_json
                .get("workflow")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("task plan has no workflow"))?,
        )
        .context("persisted task workflow is invalid")?;
        self.run(workflow, false, approved).await
    }
}

fn denies_offline(permissions: &[String]) -> bool {
    permissions.iter().any(|permission| {
        permission == "network"
            || permission.starts_with("network.")
            || permission == "process.spawn"
    })
}

fn ensure_trusted_executable(executable: &std::path::Path, roots: &[String]) -> Result<()> {
    let trusted = roots
        .iter()
        .map(std::path::PathBuf::from)
        .map(|path| {
            std::fs::canonicalize(&path).with_context(|| {
                format!("trusted executable root does not exist: {}", path.display())
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if trusted.iter().any(|root| executable.starts_with(root)) {
        Ok(())
    } else {
        bail!(
            "executable is outside configured trusted paths: {}",
            executable.display()
        )
    }
}

async fn execute_process_worker(
    task_id: &str,
    step_id: &str,
    transaction_id: &str,
    capability: &str,
    arguments: &Value,
    transaction: &mut Transaction,
    cancelled: Arc<AtomicBool>,
) -> Result<crate::types::StepOutput> {
    let original_arguments = arguments.clone();
    let mut arguments = arguments.clone();
    if matches!(capability, "media.probe" | "media.convert") {
        let adapter = if capability == "media.probe" {
            "ffprobe"
        } else {
            "ffmpeg"
        };
        let executable = resolve_executable(adapter)?;
        if capability == "media.convert" {
            let input = arguments
                .get("input")
                .and_then(Value::as_str)
                .context("media.convert requires an input")?;
            let output = arguments
                .get("output")
                .and_then(Value::as_str)
                .context("media.convert requires an output")?;
            let format = arguments
                .get("format")
                .and_then(Value::as_str)
                .context("media.convert requires a format")?;
            crate::capabilities::validate_media_format(format)?;
            let width = arguments
                .get("width")
                .and_then(Value::as_u64)
                .map(|value| value as u32);
            let height = arguments
                .get("height")
                .and_then(Value::as_u64)
                .map(|value| value as u32);
            crate::capabilities::validate_media_dimensions(width, height)?;
            let ffprobe = resolve_executable("ffprobe")?;
            let mut ffmpeg_args = vec!["-nostdin".to_string(), "-n".to_string()];
            if let (Some(width), Some(height)) = (width, height) {
                ffmpeg_args.extend(["-vf".into(), format!("scale={width}:{height}")]);
            }
            ffmpeg_args.extend([
                "-i".into(),
                input.into(),
                "-f".into(),
                format.into(),
                output.into(),
            ]);
            arguments = json!({"program": executable, "args": ffmpeg_args, "timeout_seconds": 300, "verify_path": output, "verify_program": ffprobe});
        } else {
            let path = arguments
                .get("path")
                .and_then(Value::as_str)
                .context("media.probe requires a path")?;
            arguments = json!({
                "program": executable,
                "args": ["-v", "error", "-show_format", "-show_streams", "-of", "json", path],
                "timeout_seconds": 45
            });
        }
    }
    if let Some(program) = arguments.get("program").and_then(Value::as_str) {
        let resolved = resolve_executable(program)?;
        arguments["program"] = Value::String(resolved.to_string_lossy().into_owned());
    }
    let current = std::env::current_exe()?;
    let worker_name = if cfg!(windows) {
        "aeth-worker.exe"
    } else {
        "aeth-worker"
    };
    // Resolve the sibling worker binary. In a normal install or `cargo run` it sits next
    // to the current executable; under `cargo test` the test binary runs from a nested
    // build output directory, so walk up the ancestors until the worker is found.
    let fallback_dir = current
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let worker = current
        .ancestors()
        .map(|ancestor| ancestor.join(worker_name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| fallback_dir.join(worker_name));
    if !worker.exists() {
        bail!("worker executable not found at {}", worker.display());
    }
    let envelope = ExecutionEnvelope {
        protocol_version: PROTOCOL_VERSION,
        task_id: task_id.into(),
        step_id: step_id.into(),
        transaction_id: transaction_id.into(),
        auth_nonce: Uuid::new_v4().to_string(),
        capability: capability.into(),
        capability_version: 1,
        arguments,
        permissions: vec!["process.spawn".into()],
        path_tokens: Vec::new(),
        environment: Vec::new(),
        secret_handles: Vec::new(),
        resource_profile: "standard".into(),
        deadline_unix_ms: chrono::Utc::now().timestamp_millis() + 45_000,
    };
    envelope.validate()?;
    let mut child = Command::new(worker)
        .env("AETH_WORKER_NONCE", &envelope.auth_nonce)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .context("worker stdin unavailable")?
        .write_all(&encode_frame(&WorkerRequest::Execute {
            envelope: Box::new(envelope),
        })?)
        .await?;
    let mut bytes = Vec::new();
    let mut stdout = child
        .stdout
        .take()
        .context("worker stdout unavailable")?
        .take((MAX_FRAME_BYTES + 5) as u64);
    tokio::select! {
        result = stdout.read_to_end(&mut bytes) => { result?; }
        _ = wait_for_cancellation(cancelled) => {
            let _ = child.kill().await;
            bail!("task cancellation requested while worker was running");
        }
    }
    if bytes.len() > MAX_FRAME_BYTES + 4 {
        bail!("worker response exceeded maximum frame size");
    }
    let response: WorkerResponse = decode_frame(&bytes)?;
    match response {
        WorkerResponse::Completed { output, .. } => {
            if capability != "development.test"
                && output.get("exit_code") != Some(&Value::Number(serde_json::Number::from(0)))
            {
                bail!("worker process exited unsuccessfully");
            }
            let mut result = crate::types::StepOutput::empty();
            result.values = output
                .as_object()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            if capability == "media.convert" {
                let output_path = original_arguments
                    .get("output")
                    .and_then(Value::as_str)
                    .context("media.convert output is missing")?;
                let output_path = std::path::PathBuf::from(output_path);
                if let Err(undo_error) =
                    transaction.register_undo(crate::transaction::FsUndoAction::RemoveFile {
                        path: output_path.clone(),
                    })
                {
                    let _ = std::fs::remove_file(&output_path);
                    return Err(undo_error);
                }
            }
            Ok(result)
        }
        WorkerResponse::Failed { error, .. } => bail!("worker failed: {error}"),
        _ => bail!("worker returned an unexpected response"),
    }
}

async fn execute_media_batch_worker(
    task_id: &str,
    step_id: &str,
    transaction_id: &str,
    arguments: &Value,
    transaction: &mut Transaction,
    cancelled: Arc<AtomicBool>,
) -> Result<crate::types::StepOutput> {
    let items = arguments
        .get("items")
        .and_then(Value::as_array)
        .context("media.convert_batch requires items")?;
    if items.is_empty() || items.len() > 100 {
        bail!("media batch requires 1 to 100 items");
    }
    let mut results = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if cancelled.load(Ordering::Acquire) {
            bail!("task cancellation requested");
        }
        let output = execute_process_worker(
            task_id,
            &format!("{step_id}[{index}]"),
            transaction_id,
            "media.convert",
            item,
            transaction,
            Arc::clone(&cancelled),
        )
        .await;
        match output {
            Ok(output) => results.push(json!({"index": index, "success": true, "output": output})),
            Err(error) => {
                results.push(json!({"index": index, "success": false, "error": error.to_string()}))
            }
        }
    }
    let mut step_output = crate::types::StepOutput::empty();
    step_output
        .values
        .insert("results".into(), Value::Array(results));
    Ok(step_output)
}

async fn wait_for_cancellation(cancelled: Arc<AtomicBool>) {
    while !cancelled.load(Ordering::Acquire) {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

fn resolve_executable(program: &str) -> Result<std::path::PathBuf> {
    let candidate = std::path::Path::new(program);
    if candidate.is_absolute() {
        let canonical = std::fs::canonicalize(candidate)
            .with_context(|| format!("executable does not exist: {program}"))?;
        if !canonical.is_file() {
            bail!("executable is not a regular file: {program}");
        }
        return Ok(canonical);
    }
    let path = std::env::var_os("PATH").context("PATH is unavailable for executable discovery")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(program);
        if candidate.is_file() {
            return Ok(std::fs::canonicalize(candidate)?);
        }
    }
    bail!("executable was not found on PATH: {program}")
}

fn hash_executable(path: &std::path::Path) -> Result<String> {
    let mut file = std::fs::File::open(path).with_context(|| {
        format!(
            "failed reading executable for provenance: {}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn verify_executable_provenance(
    step: &crate::workflow::WorkflowStep,
    expected: &str,
) -> Result<()> {
    let program = if matches!(
        step.capability.as_str(),
        "media.probe" | "media.convert" | "media.convert_batch"
    ) {
        if step.capability == "media.probe" {
            "ffprobe"
        } else {
            "ffmpeg"
        }
    } else {
        step.arguments
            .get("program")
            .and_then(Value::as_str)
            .context("process command requires a program")?
    };
    let executable = resolve_executable(program)?;
    let actual = hash_executable(&executable)?;
    if actual != expected {
        bail!(
            "executable provenance changed after planning: {}",
            executable.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{denies_offline, ensure_trusted_executable, hash_executable};
    use tempfile::tempdir;

    #[test]
    fn offline_mode_denies_network_and_process_permissions() {
        assert!(denies_offline(&["network.connect".into()]));
        assert!(denies_offline(&["network".into()]));
        assert!(denies_offline(&["process.spawn".into()]));
        assert!(!denies_offline(&["filesystem.read".into()]));
    }

    #[test]
    fn trusted_executable_roots_are_enforced() {
        let directory = tempdir().unwrap();
        let executable = directory.path().join("tool");
        std::fs::write(&executable, b"tool").unwrap();
        let outside = tempdir().unwrap();
        let outside_file = outside.path().join("tool");
        std::fs::write(&outside_file, b"tool").unwrap();
        let roots = vec![directory.path().display().to_string()];
        let executable = std::fs::canonicalize(executable).unwrap();
        let outside_file = std::fs::canonicalize(outside_file).unwrap();
        assert!(ensure_trusted_executable(&executable, &roots).is_ok());
        assert!(ensure_trusted_executable(&outside_file, &roots).is_err());
    }

    #[test]
    fn executable_hashing_is_deterministic() {
        let directory = tempdir().unwrap();
        let executable = directory.path().join("tool");
        std::fs::write(&executable, b"stable binary bytes").unwrap();
        let first = hash_executable(&executable).unwrap();
        let second = hash_executable(&executable).unwrap();
        assert_eq!(first, second);
        std::fs::write(&executable, b"replaced binary bytes").unwrap();
        assert_ne!(first, hash_executable(&executable).unwrap());
    }
}

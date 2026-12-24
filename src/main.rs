use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, shells};
use tracing_subscriber::EnvFilter;

use aether::{
    capabilities::builtin_registry,
    config::AppConfig,
    grammar::{parse as parse_intent, require_workflow},
    model::{LocalPlanner, SchemaOnlyPlanner},
    policy::Policy,
    storage::sqlite::SqliteStore,
    supervisor::Supervisor,
    workflow::Workflow,
};

#[derive(Debug, Parser)]
#[command(
    name = "aeth",
    version,
    about = "Local-first terminal orchestration runtime"
)]
struct Cli {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[arg(long, global = true)]
    json: bool,

    #[arg(long, global = true, conflicts_with = "json")]
    jsonl: bool,

    #[arg(long, global = true)]
    offline: bool,

    #[arg(long, global = true, help = "Suppress command payload output")]
    quiet: bool,

    #[arg(long, global = true, help = "Enable verbose diagnostic logging")]
    verbose: bool,

    #[arg(long, global = true, help = "Disable ANSI color in diagnostics")]
    no_color: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate shell completion scripts on stdout.
    Completion {
        #[arg(value_enum)]
        shell: CompletionShell,
    },
    Doctor {
        #[arg(long, help = "Exit non-zero when doctor reports any warning")]
        strict: bool,
    },
    /// Verify recoverable transaction journal hash chains without mutation.
    VerifyJournal,
    Capability {
        #[command(subcommand)]
        command: CapabilityCommand,
    },
    Plan {
        workflow: PathBuf,
        #[arg(long)]
        schema_only: bool,
        #[arg(long = "input", value_name = "NAME=JSON", action = clap::ArgAction::Append)]
        inputs: Vec<String>,
    },
    Ask {
        request: Vec<String>,
    },
    Do {
        request: Vec<String>,
        #[arg(long)]
        yes: bool,
    },
    Run {
        workflow: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        yes: bool,
        #[arg(long = "input", value_name = "NAME=JSON", action = clap::ArgAction::Append)]
        inputs: Vec<String>,
    },
    Explain {
        task_id: String,
    },
    ExportAudit {
        task_id: String,
    },
    Replay {
        task_id: String,
        #[arg(long, default_value_t = true)]
        dry_run: bool,
    },
    Undo {
        task_id: String,
    },
    Task {
        #[command(subcommand)]
        command: TaskCommand,
    },
    /// List task history (compatibility alias for `task list`).
    History {
        #[arg(long, value_parser = parse_history_limit)]
        limit: Option<usize>,
    },
    /// Validate a workflow without executing it.
    Workflow {
        #[command(subcommand)]
        command: WorkflowCommand,
    },
    /// Print the resolved local configuration.
    Config,
    /// Display the loaded policy without changing it.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Validate a plugin manifest without loading or executing it.
    Plugin {
        #[command(subcommand)]
        command: PluginCommand,
    },
    /// Inspect local model/planner availability without invoking inference.
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Run a read-only system inspection capability.
    Inspect {
        #[command(subcommand)]
        target: InspectTarget,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Debug, Subcommand)]
enum CapabilityCommand {
    List,
    Show { id: String },
}

#[derive(Debug, Subcommand)]
enum TaskCommand {
    Show {
        task_id: String,
    },
    Checkpoints {
        task_id: String,
    },
    Audit {
        task_id: String,
    },
    ExportAudit {
        task_id: String,
    },
    Explain {
        task_id: String,
    },
    Replay {
        task_id: String,
        #[arg(long, default_value_t = true)]
        dry_run: bool,
    },
    Recoveries,
    Redo {
        task_id: String,
        #[arg(long)]
        yes: bool,
    },
    Retry {
        task_id: String,
        #[arg(long)]
        yes: bool,
    },
    List {
        #[arg(long, value_parser = parse_history_limit)]
        limit: Option<usize>,
    },
    Undo {
        task_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum WorkflowCommand {
    Validate { workflow: PathBuf },
}

#[derive(Debug, Subcommand)]
enum InspectTarget {
    Processes,
    Ports,
    Resources {
        #[arg(long)]
        pid: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    Show,
    Validate { policy: Option<PathBuf> },
}

#[derive(Debug, Subcommand)]
enum PluginCommand {
    Validate { manifest: PathBuf },
}

fn parse_history_limit(value: &str) -> Result<usize, String> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| "history limit must be a positive integer".to_string())?;
    if (1..=10_000).contains(&limit) {
        Ok(limit)
    } else {
        Err("history limit must be between 1 and 10000".into())
    }
}

#[derive(Debug, Subcommand)]
enum ModelCommand {
    Status,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(if cli.verbose {
            EnvFilter::new("debug")
        } else {
            EnvFilter::from_default_env()
        })
        .with_ansi(!cli.no_color)
        .with_target(false)
        .init();

    QUIET.store(cli.quiet, Ordering::Release);
    let config = AppConfig::load(cli.data_dir)?;
    let store = SqliteStore::open(&config.database_path)?;
    let policy = Policy::load_or_default(&config.policy_path)?;
    let registry = builtin_registry();
    let supervisor =
        Supervisor::new_with_offline(config.clone(), policy, registry, store, cli.offline);

    match cli.command {
        Command::Completion { shell } => {
            let mut command = Cli::command();
            match shell {
                CompletionShell::Bash => {
                    generate(shells::Bash, &mut command, "aeth", &mut std::io::stdout())
                }
                CompletionShell::Zsh => {
                    generate(shells::Zsh, &mut command, "aeth", &mut std::io::stdout())
                }
                CompletionShell::Fish => {
                    generate(shells::Fish, &mut command, "aeth", &mut std::io::stdout())
                }
                CompletionShell::Powershell => generate(
                    shells::PowerShell,
                    &mut command,
                    "aeth",
                    &mut std::io::stdout(),
                ),
            }
        }
        Command::Doctor { strict } => {
            let report = supervisor.doctor().await?;
            if strict && !report.warnings.is_empty() {
                print_value(&report, cli.json, cli.jsonl)?;
                anyhow::bail!("doctor found {} warning(s)", report.warnings.len());
            }
            print_value(&report, cli.json, cli.jsonl)?;
        }
        Command::VerifyJournal => {
            print_value(&supervisor.verify_journals()?, cli.json, cli.jsonl)?;
        }
        Command::Capability { command } => match command {
            CapabilityCommand::List => {
                print_value(&supervisor.capabilities(), cli.json, cli.jsonl)?;
            }
            CapabilityCommand::Show { id } => {
                print_value(&supervisor.capability(&id)?, cli.json, cli.jsonl)?;
            }
        },
        Command::Plan {
            workflow,
            schema_only,
            inputs,
        } => {
            if schema_only {
                let request = std::fs::read_to_string(&workflow)?;
                let normalized = SchemaOnlyPlanner
                    .plan(&request, &serde_json::json!({"type": "object"}))
                    .await?;
                let workflow = serde_json::from_value::<Workflow>(normalized)?
                    .with_inputs(&parse_inputs(&inputs)?)?;
                workflow.validate()?;
                print_value(&serde_json::to_value(workflow)?, cli.json, cli.jsonl)?;
            } else {
                let workflow = Workflow::load(&workflow)?.with_inputs(&parse_inputs(&inputs)?)?;
                let plan = supervisor.plan(workflow).await?;
                print_value(&plan, cli.json, cli.jsonl)?;
            }
        }
        Command::Ask { request } => {
            print_value(&parse_intent(&request.join(" "))?, cli.json, cli.jsonl)?;
        }
        Command::Do { request, yes } => {
            let workflow = require_workflow(parse_intent(&request.join(" "))?)?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let result = supervisor
                .run_with_cancel(workflow, false, yes, cancelled)
                .await?;
            print_value(&result, cli.json, cli.jsonl)?;
        }
        Command::Run {
            workflow,
            dry_run,
            yes,
            inputs,
        } => {
            let workflow = Workflow::load(&workflow)?.with_inputs(&parse_inputs(&inputs)?)?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let signal_cancelled = Arc::clone(&cancelled);
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    signal_cancelled.store(true, Ordering::Release);
                }
            });
            let result = supervisor
                .run_with_cancel(workflow, dry_run, yes, cancelled)
                .await?;
            print_value(&result, cli.json, cli.jsonl)?;
        }
        Command::Explain { task_id } => {
            print_value(&supervisor.explain(&task_id)?, cli.json, cli.jsonl)?;
        }
        Command::ExportAudit { task_id } => {
            print_value(&supervisor.audit(&task_id)?, cli.json, cli.jsonl)?;
        }
        Command::Replay { task_id, dry_run } => {
            if !dry_run {
                anyhow::bail!("replay is read-only; --dry-run must be enabled");
            }
            print_value(
                &supervisor.replay_plan(&task_id).await?,
                cli.json,
                cli.jsonl,
            )?;
        }
        Command::Undo { task_id } => {
            supervisor.undo(&task_id)?;
            print_value(
                &serde_json::json!({"task_id": task_id, "undone": true}),
                cli.json,
                cli.jsonl,
            )?;
        }
        Command::Task { command } => match command {
            TaskCommand::Show { task_id } => {
                let task = supervisor
                    .task(&task_id)?
                    .ok_or_else(|| anyhow::anyhow!("unknown task: {task_id}"))?;
                print_value(&task, cli.json, cli.jsonl)?;
            }
            TaskCommand::Checkpoints { task_id } => {
                print_value(&supervisor.checkpoints(&task_id)?, cli.json, cli.jsonl)?;
            }
            TaskCommand::Audit { task_id } => {
                print_value(&supervisor.audit(&task_id)?, cli.json, cli.jsonl)?;
            }
            TaskCommand::ExportAudit { task_id } => {
                print_value(&supervisor.audit(&task_id)?, cli.json, cli.jsonl)?;
            }
            TaskCommand::Explain { task_id } => {
                print_value(&supervisor.explain(&task_id)?, cli.json, cli.jsonl)?;
            }
            TaskCommand::Replay { task_id, dry_run } => {
                if !dry_run {
                    anyhow::bail!("replay is read-only; --dry-run must be enabled");
                }
                print_value(
                    &supervisor.replay_plan(&task_id).await?,
                    cli.json,
                    cli.jsonl,
                )?;
            }
            TaskCommand::Recoveries => {
                print_value(&supervisor.recoveries()?, cli.json, cli.jsonl)?;
            }
            TaskCommand::Redo { task_id, yes } => {
                print_value(&supervisor.redo(&task_id, yes).await?, cli.json, cli.jsonl)?;
            }
            TaskCommand::Retry { task_id, yes } => {
                print_value(&supervisor.retry(&task_id, yes).await?, cli.json, cli.jsonl)?;
            }
            TaskCommand::List { limit } => {
                let tasks = match limit {
                    Some(limit) => supervisor.tasks_limited(limit)?,
                    None => supervisor.tasks()?,
                };
                print_value(&tasks, cli.json, cli.jsonl)?;
            }
            TaskCommand::Undo { task_id } => {
                supervisor.undo(&task_id)?;
                print_value(
                    &serde_json::json!({"task_id": task_id, "undone": true}),
                    cli.json,
                    cli.jsonl,
                )?;
            }
        },
        Command::History { limit } => {
            let tasks = match limit {
                Some(limit) => supervisor.tasks_limited(limit)?,
                None => supervisor.tasks()?,
            };
            print_value(&tasks, cli.json, cli.jsonl)?;
        }
        Command::Workflow { command } => match command {
            WorkflowCommand::Validate { workflow } => {
                let workflow = Workflow::load(&workflow)?;
                workflow.validate()?;
                print_value(
                    &serde_json::json!({
                        "valid": true,
                        "workflow": workflow.name,
                        "steps": workflow.steps.len()
                    }),
                    cli.json,
                    cli.jsonl,
                )?;
            }
        },
        Command::Config => {
            print_value(&config, cli.json, cli.jsonl)?;
        }
        Command::Policy { command } => match command {
            PolicyCommand::Show => {
                print_value(&supervisor.policy(), cli.json, cli.jsonl)?;
            }
            PolicyCommand::Validate { policy } => {
                let path = policy.unwrap_or(config.policy_path.clone());
                let validated = Policy::validate_file(&path)?;
                print_value(
                    &serde_json::json!({
                        "valid": true,
                        "path": path,
                        "permissions": validated.permissions.len(),
                        "trusted_paths": validated.trusted_paths.len(),
                        "allowed_paths": validated.allowed_paths.len(),
                        "denied_paths": validated.denied_paths.len(),
                    }),
                    cli.json,
                    cli.jsonl,
                )?;
            }
        },
        Command::Plugin { command } => match command {
            PluginCommand::Validate { manifest } => {
                let parsed = aether::plugin::validate_file(&manifest)?;
                print_value(
                    &serde_json::json!({"valid": true, "id": parsed.id, "version": parsed.version}),
                    cli.json,
                    cli.jsonl,
                )?;
            }
        },
        Command::Model { command } => match command {
            ModelCommand::Status => {
                print_value(
                    &serde_json::json!({
                        "inference_enabled": false,
                        "schema_only_planner": true,
                        "offline_safe": true,
                        "message": "local model inference is not configured; use --schema-only for deterministic workflow validation"
                    }),
                    cli.json,
                    cli.jsonl,
                )?;
            }
        },
        Command::Inspect { target } => {
            let (name, capability, arguments) = match target {
                InspectTarget::Processes => {
                    ("inspect-processes", "process.list", serde_json::json!({}))
                }
                InspectTarget::Ports => ("inspect-ports", "process.ports", serde_json::json!({})),
                InspectTarget::Resources { pid } => (
                    "inspect-resources",
                    "process.resources",
                    serde_json::json!({"pid": pid}),
                ),
            };
            let workflow = Workflow {
                schema_version: 1,
                name: name.into(),
                description: "Read-only system inspection".into(),
                steps: vec![aether::workflow::WorkflowStep {
                    id: "inspect".into(),
                    capability: capability.into(),
                    depends_on: vec![],
                    arguments,
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    timeout_seconds: 30,
                    condition: None,
                }],
            };
            let cancelled = Arc::new(AtomicBool::new(false));
            let result = supervisor
                .run_with_cancel(workflow, false, true, cancelled)
                .await?;
            print_value(&result, cli.json, cli.jsonl)?;
        }
    }

    Ok(())
}

fn parse_inputs(values: &[String]) -> Result<BTreeMap<String, serde_json::Value>> {
    let mut inputs = BTreeMap::new();
    for value in values {
        let (name, raw) = value
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("input must use NAME=JSON syntax"))?;
        if name.trim().is_empty() {
            anyhow::bail!("input name cannot be empty");
        }
        if name.len() > 128 {
            anyhow::bail!("input name exceeds 128 bytes");
        }
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            anyhow::bail!("input name must contain only letters, digits, or underscore");
        }
        let parsed: serde_json::Value = serde_json::from_str(raw)
            .map_err(|error| anyhow::anyhow!("invalid JSON for input {name}: {error}"))?;
        if inputs.insert(name.to_owned(), parsed).is_some() {
            anyhow::bail!("duplicate workflow input: {name}");
        }
    }
    Ok(inputs)
}

fn print_value<T: serde::Serialize + std::fmt::Debug>(
    value: &T,
    json: bool,
    jsonl: bool,
) -> Result<()> {
    if QUIET.load(Ordering::Acquire) {
        return Ok(());
    }
    if json || jsonl {
        let value = serde_json::to_value(value)?;
        if jsonl {
            if let serde_json::Value::Array(values) = value {
                for item in values {
                    println!("{}", serde_json::to_string(&item)?);
                }
            } else {
                println!("{}", serde_json::to_string(&value)?);
            }
        } else {
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
    } else {
        println!("{value:#?}");
    }
    Ok(())
}

static QUIET: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
mod tests {
    use super::{parse_history_limit, parse_inputs};

    #[test]
    fn input_parser_rejects_malformed_and_duplicate_values() {
        assert!(parse_inputs(&["missing-separator".into()]).is_err());
        assert!(parse_inputs(&["value=not-json".into()]).is_err());
        assert!(parse_inputs(&["value=1".into(), "value=2".into()]).is_err());
    }

    #[test]
    fn input_parser_accepts_typed_json() {
        let values = parse_inputs(&["path=\"/tmp/file\"".into(), "count=3".into()]).unwrap();
        assert_eq!(values["path"], serde_json::json!("/tmp/file"));
        assert_eq!(values["count"], serde_json::json!(3));
    }

    #[test]
    fn history_limit_parser_is_bounded() {
        assert_eq!(parse_history_limit("1").unwrap(), 1);
        assert_eq!(parse_history_limit("10000").unwrap(), 10000);
        assert!(parse_history_limit("0").is_err());
        assert!(parse_history_limit("10001").is_err());
        assert!(parse_history_limit("not-a-number").is_err());
    }
}

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use aether::{
    capabilities::builtin_registry,
    config::AppConfig,
    policy::Policy,
    storage::sqlite::SqliteStore,
    supervisor::Supervisor,
    workflow::{Workflow, WorkflowStep},
};
use tempfile::tempdir;

fn supervisor(root: PathBuf) -> Supervisor {
    supervisor_with_policy(root, Policy::default())
}

fn supervisor_with_policy(root: PathBuf, policy: Policy) -> Supervisor {
    let config = AppConfig {
        database_path: root.join("aether.db"),
        policy_path: root.join("policy.toml"),
        quarantine_dir: root.join("quarantine"),
        staging_dir: root.join("staging"),
        data_dir: root.clone(),
    };
    std::fs::create_dir_all(&config.quarantine_dir).unwrap();
    std::fs::create_dir_all(&config.staging_dir).unwrap();
    let store = SqliteStore::open(&config.database_path).unwrap();
    Supervisor::new(config, policy, builtin_registry(), store)
}

fn step(id: &str, capability: &str, arguments: serde_json::Value) -> WorkflowStep {
    WorkflowStep {
        id: id.into(),
        capability: capability.into(),
        depends_on: vec![],
        arguments,
        idempotent: false,
        max_attempts: 1,
        retry_backoff_ms: 0,
        condition: None,
        timeout_seconds: 300,
    }
}

#[tokio::test]
async fn copy_is_verified_and_failed_workflow_rolls_back_prior_copy() {
    let root = tempdir().unwrap();
    let source = root.path().join("source.txt");
    let copied = root.path().join("copied.txt");
    std::fs::write(&source, "aether data").unwrap();
    let app = supervisor(root.path().to_owned());

    let successful = Workflow {
        schema_version: 1,
        name: "copy".into(),
        description: String::new(),
        steps: vec![step(
            "copy",
            "filesystem.copy",
            serde_json::json!({"source": source, "destination": copied}),
        )],
    };
    let committed = app.run(successful, false, true).await.unwrap();
    assert_eq!(std::fs::read_to_string(&copied).unwrap(), "aether data");
    let audit = app.audit(&committed.task_id).unwrap();
    assert!(audit.iter().any(|event| event.event == "step_started"));
    assert!(audit
        .iter()
        .any(|event| event.event == "step_attempt_started"));
    assert!(audit.iter().any(|event| event.event == "step_verified"));
    assert_eq!(
        app.explain(&committed.task_id).unwrap()["workflow"]["name"],
        "copy"
    );
    let replay = app.replay_plan(&committed.task_id).await.unwrap();
    assert_eq!(replay.workflow.name, "copy");
    assert_eq!(replay.previews.len(), 1);
    assert!(copied.exists(), "replay planning must not mutate outputs");
    app.undo(&committed.task_id).unwrap();
    assert!(!copied.exists());
    let redone = app.redo(&committed.task_id, true).await.unwrap();
    assert_eq!(redone.status, aether::types::TaskStatus::Committed);
    assert_eq!(std::fs::read_to_string(&copied).unwrap(), "aether data");

    let rollback_destination = root.path().join("rolled-back.txt");
    let failed = Workflow {
        schema_version: 1,
        name: "copy-then-fail".into(),
        description: String::new(),
        steps: vec![
            step(
                "copy",
                "filesystem.copy",
                serde_json::json!({"source": source, "destination": rollback_destination}),
            ),
            step(
                "fail",
                "filesystem.copy",
                serde_json::json!({"source": root.path().join("missing.txt"), "destination": root.path().join("never.txt")}),
            ),
        ],
    };
    assert!(app.run(failed, false, true).await.is_err());
    assert!(!rollback_destination.exists());
}

#[tokio::test]
async fn copy_batch_verifies_each_output_and_undoes_transactionally() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.txt");
    let second = root.path().join("second.txt");
    let first_out = root.path().join("first.out");
    let second_out = root.path().join("second.out");
    std::fs::write(&first, "one").unwrap();
    std::fs::write(&second, "two").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "copy-batch".into(),
                description: String::new(),
                steps: vec![step(
                    "batch",
                    "filesystem.copy_batch",
                    serde_json::json!({"items":[
                        {"source": first, "destination": first_out},
                        {"source": second, "destination": second_out}
                    ]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&first_out).unwrap(), "one");
    assert_eq!(std::fs::read_to_string(&second_out).unwrap(), "two");
    app.undo(&result.task_id).unwrap();
    assert!(!first_out.exists());
    assert!(!second_out.exists());
}

#[tokio::test]
async fn move_batch_verifies_each_output_and_undoes_transactionally() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.txt");
    let second = root.path().join("second.txt");
    let first_out = root.path().join("first.out");
    let second_out = root.path().join("second.out");
    std::fs::write(&first, "one").unwrap();
    std::fs::write(&second, "two").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "move-batch".into(),
                description: String::new(),
                steps: vec![step(
                    "batch",
                    "filesystem.move_batch",
                    serde_json::json!({"items":[
                        {"source": first, "destination": first_out},
                        {"source": second, "destination": second_out}
                    ]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!first.exists());
    assert!(!second.exists());
    app.undo(&result.task_id).unwrap();
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "one");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "two");
}

#[tokio::test]
async fn delete_batch_quarantines_each_file_and_undoes_transactionally() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.txt");
    let second = root.path().join("second.txt");
    std::fs::write(&first, "one").unwrap();
    std::fs::write(&second, "two").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "delete-batch".into(),
                description: String::new(),
                steps: vec![step(
                    "batch",
                    "filesystem.delete_batch",
                    serde_json::json!({"items":[{"path":first},{"path":second}]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!first.exists());
    assert!(!second.exists());
    app.undo(&result.task_id).unwrap();
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "one");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "two");
}

#[tokio::test]
async fn restore_batch_restores_multiple_quarantine_entries() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.txt");
    let second = root.path().join("second.txt");
    std::fs::write(&first, "one").unwrap();
    std::fs::write(&second, "two").unwrap();
    let app = supervisor(root.path().to_owned());
    let deleted = app
        .run(
            Workflow {
                schema_version: 1,
                name: "delete-for-restore".into(),
                description: String::new(),
                steps: vec![step(
                    "batch",
                    "filesystem.delete_batch",
                    serde_json::json!({"items":[{"path":first},{"path":second}]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let entries = deleted.outputs["batch"]["values"]["results"]
        .as_array()
        .unwrap();
    let first_id = entries[0]["values"]["quarantine_id"].as_str().unwrap();
    let second_id = entries[1]["values"]["quarantine_id"].as_str().unwrap();
    let restored = app
        .run(
            Workflow {
                schema_version: 1,
                name: "restore-batch".into(),
                description: String::new(),
                steps: vec![step(
                    "restore",
                    "filesystem.restore_batch",
                    serde_json::json!({"items":[
                        {"quarantine_id":first_id,"destination":first},
                        {"quarantine_id":second_id,"destination":second}
                    ]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "one");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "two");
    app.undo(&restored.task_id).unwrap();
    assert!(!first.exists());
    assert!(!second.exists());
}

#[tokio::test]
async fn batch_capabilities_reject_duplicate_targets_before_mutation() {
    let root = tempdir().unwrap();
    let source = root.path().join("source.txt");
    let other = root.path().join("other.txt");
    let destination = root.path().join("destination.txt");
    let aliased_destination = root
        .path()
        .join("nested")
        .join("..")
        .join("destination.txt");
    std::fs::write(&source, "one").unwrap();
    std::fs::write(&other, "two").unwrap();
    let app = supervisor(root.path().to_owned());
    let workflow = Workflow {
        schema_version: 1,
        name: "duplicate-batch".into(),
        description: String::new(),
        steps: vec![step(
            "batch",
            "filesystem.copy_batch",
            serde_json::json!({"items":[
                {"source": source, "destination": destination},
                {"source": other, "destination": aliased_destination}
            ]}),
        )],
    };
    assert!(app.plan(workflow).await.is_err());
    assert!(!destination.exists());
}

#[tokio::test]
async fn create_directory_batch_creates_and_undoes_all_directories() {
    let root = tempdir().unwrap();
    let first = root.path().join("one");
    let second = root.path().join("two");
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "mkdir-batch".into(),
                description: String::new(),
                steps: vec![step(
                    "batch",
                    "filesystem.create_directory_batch",
                    serde_json::json!({"items":[{"directory":first},{"directory":second}]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(first.is_dir());
    assert!(second.is_dir());
    app.undo(&result.task_id).unwrap();
    assert!(!first.exists());
    assert!(!second.exists());
}

#[tokio::test]
async fn verify_capability_checks_expected_sha256() {
    let root = tempdir().unwrap();
    let path = root.path().join("verified.txt");
    std::fs::write(&path, "aether data").unwrap();
    let app = supervisor(root.path().to_owned());
    let workflow = Workflow {
        schema_version: 1,
        name: "verify".into(),
        description: String::new(),
        steps: vec![step(
            "verify",
            "filesystem.verify",
            serde_json::json!({
                "path": path,
                "expected_sha256": "22d5ecfc35bd331580334b18c12635b956fecb96fa8c82576b912253ab5e67a2"
            }),
        )],
    };
    let result = app.run(workflow, false, true).await.unwrap();
    assert_eq!(result.outputs["verify"]["values"]["verified"], true);
    std::fs::write(&path, "tampered").unwrap();
    let failed = app
        .run(
            Workflow {
                schema_version: 1,
                name: "verify-failed".into(),
                description: String::new(),
                steps: vec![step(
                    "verify",
                    "filesystem.verify",
                    serde_json::json!({
                        "path": path,
                        "expected_sha256": "22d5ecfc35bd331580334b18c12635b956fecb96fa8c82576b912253ab5e67a2"
                    }),
                )],
            },
            false,
            true,
        )
        .await;
    assert!(failed.is_err());
}

#[tokio::test]
async fn verify_batch_reports_each_file_without_aborting_on_mismatch() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.txt");
    let second = root.path().join("second.txt");
    std::fs::write(&first, "one").unwrap();
    std::fs::write(&second, "two").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "verify-batch".into(),
                description: String::new(),
                steps: vec![step(
                    "verify",
                    "filesystem.verify_batch",
                    serde_json::json!({"items": [
                        {"path": first, "expected_sha256": "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed"},
                        {"path": second, "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
                    ]}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let results = result.outputs["verify"]["values"]["results"]
        .as_array()
        .unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["verified"], true);
    assert_eq!(results[1]["verified"], false);
}

#[tokio::test]
async fn compare_directories_reports_relative_hash_differences() {
    let root = tempdir().unwrap();
    let left = root.path().join("left");
    let right = root.path().join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("same.txt"), "same").unwrap();
    std::fs::write(right.join("same.txt"), "same").unwrap();
    std::fs::write(left.join("changed.txt"), "left").unwrap();
    std::fs::write(right.join("changed.txt"), "right").unwrap();
    std::fs::write(left.join("only-left.txt"), "left").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "compare".into(),
                description: String::new(),
                steps: vec![step(
                    "compare",
                    "filesystem.compare_directories",
                    serde_json::json!({"left": left, "right": right}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["compare"]["values"]["equal"], false);
    assert_eq!(
        result.outputs["compare"]["values"]["differences"],
        serde_json::json!(["changed.txt", "only-left.txt"])
    );
}

#[tokio::test]
async fn archive_creation_rejects_oversized_source_before_writing() {
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    let archive = root.path().join("oversized.tar");
    std::fs::create_dir_all(&source).unwrap();
    let oversized = source.join("sparse.bin");
    let file = std::fs::File::create(&oversized).unwrap();
    file.set_len((1_u64 << 30) + 1).unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "oversized-archive".into(),
                description: String::new(),
                steps: vec![step(
                    "archive",
                    "filesystem.archive",
                    serde_json::json!({"source": source, "archive": archive}),
                )],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
    assert!(!archive.exists());
}

#[tokio::test]
async fn move_quarantine_and_restore_preserve_file_content() {
    let root = tempdir().unwrap();
    let source = root.path().join("source.txt");
    let moved = root.path().join("moved.txt");
    let restored = root.path().join("restored.txt");
    std::fs::write(&source, "preserve me").unwrap();
    let app = supervisor(root.path().to_owned());

    app.run(
        Workflow {
            schema_version: 1,
            name: "move".into(),
            description: String::new(),
            steps: vec![step(
                "move",
                "filesystem.move",
                serde_json::json!({"source": source, "destination": moved}),
            )],
        },
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&moved).unwrap(), "preserve me");

    let quarantined = app
        .run(
            Workflow {
                schema_version: 1,
                name: "quarantine".into(),
                description: String::new(),
                steps: vec![step(
                    "quarantine",
                    "filesystem.quarantine",
                    serde_json::json!({"path": moved}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let quarantine_id = quarantined.outputs["quarantine"]["values"]["quarantine_id"]
        .as_str()
        .unwrap();
    assert!(!moved.exists());
    let metadata = root
        .path()
        .join("quarantine")
        .join(format!("{quarantine_id}.json"));
    assert!(metadata.exists());

    app.run(
        Workflow {
            schema_version: 1,
            name: "restore".into(),
            description: String::new(),
            steps: vec![step(
                "restore",
                "filesystem.restore",
                serde_json::json!({"quarantine_id": quarantine_id, "destination": restored}),
            )],
        },
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&restored).unwrap(), "preserve me");
    assert!(!metadata.exists());
}

#[tokio::test]
async fn pre_cancelled_workflow_rolls_back_and_records_cancelled_status() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let cancelled = Arc::new(AtomicBool::new(true));
    let result = app
        .run_with_cancel(
            Workflow {
                schema_version: 1,
                name: "cancelled".into(),
                description: String::new(),
                steps: vec![step(
                    "scan",
                    "filesystem.scan",
                    serde_json::json!({"directory": root.path()}),
                )],
            },
            false,
            true,
            cancelled.clone(),
        )
        .await;
    assert!(result.is_err());
    assert!(cancelled.load(Ordering::Acquire));
    let tasks = app.tasks().unwrap();
    assert_eq!(tasks[0].status, aether::types::TaskStatus::Cancelled);
}

#[tokio::test]
async fn create_directory_is_transactional_and_undoable() {
    let root = tempdir().unwrap();
    let directory = root.path().join("created");
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "mkdir".into(),
                description: String::new(),
                steps: vec![step(
                    "mkdir",
                    "filesystem.create_directory",
                    serde_json::json!({"directory": directory}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(directory.is_dir());
    app.undo(&result.task_id).unwrap();
    assert!(!directory.exists());
}

#[tokio::test]
async fn hash_capability_returns_verified_sha256() {
    let root = tempdir().unwrap();
    let file = root.path().join("hash.txt");
    std::fs::write(&file, "aether data").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "hash".into(),
                description: String::new(),
                steps: vec![step(
                    "hash",
                    "filesystem.hash",
                    serde_json::json!({"path": file}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        result.outputs["hash"]["values"]["sha256"],
        "22d5ecfc35bd331580334b18c12635b956fecb96fa8c82576b912253ab5e67a2"
    );
}

#[tokio::test]
async fn metadata_capability_reports_file_shape_and_size() {
    let root = tempdir().unwrap();
    let file = root.path().join("meta.txt");
    std::fs::write(&file, "12345").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "metadata".into(),
                description: String::new(),
                steps: vec![step(
                    "metadata",
                    "filesystem.metadata",
                    serde_json::json!({"path": file}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["metadata"]["values"]["size_bytes"], 5);
    assert_eq!(result.outputs["metadata"]["values"]["is_file"], true);
    assert_eq!(result.outputs["metadata"]["values"]["is_directory"], false);
}

#[tokio::test]
async fn process_list_capability_uses_native_backend() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "process-list".into(),
                description: String::new(),
                steps: vec![step("processes", "process.list", serde_json::json!({}))],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!result.outputs["processes"]["values"]["processes"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn process_resource_capability_reports_current_processes() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "process-resources".into(),
                description: String::new(),
                steps: vec![step(
                    "resources",
                    "process.resources",
                    serde_json::json!({}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!result.outputs["resources"]["values"]["resources"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn workflow_step_timeout_rolls_back_and_fails() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "timeout".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "sleep".into(),
                    capability: "process.run".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "sleep", "args": ["2"], "timeout_seconds": 5}),
                    idempotent: false,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 1,
                }],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
    let store = SqliteStore::open(&root.path().join("aether.db")).unwrap();
    let task = store
        .tasks()
        .unwrap()
        .into_iter()
        .find(|task| task.workflow_name == "timeout")
        .unwrap();
    assert_eq!(task.status, aether::types::TaskStatus::Failed);
    let audit = store.audit_events(&task.task_id).unwrap();
    assert!(audit.iter().any(|event| event.event == "step_failed"));
    assert!(audit.iter().any(|event| event.event == "rollback_started"));
    assert!(audit
        .iter()
        .any(|event| event.event == "rollback_completed"));
}

#[cfg(unix)]
#[tokio::test]
async fn process_arguments_reject_unbounded_timeout() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "invalid-process-timeout".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "echo".into(),
                    capability: "process.run".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "echo", "timeout_seconds": 0}),
                    idempotent: false,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn process_arguments_reject_oversized_vectors() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let arguments = (0..1025).map(|_| "x").collect::<Vec<_>>();
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "invalid-process-arguments".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "echo".into(),
                    capability: "process.run".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "echo", "args": arguments}),
                    idempotent: false,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn media_probe_returns_structured_ffprobe_metadata() {
    if std::process::Command::new("ffprobe")
        .arg("-version")
        .output()
        .is_err()
    {
        return;
    }
    let root = tempdir().unwrap();
    let media = root.path().join("sample.wav");
    let generated = std::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=8000:cl=mono",
            "-t",
            "0.1",
            media.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    if !generated.success() {
        return;
    }
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "probe".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "probe".into(),
                    capability: "media.probe".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"path": media}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(result.outputs["probe"]["values"]["probe"]["streams"].is_array());
}

#[cfg(unix)]
#[tokio::test]
async fn media_convert_verifies_ffmpeg_output() {
    if std::process::Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_err()
    {
        return;
    }
    let root = tempdir().unwrap();
    let input = root.path().join("input.wav");
    let output = root.path().join("output.mp3");
    let generated = std::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=8000:cl=mono",
            "-t",
            "0.1",
            input.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    if !generated.success() {
        return;
    }
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "convert".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "convert".into(),
                    capability: "media.convert".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"input": input, "output": output, "format": "mp3"}),
                    idempotent: false,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 60,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.status, aether::types::TaskStatus::Committed);
    assert!(output.is_file());
    app.undo(&result.task_id).unwrap();
    assert!(!output.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn media_convert_batch_reports_each_result_and_undoes_outputs() {
    if std::process::Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_err()
    {
        return;
    }
    let root = tempdir().unwrap();
    let input = root.path().join("batch-input.wav");
    let first = root.path().join("batch-first.mp3");
    let second = root.path().join("batch-second.mp3");
    if !std::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=8000:cl=mono",
            "-t",
            "0.1",
            input.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success()
    {
        return;
    }
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "batch-convert".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "batch".into(),
                    capability: "media.convert_batch".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"items": [
                        {"input": input, "output": first, "format": "mp3"},
                        {"input": root.path().join("missing.wav"), "output": second, "format": "mp3"}
                    ]}),
                    idempotent: false,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 60,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let results = result.outputs["batch"]["values"]["results"]
        .as_array()
        .unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["success"], true);
    assert_eq!(results[1]["success"], false);
    assert!(first.is_file());
    app.undo(&result.task_id).unwrap();
    assert!(!first.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn development_test_runs_through_worker_without_shell() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "development-test".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "version".into(),
                    capability: "development.test".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "git", "args": ["--version"]}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["version"]["values"]["exit_code"], 0);
}

#[cfg(unix)]
#[tokio::test]
async fn development_test_parses_structured_diagnostics() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "diagnostics".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "diagnostics".into(),
                    capability: "development.test".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "printf", "args": ["src/main.rs:12:4: error: broken"]}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        result.outputs["diagnostics"]["values"]["diagnostics"][0]["severity"],
        "error"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn development_test_preserves_diagnostics_on_failure() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "failed-diagnostics".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "diagnostics".into(),
                    capability: "development.test".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "bash", "args": ["-c", "printf 'src/lib.rs:8:2: error: broken\\n' >&2; exit 1"]}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["diagnostics"]["values"]["exit_code"], 1);
    assert_eq!(
        result.outputs["diagnostics"]["values"]["diagnostics"][0]["severity"],
        "error"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn command_working_directory_is_path_scoped() {
    let root = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let policy = Policy {
        allowed_paths: vec![root.path().display().to_string()],
        ..Policy::default()
    };
    let app = supervisor_with_policy(root.path().to_owned(), policy);
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "scoped-working-directory".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "version".into(),
                    capability: "development.test".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "git", "working_directory": outside.path()}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn idempotent_worker_failure_retries_and_audits_attempts() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "retry-worker".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "fail".into(),
                    capability: "process.run".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "false"}),
                    idempotent: true,
                    max_attempts: 2,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
    let store = SqliteStore::open(&root.path().join("aether.db")).unwrap();
    let task = store
        .tasks()
        .unwrap()
        .into_iter()
        .find(|task| task.workflow_name == "retry-worker")
        .unwrap();
    let audit = store.audit_events(&task.task_id).unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|event| event.event == "step_attempt_started")
            .count(),
        2
    );
    assert!(audit.iter().any(|event| event.event == "step_retry"));
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_terminates_running_worker_process() {
    let root = tempdir().unwrap();
    let app = supervisor(root.path().to_owned());
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancelled);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        signal.store(true, Ordering::Release);
    });
    let result = app
        .run_with_cancel(
            Workflow {
                schema_version: 1,
                name: "cancel-worker".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "sleep".into(),
                    capability: "process.run".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"program": "sleep", "args": ["10"], "timeout_seconds": 30}),
                    idempotent: false,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 30,
                }],
            },
            false,
            true,
            cancelled,
        )
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn find_capability_filters_name_and_size_deterministically() {
    let root = tempdir().unwrap();
    std::fs::write(root.path().join("keep.txt"), "12345").unwrap();
    std::fs::write(root.path().join("skip.log"), "12345").unwrap();
    std::fs::write(root.path().join("small.txt"), "1").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "find".into(),
                description: String::new(),
                steps: vec![step("find", "filesystem.find", serde_json::json!({"directory": root.path(), "name_contains": ".txt", "min_size_bytes": 5}))],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let files = result.outputs["find"]["values"]["files"]
        .as_array()
        .unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].as_str().unwrap().ends_with("keep.txt"));
}

#[tokio::test]
async fn allowed_path_policy_rejects_out_of_scope_preview_targets() {
    let root = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let policy = Policy {
        allowed_paths: vec![root.path().display().to_string()],
        ..Policy::default()
    };
    let app = supervisor_with_policy(root.path().to_owned(), policy);
    let workflow = Workflow {
        schema_version: 1,
        name: "scope".into(),
        description: String::new(),
        steps: vec![step(
            "metadata",
            "filesystem.metadata",
            serde_json::json!({"path": outside.path().join("file")}),
        )],
    };
    assert!(app.plan(workflow).await.is_err());
}

#[tokio::test]
async fn rename_capability_is_transactional_and_undoable() {
    let root = tempdir().unwrap();
    let source = root.path().join("before.txt");
    let destination = root.path().join("after.txt");
    std::fs::write(&source, "rename me").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "rename".into(),
                description: String::new(),
                steps: vec![step(
                    "rename",
                    "filesystem.rename",
                    serde_json::json!({"source": source, "destination": destination}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!source.exists());
    assert_eq!(std::fs::read_to_string(&destination).unwrap(), "rename me");
    app.undo(&result.task_id).unwrap();
    assert!(source.exists());
    assert!(!destination.exists());
    assert_eq!(
        app.task(&result.task_id).unwrap().unwrap().status,
        aether::types::TaskStatus::Undone
    );
}

#[tokio::test]
async fn delete_capability_quarantines_and_can_be_undone() {
    let root = tempdir().unwrap();
    let source = root.path().join("delete-me.txt");
    std::fs::write(&source, "recover me").unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "delete".into(),
                description: String::new(),
                steps: vec![step(
                    "delete",
                    "filesystem.delete",
                    serde_json::json!({"path": source}),
                )],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!source.exists());
    app.undo(&result.task_id).unwrap();
    assert_eq!(std::fs::read_to_string(&source).unwrap(), "recover me");
}

#[tokio::test]
async fn archive_and_extract_are_transactional_and_preserve_files() {
    let root = tempdir().unwrap();
    let source_dir = root.path().join("source");
    let destination = root.path().join("destination");
    let archive = root.path().join("bundle.tar");
    std::fs::create_dir_all(&source_dir).unwrap();
    std::fs::write(source_dir.join("hello.txt"), "archive me").unwrap();
    let app = supervisor(root.path().to_owned());
    app.run(
        Workflow {
            schema_version: 1,
            name: "archive".into(),
            description: String::new(),
            steps: vec![step(
                "archive",
                "filesystem.archive",
                serde_json::json!({"source": source_dir, "archive": archive}),
            )],
        },
        false,
        true,
    )
    .await
    .unwrap();
    app.run(
        Workflow {
            schema_version: 1,
            name: "extract".into(),
            description: String::new(),
            steps: vec![step(
                "extract",
                "filesystem.extract",
                serde_json::json!({"archive": archive, "destination": destination}),
            )],
        },
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(destination.join("hello.txt")).unwrap(),
        "archive me"
    );
}

#[tokio::test]
async fn extract_rejects_parent_traversal_entries() {
    let root = tempdir().unwrap();
    let archive = root.path().join("evil.tar");
    let destination = root.path().join("destination");
    let mut builder = tar::Builder::new(std::fs::File::create(&archive).unwrap());
    let mut header = tar::Header::new_gnu();
    header.set_path("safe.txt").unwrap();
    let bytes = header.as_mut_bytes();
    bytes[..100].fill(0);
    bytes[..14].copy_from_slice(b"../escaped.txt");
    bytes[148..156].fill(b' ');
    let checksum: u32 = bytes.iter().map(|byte| u32::from(*byte)).sum();
    let checksum_field = format!("{checksum:06o}\0 ");
    bytes[148..156].copy_from_slice(checksum_field.as_bytes());
    header.set_size(4);
    header.set_cksum();
    builder.append(&header, &b"evil"[..]).unwrap();
    builder.finish().unwrap();
    let app = supervisor(root.path().to_owned());
    let result = app
        .run(
            Workflow {
                schema_version: 1,
                name: "unsafe-extract".into(),
                description: String::new(),
                steps: vec![step(
                    "extract",
                    "filesystem.extract",
                    serde_json::json!({"archive": archive, "destination": destination}),
                )],
            },
            false,
            true,
        )
        .await;
    assert!(result.is_err());
    assert!(!root.path().join("escaped.txt").exists());
}

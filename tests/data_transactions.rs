use aether::{
    capabilities::builtin_registry,
    config::AppConfig,
    policy::Policy,
    storage::sqlite::SqliteStore,
    supervisor::Supervisor,
    workflow::{Workflow, WorkflowStep},
};
use tempfile::tempdir;

fn app(root: &std::path::Path) -> Supervisor {
    let config = AppConfig {
        database_path: root.join("aether.db"),
        policy_path: root.join("policy.toml"),
        quarantine_dir: root.join("quarantine"),
        staging_dir: root.join("staging"),
        data_dir: root.to_owned(),
    };
    std::fs::create_dir_all(&config.quarantine_dir).unwrap();
    std::fs::create_dir_all(&config.staging_dir).unwrap();
    Supervisor::new(
        config,
        Policy::default(),
        builtin_registry(),
        SqliteStore::open(&root.join("aether.db")).unwrap(),
    )
}

fn workflow(id: &str, capability: &str, arguments: serde_json::Value) -> Workflow {
    Workflow {
        schema_version: 1,
        name: id.into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: id.into(),
            capability: capability.into(),
            depends_on: vec![],
            arguments,
            idempotent: false,
            max_attempts: 1,
            retry_backoff_ms: 0,
            condition: None,
            timeout_seconds: 300,
        }],
    }
}

#[tokio::test]
async fn jsonl_write_and_stream_read_round_trip() {
    let root = tempdir().unwrap();
    let path = root.path().join("records.jsonl");
    let app = app(root.path());
    app.run(
        workflow(
            "write",
            "data.write_jsonl",
            serde_json::json!({"path": path, "records": [{"id": 1}, {"id": 2}]}),
        ),
        false,
        true,
    )
    .await
    .unwrap();
    let result = app
        .run(
            workflow("read", "data.read_jsonl", serde_json::json!({"path": path})),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        result.outputs["read"]["values"]["records"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn csv_combine_preserves_header_and_is_undoable() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.csv");
    let second = root.path().join("second.csv");
    let output = root.path().join("combined.csv");
    std::fs::write(&first, "id,name\n1,one\n").unwrap();
    std::fs::write(&second, "id,name\n2,two\n").unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "combine",
                "data.combine_csv",
                serde_json::json!({"inputs": [first, second], "output": output}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["combine"]["values"]["row_count"], 2);
    assert_eq!(
        std::fs::read_to_string(&output).unwrap(),
        "id,name\n1,one\n2,two\n"
    );
    app.undo(&result.task_id).unwrap();
    assert!(!output.exists());
}

#[tokio::test]
async fn csv_combine_rejects_mismatched_headers_before_output() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.csv");
    let second = root.path().join("second.csv");
    let output = root.path().join("combined.csv");
    std::fs::write(&first, "id,name\n1,one\n").unwrap();
    std::fs::write(&second, "id,title\n2,two\n").unwrap();
    let error = app(root.path())
        .run(
            workflow(
                "combine",
                "data.combine_csv",
                serde_json::json!({"inputs": [first, second], "output": output}),
            ),
            false,
            true,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("CSV headers differ"));
    assert!(!output.exists());
}

#[tokio::test]
async fn json_to_csv_sorts_union_headers_and_undoes_output() {
    let root = tempdir().unwrap();
    let input = root.path().join("records.json");
    let output = root.path().join("records.csv");
    std::fs::write(&input, r#"[{"name":"one","id":1},{"id":2,"extra":true}]"#).unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "convert",
                "data.json_to_csv",
                serde_json::json!({"input": input, "output": output}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        result.outputs["convert"]["values"]["headers"],
        serde_json::json!(["extra", "id", "name"])
    );
    assert_eq!(
        std::fs::read_to_string(&output).unwrap(),
        "extra,id,name\n,1,one\ntrue,2,\n"
    );
    app.undo(&result.task_id).unwrap();
    assert!(!output.exists());
}

#[tokio::test]
async fn jsonl_reader_rejects_malformed_records() {
    let root = tempdir().unwrap();
    let path = root.path().join("bad.jsonl");
    std::fs::write(&path, "{\"ok\":true}\nnot-json\n").unwrap();
    let app = app(root.path());
    assert!(app
        .run(
            workflow("read", "data.read_jsonl", serde_json::json!({"path": path})),
            false,
            true
        )
        .await
        .is_err());
}

#[tokio::test]
async fn jsonl_reader_rejects_oversized_unterminated_record() {
    let root = tempdir().unwrap();
    let path = root.path().join("huge.jsonl");
    let mut bytes = vec![b'a'; 8 * 1024 * 1024 + 2];
    bytes[0] = b'"';
    std::fs::write(&path, bytes).unwrap();
    let app = app(root.path());
    assert!(app
        .run(
            workflow("read", "data.read_jsonl", serde_json::json!({"path": path})),
            false,
            true
        )
        .await
        .is_err());
}

#[tokio::test]
async fn jsonl_reader_rejects_unbounded_record_count() {
    let root = tempdir().unwrap();
    let path = root.path().join("too-many.jsonl");
    let contents = std::iter::repeat_n("{}\n", 100_001).collect::<String>();
    std::fs::write(&path, contents).unwrap();
    let error = app(root.path())
        .run(
            workflow("read", "data.read_jsonl", serde_json::json!({"path": path})),
            false,
            true,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("exceeds 100000 records"));
}

#[tokio::test]
async fn oversized_step_output_fails_before_checkpointing() {
    let root = tempdir().unwrap();
    let path = root.path().join("large.jsonl");
    let record = serde_json::json!({"payload": "x".repeat(100)});
    let contents = std::iter::repeat_with(|| format!("{}\n", record))
        .take(12_000)
        .collect::<String>();
    std::fs::write(&path, contents).unwrap();
    let error = app(root.path())
        .run(
            workflow("read", "data.read_jsonl", serde_json::json!({"path": path})),
            false,
            true,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("output exceeds 1048576 bytes"));
}

#[tokio::test]
async fn bounded_reader_limits_fail_during_planning() {
    let root = tempdir().unwrap();
    let csv = root.path().join("records.csv");
    std::fs::write(&csv, "id\n1\n").unwrap();
    let error = app(root.path())
        .plan(workflow(
            "read",
            "data.read_csv",
            serde_json::json!({"path": csv, "max_rows": 100_001}),
        ))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("max_rows must be between"));
}

#[tokio::test]
async fn sqlite_read_is_bounded_and_rejects_mutation_sql() {
    let root = tempdir().unwrap();
    let database = root.path().join("sample.db");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE items (id INTEGER, name TEXT); INSERT INTO items VALUES (1, 'one'), (2, 'two');").unwrap();
    drop(connection);
    let app = app(root.path());
    let result = app.run(workflow("query", "data.sqlite_read", serde_json::json!({"database": database, "sql": "SELECT id, name FROM items ORDER BY id", "max_rows": 1})), false, true).await.unwrap();
    assert_eq!(result.outputs["query"]["values"]["row_count"], 1);
    assert_eq!(result.outputs["query"]["values"]["truncated"], true);
    let rejected = app.run(workflow("write", "data.sqlite_read", serde_json::json!({"database": root.path().join("sample.db"), "sql": "DELETE FROM items"})), false, true).await;
    assert!(rejected.is_err());
}

#[tokio::test]
async fn csv_round_trip_preserves_quoted_fields_and_headers() {
    let root = tempdir().unwrap();
    let path = root.path().join("records.csv");
    let app = app(root.path());
    app.run(workflow("write", "data.write_csv", serde_json::json!({"path": path, "headers": ["name", "note"], "rows": [["Ada", "comma, and quote \"ok\""], ["Lin", "line\nwrap"]]})), false, true).await.unwrap();
    let result = app
        .run(
            workflow(
                "read",
                "data.read_csv",
                serde_json::json!({"path": path, "max_rows": 10}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        result.outputs["read"]["values"]["headers"],
        serde_json::json!(["name", "note"])
    );
    assert_eq!(
        result.outputs["read"]["values"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        result.outputs["read"]["values"]["rows"][0]["note"],
        "comma, and quote \"ok\""
    );
}

#[tokio::test]
async fn record_transform_filters_sorts_and_deduplicates() {
    let root = tempdir().unwrap();
    let app = app(root.path());
    let result = app.run(workflow("transform", "data.transform_records", serde_json::json!({
        "records": [{"id": 2, "group": "a"}, {"id": 1, "group": "b"}, {"id": 2, "group": "a"}],
        "filter": {"field": "group", "equals": "a"}, "sort_by": "id", "deduplicate_by": "id"
    })), false, true).await.unwrap();
    let records = result.outputs["transform"]["values"]["records"]
        .as_array()
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], 2);
}

#[tokio::test]
async fn record_validation_reports_deterministic_type_errors() {
    let root = tempdir().unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "validate",
                "data.validate_records",
                serde_json::json!({
                    "records": [{"id": 1, "name": "ok"}, {"id": "bad"}],
                    "schema": {"id": "integer", "name": "string"}
                }),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["validate"]["values"]["valid"], false);
    assert_eq!(
        result.outputs["validate"]["values"]["errors"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[cfg(unix)]
#[tokio::test]
async fn git_status_reports_structured_worktree_changes() {
    let root = tempdir().unwrap();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(root.path())
        .status()
        .unwrap();
    std::fs::write(root.path().join("new.txt"), "untracked").unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "git",
                "development.git_status",
                serde_json::json!({"repository": root.path()}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!result.outputs["git"]["values"]["changes"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn repository_search_returns_stable_literal_matches() {
    let root = tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(".git")).unwrap();
    std::fs::write(root.path().join("a.txt"), "needle here\nneedle again\n").unwrap();
    let app = app(root.path());
    let result = app.run(workflow("search", "development.search", serde_json::json!({"repository": root.path(), "query": "needle", "max_results": 10})), false, true).await.unwrap();
    let matches = result.outputs["search"]["values"]["matches"]
        .as_array()
        .unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0]["line"], 1);
    assert_eq!(matches[1]["line"], 2);
}

#[tokio::test]
async fn command_discovery_finds_a_known_executable_without_running_it() {
    let root = tempdir().unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "which",
                "development.which",
                serde_json::json!({"command": "git"}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["which"]["values"]["found"], true);
}

#[tokio::test]
async fn structured_json_and_toml_readers_return_typed_values() {
    let root = tempdir().unwrap();
    let json_path = root.path().join("value.json");
    let toml_path = root.path().join("value.toml");
    std::fs::write(&json_path, r#"{"enabled":true,"count":2}"#).unwrap();
    std::fs::write(&toml_path, "enabled = true\ncount = 2\n").unwrap();
    let app = app(root.path());
    let json_result = app
        .run(
            workflow(
                "json",
                "data.read_json",
                serde_json::json!({"path": json_path}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    let toml_result = app
        .run(
            workflow(
                "toml",
                "data.read_toml",
                serde_json::json!({"path": toml_path}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(json_result.outputs["json"]["values"]["value"]["count"], 2);
    assert_eq!(
        toml_result.outputs["toml"]["values"]["value"]["enabled"],
        true
    );
}

#[tokio::test]
async fn structured_writers_round_trip_and_are_transactional() {
    let root = tempdir().unwrap();
    let json_path = root.path().join("out.json");
    let toml_path = root.path().join("out.toml");
    let app = app(root.path());
    app.run(
        workflow(
            "json-write",
            "data.write_json",
            serde_json::json!({"path": json_path, "value": {"name": "aether"}}),
        ),
        false,
        true,
    )
    .await
    .unwrap();
    app.run(
        workflow(
            "toml-write",
            "data.write_toml",
            serde_json::json!({"path": toml_path, "value": {"name": "aether"}}),
        ),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&json_path).unwrap()).unwrap()
            ["name"],
        "aether"
    );
    assert!(std::fs::read_to_string(&toml_path)
        .unwrap()
        .contains("name = \"aether\""));
}

#[tokio::test]
async fn yaml_reader_returns_typed_values() {
    let root = tempdir().unwrap();
    let path = root.path().join("value.yaml");
    std::fs::write(&path, "enabled: true\nitems:\n  - one\n  - two\n").unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow("yaml", "data.read_yaml", serde_json::json!({"path": path})),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["yaml"]["values"]["value"]["enabled"], true);
    assert_eq!(
        result.outputs["yaml"]["values"]["value"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn text_reader_returns_utf8_content() {
    let root = tempdir().unwrap();
    let path = root.path().join("notes.txt");
    std::fs::write(&path, "hello aether\n").unwrap();
    let app = app(root.path());
    let result = app
        .run(
            workflow("text", "data.read_text", serde_json::json!({"path": path})),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["text"]["values"]["text"], "hello aether\n");
}

#[tokio::test]
async fn text_writer_is_transactional_and_round_trips() {
    let root = tempdir().unwrap();
    let path = root.path().join("written.txt");
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "write-text",
                "data.write_text",
                serde_json::json!({"path": path, "value": "hello aether\n"}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello aether\n");
    app.undo(&result.task_id).unwrap();
    assert!(!path.exists());
}

#[tokio::test]
async fn text_writer_rejects_non_string_values_before_mutation() {
    let root = tempdir().unwrap();
    let path = root.path().join("invalid.txt");
    let app = app(root.path());
    let workflow = workflow(
        "invalid-text",
        "data.write_text",
        serde_json::json!({"path": path, "value": {"not": "text"}}),
    );
    assert!(app.plan(workflow).await.is_err());
    assert!(!path.exists());
}

#[tokio::test]
async fn text_writer_rejects_oversized_values_before_mutation() {
    let root = tempdir().unwrap();
    let path = root.path().join("oversized.txt");
    let app = app(root.path());
    let oversized = "x".repeat(16 * 1024 * 1024 + 1);
    let workflow = workflow(
        "oversized-text",
        "data.write_text",
        serde_json::json!({"path": path, "value": oversized}),
    );
    assert!(app.plan(workflow).await.is_err());
    assert!(!path.exists());
}

#[tokio::test]
async fn yaml_writer_round_trips_through_yaml_reader() {
    let root = tempdir().unwrap();
    let path = root.path().join("out.yaml");
    let app = app(root.path());
    app.run(
        workflow(
            "write-yaml",
            "data.write_yaml",
            serde_json::json!({"path": path, "value": {"enabled": true, "items": ["one", "two"]}}),
        ),
        false,
        true,
    )
    .await
    .unwrap();
    let result = app
        .run(
            workflow(
                "read-yaml",
                "data.read_yaml",
                serde_json::json!({"path": path}),
            ),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        result.outputs["read-yaml"]["values"]["value"]["enabled"],
        true
    );
    assert_eq!(
        result.outputs["read-yaml"]["values"]["value"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn record_comparison_reports_added_removed_and_common() {
    let root = tempdir().unwrap();
    let app = app(root.path());
    let result = app.run(workflow("compare", "data.compare_records", serde_json::json!({"left": [{"id": 1}, {"id": 2}], "right": [{"id": 2}, {"id": 3}]})), false, true).await.unwrap();
    assert_eq!(
        result.outputs["compare"]["values"]["added"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        result.outputs["compare"]["values"]["removed"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        result.outputs["compare"]["values"]["common"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn sqlite_writer_commits_statements_atomically() {
    let root = tempdir().unwrap();
    let database = root.path().join("write.db");
    let app = app(root.path());
    let result = app.run(workflow("write", "data.sqlite_write", serde_json::json!({"database": database, "statements": ["CREATE TABLE items (id INTEGER);", "INSERT INTO items VALUES (7);"]})), false, true).await.unwrap();
    assert_eq!(result.outputs["write"]["values"]["rows_affected"], 1);
    let connection = rusqlite::Connection::open(root.path().join("write.db")).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT id FROM items", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        7
    );
}

#[tokio::test]
async fn sqlite_writer_rolls_back_all_statements_on_late_failure() {
    let root = tempdir().unwrap();
    let database = root.path().join("rollback.db");
    let app = app(root.path());
    let result = app.run(workflow("write", "data.sqlite_write", serde_json::json!({"database": database, "statements": ["CREATE TABLE items (id INTEGER);", "INSERT INTO missing VALUES (1);"]})), false, true).await;
    assert!(result.is_err());
    let connection = rusqlite::Connection::open(root.path().join("rollback.db")).unwrap();
    assert!(connection.prepare("SELECT * FROM items").is_err());
}

#[tokio::test]
async fn sqlite_writer_rejects_forbidden_keywords_after_comments() {
    let root = tempdir().unwrap();
    let database = root.path().join("forbidden.db");
    let app = app(root.path());
    let result = app
        .run(
            workflow(
                "write",
                "data.sqlite_write",
                serde_json::json!({
                    "database": database,
                    "statements": ["-- harmless-looking prefix\nATTACH DATABASE 'x' AS x;"]
                }),
            ),
            false,
            true,
        )
        .await;
    assert!(result.is_err());
}

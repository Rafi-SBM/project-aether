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
    app_with_policy(root, Policy::default())
}

fn app_with_policy(root: &std::path::Path, policy: Policy) -> Supervisor {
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
        policy,
        builtin_registry(),
        SqliteStore::open(&root.join("aether.db")).unwrap(),
    )
}

fn workflow(path: &std::path::Path) -> Workflow {
    Workflow {
        schema_version: 1,
        name: "extract-text".into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: "extract".into(),
            capability: "document.extract_text".into(),
            depends_on: vec![],
            arguments: serde_json::json!({"path": path}),
            idempotent: true,
            max_attempts: 1,
            retry_backoff_ms: 0,
            condition: None,
            timeout_seconds: 300,
        }],
    }
}

#[tokio::test]
async fn extracts_supported_utf8_document_with_metadata() {
    let root = tempdir().unwrap();
    let path = root.path().join("notes.md");
    std::fs::write(&path, "# Aether\ncontent\n").unwrap();
    let result = app(root.path())
        .run(workflow(&path), false, true)
        .await
        .unwrap();
    let values = &result.outputs["extract"]["values"];
    assert_eq!(values["text"], "# Aether\ncontent\n");
    assert_eq!(values["media_type"], "text/markdown");
    assert_eq!(values["bytes"], 17);
}

#[tokio::test]
async fn extracts_bounded_utf8_html_documents() {
    let root = tempdir().unwrap();
    let path = root.path().join("page.html");
    std::fs::write(&path, b"<html><body>Aether</body></html>").unwrap();
    let result = app(root.path())
        .run(workflow(&path), false, true)
        .await
        .unwrap();
    let values = &result.outputs["extract"]["values"];
    assert_eq!(values["media_type"], "text/html");
    assert_eq!(values["text"], "<html><body>Aether</body></html>");
}

#[tokio::test]
async fn extracts_bounded_utf8_xml_documents() {
    let root = tempdir().unwrap();
    let path = root.path().join("data.xml");
    std::fs::write(&path, b"<root><item>Aether</item></root>").unwrap();
    let result = app(root.path())
        .run(workflow(&path), false, true)
        .await
        .unwrap();
    let values = &result.outputs["extract"]["values"];
    assert_eq!(values["media_type"], "application/xml");
    assert_eq!(values["text"], "<root><item>Aether</item></root>");
}

#[tokio::test]
async fn extracts_bounded_utf8_svg_documents() {
    let root = tempdir().unwrap();
    let path = root.path().join("icon.svg");
    std::fs::write(
        &path,
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><title>Aether</title></svg>",
    )
    .unwrap();
    let result = app(root.path())
        .run(workflow(&path), false, true)
        .await
        .unwrap();
    let values = &result.outputs["extract"]["values"];
    assert_eq!(values["media_type"], "image/svg+xml");
    assert_eq!(
        values["text"],
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>Aether</title></svg>"
    );
}

#[tokio::test]
async fn rejects_unsupported_document_before_reading() {
    let root = tempdir().unwrap();
    let path = root.path().join("document.pdf");
    std::fs::write(&path, b"not a pdf").unwrap();
    let error = app(root.path())
        .run(workflow(&path), false, true)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unsupported document format"));
}

#[tokio::test]
async fn resolves_loopback_without_unbounded_results() {
    let root = tempdir().unwrap();
    let mut policy = Policy::default();
    policy
        .permissions
        .insert("network.resolve".into(), aether::policy::Decision::Allow);
    let result = app_with_policy(root.path(), policy)
        .run(
            Workflow {
                schema_version: 1,
                name: "resolve".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "dns".into(),
                    capability: "network.resolve_dns".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"host": "localhost", "port": 0}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 300,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert!(!result.outputs["dns"]["values"]["addresses"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn checks_tcp_connectivity_with_bounded_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let root = tempdir().unwrap();
    let mut policy = Policy::default();
    policy
        .permissions
        .insert("network.connect".into(), aether::policy::Decision::Allow);
    let result = app_with_policy(root.path(), policy)
        .run(
            Workflow {
                schema_version: 1,
                name: "connect".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "connect".into(),
                    capability: "network.check_connectivity".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"host": "127.0.0.1", "port": port, "timeout_ms": 1000}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 300,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(result.outputs["connect"]["values"]["reachable"], true);
    accept.await.unwrap();
}

#[tokio::test]
async fn searches_explicit_documents_with_stable_line_results() {
    let root = tempdir().unwrap();
    let first = root.path().join("first.md");
    let second = root.path().join("second.txt");
    std::fs::write(&first, "alpha\nneedle one\nomega\n").unwrap();
    std::fs::write(&second, "needle two\n").unwrap();
    let result = app(root.path())
        .run(
            Workflow {
                schema_version: 1,
                name: "search".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "search".into(),
                    capability: "document.search_text".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"paths": [first, second], "query": "needle"}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 300,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let matches = result.outputs["search"]["values"]["matches"]
        .as_array()
        .unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0]["line"], 2);
    assert_eq!(matches[1]["line"], 1);
}

#[tokio::test]
async fn extracts_document_metadata_without_returning_content() {
    let root = tempdir().unwrap();
    let path = root.path().join("metadata.md");
    std::fs::write(&path, "one\ntwo\n").unwrap();
    let result = app(root.path())
        .run(
            Workflow {
                schema_version: 1,
                name: "metadata".into(),
                description: String::new(),
                steps: vec![WorkflowStep {
                    id: "metadata".into(),
                    capability: "document.metadata".into(),
                    depends_on: vec![],
                    arguments: serde_json::json!({"path": path}),
                    idempotent: true,
                    max_attempts: 1,
                    retry_backoff_ms: 0,
                    condition: None,
                    timeout_seconds: 300,
                }],
            },
            false,
            true,
        )
        .await
        .unwrap();
    let values = &result.outputs["metadata"]["values"];
    assert_eq!(values["media_type"], "text/markdown");
    assert_eq!(values["bytes"], 8);
    assert_eq!(values["lines"], 2);
    assert!(values.get("text").is_none());
}

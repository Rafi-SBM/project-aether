use aether::workflow::{evaluate_condition, Workflow, WorkflowStep};
use std::collections::BTreeMap;

#[test]
fn accepts_forward_dependency_and_compiles_it_topologically() {
    let workflow = Workflow {
        schema_version: 1,
        name: "bad".into(),
        description: String::new(),
        steps: vec![
            WorkflowStep {
                id: "first".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec!["second".into()],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
            WorkflowStep {
                id: "second".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec![],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
        ],
    };
    workflow.validate().unwrap();
    assert_eq!(workflow.execution_order().unwrap(), vec![1, 0]);
}

#[test]
fn execution_batches_are_bounded_and_dependency_safe() {
    let workflow = Workflow {
        schema_version: 1,
        name: "batches".into(),
        description: String::new(),
        steps: vec![
            WorkflowStep {
                id: "a".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec![],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
            WorkflowStep {
                id: "b".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec![],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
            WorkflowStep {
                id: "c".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec!["a".into(), "b".into()],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
        ],
    };
    assert_eq!(
        workflow.execution_batches(2).unwrap(),
        vec![vec![0, 1], vec![2]]
    );
    assert!(workflow.execution_batches(0).is_err());
}

#[test]
fn workflow_inputs_preserve_types_and_reject_missing_values() {
    let workflow = Workflow {
        schema_version: 1,
        name: "inputs".into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: "step".into(),
            capability: "data.read_text".into(),
            depends_on: vec![],
            arguments: serde_json::json!({"path":"${inputs.path}","limit":"${inputs.limit}","label":"file-${inputs.path}"}),
            idempotent: true,
            max_attempts: 1,
            retry_backoff_ms: 0,
            condition: None,
            timeout_seconds: 300,
        }],
    };
    let mut inputs = BTreeMap::new();
    inputs.insert("path".into(), serde_json::json!("/tmp/a.txt"));
    inputs.insert("limit".into(), serde_json::json!(42));
    let resolved = workflow.with_inputs(&inputs).unwrap();
    assert_eq!(resolved.steps[0].arguments["path"], "/tmp/a.txt");
    assert_eq!(resolved.steps[0].arguments["limit"], 42);
    assert_eq!(resolved.steps[0].arguments["label"], "file-/tmp/a.txt");
    inputs.remove("path");
    assert!(workflow.with_inputs(&inputs).is_err());

    let mut too_many = BTreeMap::new();
    for index in 0..65 {
        too_many.insert(format!("key{index}"), serde_json::json!(index));
    }
    assert!(workflow.with_inputs(&too_many).is_err());

    let invalid_reference = Workflow {
        steps: vec![WorkflowStep {
            arguments: serde_json::json!({"path":"${inputs.bad-name}"}),
            ..workflow.steps[0].clone()
        }],
        ..workflow.clone()
    };
    let mut valid = BTreeMap::new();
    valid.insert("bad-name".into(), serde_json::json!("x"));
    assert!(invalid_reference.with_inputs(&valid).is_err());
}

#[test]
fn rejects_oversized_serialized_workflows() {
    let workflow = Workflow {
        schema_version: 1,
        name: "oversized".into(),
        description: "x".repeat(16 * 1024 * 1024),
        steps: vec![],
    };
    let error = workflow.validate().unwrap_err();
    assert!(error.to_string().contains("workflow exceeds"));
}

#[test]
fn rejects_oversized_workflow_file_before_parsing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("oversized.json");
    std::fs::write(&path, vec![b' '; (16 * 1024 * 1024) + 1]).unwrap();
    let error = Workflow::load(&path).unwrap_err();
    assert!(error.to_string().contains("workflow exceeds"));
}

#[test]
fn rejects_excessive_step_count() {
    let workflow = Workflow {
        schema_version: 1,
        name: "too-many-steps".into(),
        description: String::new(),
        steps: (0..10_001)
            .map(|index| WorkflowStep {
                id: format!("step-{index}"),
                capability: "data.compare_records".into(),
                depends_on: Vec::new(),
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                timeout_seconds: 1,
                condition: None,
            })
            .collect(),
    };
    assert!(workflow.validate().is_err());
}

#[test]
fn rejects_oversized_workflow_fields() {
    let mut workflow = Workflow {
        schema_version: 1,
        name: "n".repeat(257),
        description: String::new(),
        steps: Vec::new(),
    };
    assert!(workflow.validate().is_err());

    workflow.name = "valid".into();
    workflow.description = "d".repeat(4097);
    assert!(workflow.validate().is_err());

    workflow.description.clear();
    workflow.steps.push(WorkflowStep {
        id: "s".repeat(257),
        capability: "data.compare_records".into(),
        depends_on: Vec::new(),
        arguments: serde_json::json!({}),
        idempotent: true,
        max_attempts: 1,
        retry_backoff_ms: 0,
        timeout_seconds: 1,
        condition: None,
    });
    assert!(workflow.validate().is_err());
}

#[test]
fn rejects_oversized_dependency_and_condition_fields() {
    let mut workflow = Workflow {
        schema_version: 1,
        name: "bounded".into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: "step".into(),
            capability: "data.compare_records".into(),
            depends_on: (0..1_025).map(|index| format!("dep-{index}")).collect(),
            arguments: serde_json::json!({}),
            idempotent: true,
            max_attempts: 1,
            retry_backoff_ms: 0,
            timeout_seconds: 1,
            condition: None,
        }],
    };
    assert!(workflow.validate().is_err());

    workflow.steps[0].depends_on.clear();
    workflow.steps[0].condition = Some("t".repeat(4_097));
    assert!(workflow.validate().is_err());

    workflow.steps[0].condition = None;
    workflow.steps[0].depends_on = vec!["d".repeat(257)];
    assert!(workflow.validate().is_err());
}

#[test]
fn rejects_duplicate_dependencies() {
    let workflow = Workflow {
        schema_version: 1,
        name: "duplicate-dependency".into(),
        description: String::new(),
        steps: vec![
            WorkflowStep {
                id: "source".into(),
                capability: "data.compare_records".into(),
                depends_on: Vec::new(),
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                timeout_seconds: 1,
                condition: None,
            },
            WorkflowStep {
                id: "target".into(),
                capability: "data.compare_records".into(),
                depends_on: vec!["source".into(), "source".into()],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                timeout_seconds: 1,
                condition: None,
            },
        ],
    };
    assert!(workflow.validate().is_err());
}

#[test]
fn rejects_unbounded_retry_parameters() {
    let mut workflow = Workflow {
        schema_version: 1,
        name: "retry-bounds".into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: "step".into(),
            capability: "filesystem.scan".into(),
            depends_on: vec![],
            arguments: serde_json::json!({}),
            idempotent: true,
            max_attempts: 101,
            retry_backoff_ms: 0,
            condition: None,
            timeout_seconds: 1,
        }],
    };
    assert!(workflow.validate().is_err());
    workflow.steps[0].max_attempts = 1;
    workflow.steps[0].retry_backoff_ms = 3_600_001;
    assert!(workflow.validate().is_err());
}

#[test]
fn rejects_dependency_cycles() {
    let workflow = Workflow {
        schema_version: 1,
        name: "cycle".into(),
        description: String::new(),
        steps: vec![
            WorkflowStep {
                id: "one".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec!["two".into()],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
            WorkflowStep {
                id: "two".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec!["one".into()],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
        ],
    };
    assert!(workflow.validate().is_err());
}

#[test]
fn rejects_retries_for_non_idempotent_steps() {
    let workflow = Workflow {
        schema_version: 1,
        name: "unsafe-retry".into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: "write".into(),
            capability: "filesystem.copy".into(),
            depends_on: vec![],
            arguments: serde_json::json!({}),
            idempotent: false,
            max_attempts: 2,
            retry_backoff_ms: 0,
            condition: None,
            timeout_seconds: 300,
        }],
    };
    assert!(workflow.validate().is_err());
}

#[test]
fn published_schema_declares_retry_fields() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/workflow.schema.json")).unwrap();
    let properties = &schema["properties"]["steps"]["items"]["properties"];
    assert!(properties.get("max_attempts").is_some());
    assert!(properties.get("retry_backoff_ms").is_some());
    assert!(properties.get("condition").is_some());
    assert!(properties.get("timeout_seconds").is_some());
}

#[test]
fn workflow_deserialization_rejects_unknown_fields() {
    let value = serde_json::json!({
        "schema_version": 1,
        "name": "strict",
        "unexpected": true,
        "steps": []
    });
    assert!(serde_json::from_value::<Workflow>(value).is_err());

    let value = serde_json::json!({
        "schema_version": 1,
        "name": "strict",
        "steps": [{
            "id": "step",
            "capability": "filesystem.scan",
            "unexpected": true
        }]
    });
    assert!(serde_json::from_value::<Workflow>(value).is_err());
}

#[test]
fn conditions_are_safe_and_deterministic() {
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert("scan".into(), serde_json::json!({"count": 2}));
    assert!(evaluate_condition(Some("outputs.scan.count == 2"), &outputs).unwrap());
    assert!(!evaluate_condition(Some("outputs.scan.count == 3"), &outputs).unwrap());
    assert!(!evaluate_condition(Some("false"), &outputs).unwrap());
    let invalid = Workflow {
        schema_version: 1,
        name: "invalid-condition".into(),
        description: String::new(),
        steps: vec![WorkflowStep {
            id: "step".into(),
            capability: "filesystem.scan".into(),
            depends_on: vec![],
            arguments: serde_json::json!({}),
            idempotent: true,
            max_attempts: 1,
            retry_backoff_ms: 0,
            condition: Some("outputs.scan.count || true".into()),
            timeout_seconds: 300,
        }],
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn condition_references_must_be_declared_dependencies() {
    let workflow = Workflow {
        schema_version: 1,
        name: "condition-dependency".into(),
        description: String::new(),
        steps: vec![
            WorkflowStep {
                id: "scan".into(),
                capability: "filesystem.scan".into(),
                depends_on: vec![],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: None,
                timeout_seconds: 300,
            },
            WorkflowStep {
                id: "report".into(),
                capability: "filesystem.metadata".into(),
                depends_on: vec![],
                arguments: serde_json::json!({}),
                idempotent: true,
                max_attempts: 1,
                retry_backoff_ms: 0,
                condition: Some("outputs.scan.count == 1".into()),
                timeout_seconds: 300,
            },
        ],
    };
    assert!(workflow.validate().is_err());
}

use async_trait::async_trait;
use serde_json::Value;

use crate::workflow::Workflow;

#[async_trait]
pub trait LocalPlanner: Send + Sync {
    async fn plan(&self, request: &str, capability_schema: &Value) -> anyhow::Result<Value>;
}

pub struct DisabledPlanner;

/// Deterministic offline planner for callers that already provide a serialized
/// workflow. It performs schema/model validation but never interprets prose or
/// executes arbitrary expressions.
pub struct SchemaOnlyPlanner;

#[async_trait]
impl LocalPlanner for DisabledPlanner {
    async fn plan(&self, _request: &str, _capability_schema: &Value) -> anyhow::Result<Value> {
        anyhow::bail!("local model support is disabled")
    }
}

#[async_trait]
impl LocalPlanner for SchemaOnlyPlanner {
    async fn plan(&self, request: &str, capability_schema: &Value) -> anyhow::Result<Value> {
        if !capability_schema.is_object() {
            anyhow::bail!("capability schema must be a JSON object");
        }
        let value: Value = serde_json::from_str(request)
            .map_err(|_| anyhow::anyhow!("schema-only planner requires a JSON workflow"))?;
        let workflow: Workflow = serde_json::from_value(value)?;
        workflow.validate()?;
        Ok(serde_json::to_value(workflow)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{LocalPlanner, SchemaOnlyPlanner};

    #[tokio::test]
    async fn validates_and_normalizes_workflow_json() {
        let planner = SchemaOnlyPlanner;
        let request = r#"{"schema_version":1,"name":"safe","steps":[]}"#;
        let result = planner
            .plan(request, &serde_json::json!({"type":"object"}))
            .await
            .unwrap();
        assert_eq!(result["name"], "safe");
    }

    #[tokio::test]
    async fn rejects_prose_and_invalid_schema() {
        let planner = SchemaOnlyPlanner;
        assert!(planner
            .plan("organize my files", &serde_json::json!({"type":"object"}))
            .await
            .is_err());
        assert!(planner
            .plan(
                r#"{"schema_version":1,"name":"safe","steps":[]}"#,
                &serde_json::json!([])
            )
            .await
            .is_err());
    }
}

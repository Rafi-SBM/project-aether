use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_WORKFLOW_INPUTS: usize = 64;
const MAX_WORKFLOW_INPUT_BYTES: usize = 1 << 20;
const MAX_WORKFLOW_BYTES: usize = 16 << 20;
const MAX_WORKFLOW_STEPS: usize = 10_000;
const MAX_WORKFLOW_NAME_BYTES: usize = 256;
const MAX_WORKFLOW_DESCRIPTION_BYTES: usize = 4096;
const MAX_STEP_ID_BYTES: usize = 256;
const MAX_CAPABILITY_ID_BYTES: usize = 256;
const MAX_STEP_DEPENDENCIES: usize = 1_024;
const MAX_CONDITION_BYTES: usize = 4_096;
const MAX_STEP_ATTEMPTS: u32 = 100;
const MAX_RETRY_BACKOFF_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub steps: Vec<WorkflowStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStep {
    pub id: String,
    pub capability: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub arguments: Value,
    /// A recovery guard. Non-idempotent steps are never automatically re-run.
    #[serde(default)]
    pub idempotent: bool,
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
    #[serde(default)]
    pub retry_backoff_ms: u64,
    #[serde(default = "default_step_timeout")]
    pub timeout_seconds: u64,
    /// A deliberately small, deterministic condition language. Supported forms are
    /// `true`, `false`, and `outputs.<step>.<field> == <json-literal>`.
    #[serde(default)]
    pub condition: Option<String>,
}

fn default_attempts() -> u32 {
    1
}

fn default_step_timeout() -> u64 {
    300
}

impl Workflow {
    /// Applies bounded `${inputs.<name>}` substitutions to step arguments.
    /// Whole-value placeholders preserve their JSON type; embedded placeholders
    /// are rendered as strings. Unknown placeholders fail closed.
    pub fn with_inputs(&self, inputs: &BTreeMap<String, Value>) -> Result<Self> {
        if inputs.len() > MAX_WORKFLOW_INPUTS {
            bail!("workflow input count exceeds {MAX_WORKFLOW_INPUTS}");
        }
        let input_bytes = serde_json::to_vec(inputs)?.len();
        if input_bytes > MAX_WORKFLOW_INPUT_BYTES {
            bail!("workflow inputs exceed {MAX_WORKFLOW_INPUT_BYTES} bytes");
        }
        let mut workflow = self.clone();
        for step in &mut workflow.steps {
            step.arguments = substitute_inputs(&step.arguments, inputs)?;
        }
        Ok(workflow)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)
            .with_context(|| format!("failed reading workflow metadata {}", path.display()))?;
        if !metadata.is_file() {
            bail!("workflow path is not a regular file: {}", path.display());
        }
        if metadata.len() > MAX_WORKFLOW_BYTES as u64 {
            bail!("workflow exceeds {MAX_WORKFLOW_BYTES} bytes");
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed reading workflow {}", path.display()))?;
        let workflow = match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => serde_json::from_str(&text)?,
            Some("toml") => toml::from_str(&text)?,
            _ => bail!("workflow must use .toml or .json"),
        };
        Ok(workflow)
    }

    pub fn validate(&self) -> Result<()> {
        let serialized_size = serde_json::to_vec(self)?.len();
        if serialized_size > MAX_WORKFLOW_BYTES {
            bail!("workflow exceeds {MAX_WORKFLOW_BYTES} serialized bytes");
        }
        if self.schema_version != 1 {
            bail!(
                "unsupported workflow schema version {}",
                self.schema_version
            );
        }
        if self.name.trim().is_empty() {
            bail!("workflow name cannot be empty");
        }
        if self.name.len() > MAX_WORKFLOW_NAME_BYTES {
            bail!("workflow name exceeds {MAX_WORKFLOW_NAME_BYTES} bytes");
        }
        if self.description.len() > MAX_WORKFLOW_DESCRIPTION_BYTES {
            bail!("workflow description exceeds {MAX_WORKFLOW_DESCRIPTION_BYTES} bytes");
        }
        if self.steps.len() > MAX_WORKFLOW_STEPS {
            bail!("workflow cannot contain more than {MAX_WORKFLOW_STEPS} steps");
        }
        let mut positions = BTreeMap::new();
        for (index, step) in self.steps.iter().enumerate() {
            if positions.insert(step.id.clone(), index).is_some() {
                bail!("duplicate workflow step id: {}", step.id);
            }
        }
        for step in &self.steps {
            if step.id.trim().is_empty() {
                bail!("workflow step id cannot be empty");
            }
            if step.id.len() > MAX_STEP_ID_BYTES {
                bail!(
                    "workflow step {} id exceeds {MAX_STEP_ID_BYTES} bytes",
                    step.id
                );
            }
            if step.capability.trim().is_empty() {
                bail!("workflow step {} has an empty capability", step.id);
            }
            if step.capability.len() > MAX_CAPABILITY_ID_BYTES {
                bail!(
                    "workflow step {} capability exceeds {MAX_CAPABILITY_ID_BYTES} bytes",
                    step.id
                );
            }
            if step.depends_on.len() > MAX_STEP_DEPENDENCIES {
                bail!(
                    "workflow step {} cannot have more than {MAX_STEP_DEPENDENCIES} dependencies",
                    step.id
                );
            }
            if step.max_attempts == 0 {
                bail!("workflow step {} must allow at least one attempt", step.id);
            }
            if step.max_attempts > MAX_STEP_ATTEMPTS {
                bail!(
                    "workflow step {} max_attempts cannot exceed {}",
                    step.id,
                    MAX_STEP_ATTEMPTS
                );
            }
            if step.retry_backoff_ms > MAX_RETRY_BACKOFF_MS {
                bail!(
                    "workflow step {} retry_backoff_ms cannot exceed {}",
                    step.id,
                    MAX_RETRY_BACKOFF_MS
                );
            }
            if step.timeout_seconds == 0 || step.timeout_seconds > 86_400 {
                bail!(
                    "workflow step {} timeout_seconds must be between 1 and 86400",
                    step.id
                );
            }
            if step.max_attempts > 1 && !step.idempotent {
                bail!(
                    "workflow step {} must be idempotent to use retries",
                    step.id
                );
            }
            if let Some(condition) = &step.condition {
                if condition.len() > MAX_CONDITION_BYTES {
                    bail!(
                        "workflow step {} condition exceeds {MAX_CONDITION_BYTES} bytes",
                        step.id
                    );
                }
                let referenced_step = validate_condition(condition)?;
                if let Some(referenced_step) = referenced_step {
                    if !step
                        .depends_on
                        .iter()
                        .any(|dependency| dependency == &referenced_step)
                    {
                        bail!(
                            "step {} condition references {} without declaring it as a dependency",
                            step.id,
                            referenced_step
                        );
                    }
                }
            }
        }
        for step in &self.steps {
            let mut dependencies = BTreeSet::new();
            for dependency in &step.depends_on {
                if dependency.len() > MAX_STEP_ID_BYTES {
                    bail!(
                        "workflow step {} dependency exceeds {MAX_STEP_ID_BYTES} bytes",
                        step.id
                    );
                }
                if !dependencies.insert(dependency) {
                    bail!(
                        "workflow step {} declares duplicate dependency {}",
                        step.id,
                        dependency
                    );
                }
                if dependency == &step.id {
                    bail!("step {} cannot depend on itself", step.id);
                }
                if !positions.contains_key(dependency) {
                    bail!("step {} has unknown dependency {}", step.id, dependency);
                }
            }
        }
        self.execution_order()?;
        Ok(())
    }

    /// Compiles the declarative dependency graph to a deterministic topological order.
    /// Declaration order is only used to break ties between otherwise-ready steps.
    pub fn execution_order(&self) -> Result<Vec<usize>> {
        let positions: BTreeMap<&str, usize> = self
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| (step.id.as_str(), index))
            .collect();
        let mut indegree = vec![0_usize; self.steps.len()];
        let mut dependents = vec![Vec::new(); self.steps.len()];
        for (index, step) in self.steps.iter().enumerate() {
            for dependency in &step.depends_on {
                let dependency_index = *positions
                    .get(dependency.as_str())
                    .ok_or_else(|| anyhow::anyhow!("unknown dependency {dependency}"))?;
                indegree[index] += 1;
                dependents[dependency_index].push(index);
            }
        }
        let mut ready: BTreeSet<usize> = indegree
            .iter()
            .enumerate()
            .filter_map(|(index, degree)| (*degree == 0).then_some(index))
            .collect();
        let mut order = Vec::with_capacity(self.steps.len());
        while let Some(index) = ready.pop_first() {
            order.push(index);
            for dependent in &dependents[index] {
                indegree[*dependent] -= 1;
                if indegree[*dependent] == 0 {
                    ready.insert(*dependent);
                }
            }
        }
        if order.len() != self.steps.len() {
            bail!("workflow dependency graph contains a cycle");
        }
        Ok(order)
    }

    /// Returns deterministic execution batches whose members have no
    /// dependencies on one another. Batches are bounded by `max_parallelism`.
    /// This is the scheduler's graph primitive; mutation execution remains
    /// serialized until transaction merge/compensation semantics are available.
    pub fn execution_batches(&self, max_parallelism: usize) -> Result<Vec<Vec<usize>>> {
        if max_parallelism == 0 {
            bail!("max_parallelism must be at least one");
        }
        self.validate()?;
        let positions: BTreeMap<&str, usize> = self
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| (step.id.as_str(), index))
            .collect();
        let mut remaining: BTreeSet<usize> = (0..self.steps.len()).collect();
        let mut completed = BTreeSet::new();
        let mut batches = Vec::new();
        while !remaining.is_empty() {
            let ready: Vec<usize> = remaining
                .iter()
                .copied()
                .filter(|index| {
                    self.steps[*index].depends_on.iter().all(|dependency| {
                        positions
                            .get(dependency.as_str())
                            .is_some_and(|dep| completed.contains(dep))
                    })
                })
                .take(max_parallelism)
                .collect();
            if ready.is_empty() {
                bail!("workflow dependency graph contains a cycle");
            }
            for index in &ready {
                remaining.remove(index);
                completed.insert(*index);
            }
            batches.push(ready);
        }
        Ok(batches)
    }
}

fn substitute_inputs(value: &Value, inputs: &BTreeMap<String, Value>) -> Result<Value> {
    match value {
        Value::Array(values) => values
            .iter()
            .map(|item| substitute_inputs(item, inputs))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        Value::Object(object) => object
            .iter()
            .map(|(key, item)| Ok((key.clone(), substitute_inputs(item, inputs)?)))
            .collect::<Result<serde_json::Map<_, _>>>()
            .map(Value::Object),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with("${inputs.") && trimmed.ends_with('}') && trimmed.len() > 10 {
                let key = &trimmed[9..trimmed.len() - 1];
                validate_input_key(key)?;
                let input = inputs
                    .get(key)
                    .ok_or_else(|| anyhow::anyhow!("missing workflow input: {key}"))?;
                return Ok(input.clone());
            }
            let mut rendered = text.clone();
            let mut cursor = 0;
            while let Some(start) = rendered[cursor..].find("${inputs.") {
                let start = cursor + start;
                let end = rendered[start..]
                    .find('}')
                    .map(|offset| start + offset)
                    .ok_or_else(|| anyhow::anyhow!("unterminated workflow input placeholder"))?;
                let key = &rendered[start + 9..end];
                validate_input_key(key)?;
                let input = inputs
                    .get(key)
                    .ok_or_else(|| anyhow::anyhow!("missing workflow input: {key}"))?;
                let replacement = input.as_str().ok_or_else(|| {
                    anyhow::anyhow!("embedded workflow input must be a string: {key}")
                })?;
                rendered.replace_range(start..=end, replacement);
                cursor = start + replacement.len();
            }
            Ok(Value::String(rendered))
        }
        other => Ok(other.clone()),
    }
}

fn validate_input_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        bail!("invalid workflow input name: {key}");
    }
    Ok(())
}

fn validate_condition(condition: &str) -> Result<Option<String>> {
    let condition = condition.trim();
    if matches!(condition, "true" | "false") {
        return Ok(None);
    }
    let (left, right) = condition.split_once("==").ok_or_else(|| {
        anyhow::anyhow!(
            "unsupported condition; expected true, false, or outputs.<step>.<field> == <json>"
        )
    })?;
    let path = left.trim();
    if path.split('.').count() != 3 || !path.starts_with("outputs.") {
        bail!("invalid condition path: {path}");
    }
    serde_json::from_str::<Value>(right.trim())
        .with_context(|| format!("invalid condition literal: {}", right.trim()))?;
    Ok(Some(
        path.split('.')
            .nth(1)
            .expect("validated condition path")
            .to_owned(),
    ))
}

pub fn evaluate_condition(
    condition: Option<&str>,
    outputs: &BTreeMap<String, Value>,
) -> Result<bool> {
    let Some(condition) = condition else {
        return Ok(true);
    };
    let condition = condition.trim();
    if condition == "true" {
        return Ok(true);
    }
    if condition == "false" {
        return Ok(false);
    }
    let (left, right) = condition.split_once("==").context("invalid condition")?;
    let mut parts = left.trim().split('.');
    let _ = parts.next();
    let step = parts.next().context("condition missing step")?;
    let field = parts.next().context("condition missing field")?;
    let actual = outputs.get(step).and_then(|value| value.get(field));
    let expected: Value = serde_json::from_str(right.trim())?;
    Ok(actual == Some(&expected))
}

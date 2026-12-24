use std::{path::Path, sync::Mutex};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{
    audit::{redact_json, AuditEvent},
    transaction::TransactionState,
    types::{TaskRecord, TaskStatus},
};

pub struct SqliteStore {
    connection: Mutex<Connection>,
}

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct TaskCheckpoint {
    pub task_id: String,
    pub sequence: u64,
    pub step_id: String,
    pub transaction_id: String,
    pub output: serde_json::Value,
    pub created_at: String,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self> {
        let connection = Connection::open(path)
            .with_context(|| format!("failed opening database {}", path.display()))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        let schema_version: i64 =
            connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if schema_version > SCHEMA_VERSION {
            bail!("database schema version {schema_version} is newer than supported version {SCHEMA_VERSION}");
        }
        connection.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                workflow_name TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                plan_json TEXT NOT NULL,
                result_json TEXT,
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                task_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                event TEXT NOT NULL,
                details_json TEXT NOT NULL,
                previous_checksum TEXT NOT NULL,
                checksum TEXT NOT NULL,
                PRIMARY KEY (task_id, sequence)
            );
            CREATE TABLE IF NOT EXISTS transactions (
                transaction_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                state TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS task_checkpoints (
                task_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                step_id TEXT NOT NULL,
                transaction_id TEXT NOT NULL,
                output_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (task_id, sequence)
            );
            "#,
        )?;
        if schema_version < SCHEMA_VERSION {
            connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn insert_task(&self, task: &TaskRecord) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection.execute(
            "INSERT INTO tasks (task_id, workflow_name, status, created_at, updated_at, plan_json, result_json, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                task.task_id,
                task.workflow_name,
                status_text(task.status),
                task.created_at.to_rfc3339(),
                task.updated_at.to_rfc3339(),
                serde_json::to_string(&task.plan_json)?,
                task.result_json.as_ref().map(serde_json::to_string).transpose()?,
                task.error,
            ],
        )?;
        Ok(())
    }

    pub fn record_checkpoint(
        &self,
        task_id: &str,
        step_id: &str,
        transaction_id: &str,
        output: &serde_json::Value,
    ) -> Result<TaskCheckpoint> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let sequence: i64 = connection.query_row(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM task_checkpoints WHERE task_id=?1",
            params![task_id],
            |row| row.get(0),
        )?;
        let created_at = Utc::now().to_rfc3339();
        connection.execute(
            "INSERT INTO task_checkpoints (task_id, sequence, step_id, transaction_id, output_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![task_id, sequence, step_id, transaction_id, serde_json::to_string(output)?, created_at],
        )?;
        Ok(TaskCheckpoint {
            task_id: task_id.into(),
            sequence: sequence as u64,
            step_id: step_id.into(),
            transaction_id: transaction_id.into(),
            output: output.clone(),
            created_at,
        })
    }

    pub fn checkpoints(&self, task_id: &str) -> Result<Vec<TaskCheckpoint>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection.prepare("SELECT sequence, step_id, transaction_id, output_json, created_at FROM task_checkpoints WHERE task_id=?1 ORDER BY sequence")?;
        let rows = statement.query_map(params![task_id], |row| {
            let output: String = row.get(3)?;
            Ok(TaskCheckpoint {
                task_id: task_id.into(),
                sequence: row.get::<_, i64>(0)? as u64,
                step_id: row.get(1)?,
                transaction_id: row.get(2)?,
                output: serde_json::from_str(&output).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                created_at: row.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn update_task(
        &self,
        task_id: &str,
        status: TaskStatus,
        result: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection.execute(
            "UPDATE tasks SET status=?2, updated_at=?3, result_json=?4, error=?5 WHERE task_id=?1",
            params![
                task_id,
                status_text(status),
                Utc::now().to_rfc3339(),
                result.map(serde_json::to_string).transpose()?,
                error,
            ],
        )?;
        Ok(())
    }

    pub fn task(&self, task_id: &str) -> Result<Option<TaskRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection.prepare("SELECT task_id, workflow_name, status, created_at, updated_at, plan_json, result_json, error FROM tasks WHERE task_id=?1")?;
        let mut rows = statement.query(params![task_id])?;
        Ok(rows.next()?.map(read_task).transpose()?)
    }

    pub fn tasks(&self) -> Result<Vec<TaskRecord>> {
        self.tasks_limited(None)
    }

    pub fn tasks_limited(&self, limit: Option<usize>) -> Result<Vec<TaskRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let sql = "SELECT task_id, workflow_name, status, created_at, updated_at, plan_json, result_json, error FROM tasks ORDER BY created_at DESC LIMIT ?1";
        let mut statement = connection.prepare(sql)?;
        let limit = limit.map(|value| value as i64).unwrap_or(-1);
        let rows = statement.query_map(params![limit], read_task)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn append_audit(
        &self,
        task_id: &str,
        event: &str,
        details: &serde_json::Value,
    ) -> Result<AuditEvent> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let previous: Option<(i64, String)> = connection.query_row(
            "SELECT sequence, checksum FROM audit_events WHERE task_id=?1 ORDER BY sequence DESC LIMIT 1",
            params![task_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).ok();
        let sequence = previous
            .as_ref()
            .map_or(1_u64, |(value, _)| *value as u64 + 1);
        let previous_checksum = previous.map(|(_, checksum)| checksum).unwrap_or_default();
        let timestamp = Utc::now();
        let details = redact_json(details, &[]);
        let checksum = audit_checksum(
            task_id,
            sequence,
            &timestamp,
            event,
            &details,
            &previous_checksum,
        )?;
        connection.execute(
            "INSERT INTO audit_events (task_id, sequence, timestamp, event, details_json, previous_checksum, checksum) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![task_id, sequence as i64, timestamp.to_rfc3339(), event, serde_json::to_string(&details)?, previous_checksum, checksum],
        )?;
        Ok(AuditEvent {
            task_id: task_id.into(),
            sequence,
            timestamp,
            event: event.into(),
            details,
            previous_checksum,
            checksum,
        })
    }

    pub fn audit_events(&self, task_id: &str) -> Result<Vec<AuditEvent>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection.prepare("SELECT sequence, timestamp, event, details_json, previous_checksum, checksum FROM audit_events WHERE task_id=?1 ORDER BY sequence")?;
        let events = statement
            .query_map(params![task_id], |row| {
                let timestamp: String = row.get(1)?;
                let details: String = row.get(3)?;
                Ok(AuditEvent {
                    task_id: task_id.into(),
                    sequence: row.get::<_, i64>(0)? as u64,
                    timestamp: chrono::DateTime::parse_from_rfc3339(&timestamp)
                        .map(|value| value.with_timezone(&Utc))
                        .map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Text,
                                Box::new(error),
                            )
                        })?,
                    event: row.get(2)?,
                    details: serde_json::from_str(&details).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Text,
                            Box::new(error),
                        )
                    })?,
                    previous_checksum: row.get(4)?,
                    checksum: row.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut previous = String::new();
        for (index, audit) in events.iter().enumerate() {
            if audit.sequence != index as u64 + 1
                || audit.previous_checksum != previous
                || audit.checksum
                    != audit_checksum(
                        &audit.task_id,
                        audit.sequence,
                        &audit.timestamp,
                        &audit.event,
                        &audit.details,
                        &audit.previous_checksum,
                    )?
            {
                bail!("audit integrity verification failed for task {task_id}");
            }
            previous = audit.checksum.clone();
        }
        Ok(events)
    }

    pub fn upsert_transaction(
        &self,
        transaction_id: &str,
        task_id: &str,
        state: TransactionState,
    ) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection.execute(
            "INSERT INTO transactions (transaction_id, task_id, state, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(transaction_id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at",
            params![transaction_id, task_id, transaction_state_text(state), Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn transaction_state(&self, transaction_id: &str) -> Result<Option<TransactionState>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let value = connection
            .query_row(
                "SELECT state FROM transactions WHERE transaction_id=?1",
                params![transaction_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value.map(parse_transaction_state))
    }
}

fn transaction_state_text(state: TransactionState) -> &'static str {
    match state {
        TransactionState::Created => "created",
        TransactionState::Prepared => "prepared",
        TransactionState::Executing => "executing",
        TransactionState::Verifying => "verifying",
        TransactionState::Committing => "committing",
        TransactionState::Committed => "committed",
        TransactionState::RollingBack => "rolling_back",
        TransactionState::RolledBack => "rolled_back",
        TransactionState::RecoveryRequired => "recovery_required",
    }
}

fn parse_transaction_state(value: String) -> TransactionState {
    match value.as_str() {
        "created" => TransactionState::Created,
        "prepared" => TransactionState::Prepared,
        "executing" => TransactionState::Executing,
        "verifying" => TransactionState::Verifying,
        "committing" => TransactionState::Committing,
        "committed" => TransactionState::Committed,
        "rolling_back" => TransactionState::RollingBack,
        "rolled_back" => TransactionState::RolledBack,
        _ => TransactionState::RecoveryRequired,
    }
}

fn audit_checksum(
    task_id: &str,
    sequence: u64,
    timestamp: &chrono::DateTime<Utc>,
    event: &str,
    details: &serde_json::Value,
    previous_checksum: &str,
) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&(
        task_id,
        sequence,
        timestamp,
        event,
        details,
        previous_checksum,
    ))?)))
}

fn read_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    let status: String = row.get(2)?;
    let created: String = row.get(3)?;
    let updated: String = row.get(4)?;
    let plan: String = row.get(5)?;
    let result: Option<String> = row.get(6)?;
    Ok(TaskRecord {
        task_id: row.get(0)?,
        workflow_name: row.get(1)?,
        status: parse_status(&status),
        created_at: chrono::DateTime::parse_from_rfc3339(&created)
            .map(|value| value.with_timezone(&Utc))
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
        updated_at: chrono::DateTime::parse_from_rfc3339(&updated)
            .map(|value| value.with_timezone(&Utc))
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
        plan_json: serde_json::from_str(&plan).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        result_json: result
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    6,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
        error: row.get(7)?,
    })
}

fn status_text(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Planned => "planned",
        TaskStatus::AwaitingApproval => "awaiting_approval",
        TaskStatus::Running => "running",
        TaskStatus::Verifying => "verifying",
        TaskStatus::Committed => "committed",
        TaskStatus::Undone => "undone",
        TaskStatus::RolledBack => "rolled_back",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
    }
}

fn parse_status(value: &str) -> TaskStatus {
    match value {
        "planned" => TaskStatus::Planned,
        "awaiting_approval" => TaskStatus::AwaitingApproval,
        "running" => TaskStatus::Running,
        "verifying" => TaskStatus::Verifying,
        "committed" => TaskStatus::Committed,
        "undone" => TaskStatus::Undone,
        "rolled_back" => TaskStatus::RolledBack,
        "cancelled" => TaskStatus::Cancelled,
        _ => TaskStatus::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::SqliteStore;
    use crate::transaction::TransactionState;
    use crate::types::{TaskRecord, TaskStatus};
    use chrono::Utc;
    use rusqlite::Connection;
    use tempfile::tempdir;

    #[test]
    fn audit_events_are_redacted_and_hash_chained() {
        let directory = tempdir().unwrap();
        let store = SqliteStore::open(&directory.path().join("aether.db")).unwrap();
        store.append_audit("task", "started", &serde_json::json!({"api_token": "must-not-persist", "nested": {"password": "hidden"}})).unwrap();
        store
            .append_audit("task", "finished", &serde_json::json!({"ok": true}))
            .unwrap();
        let events = store.audit_events("task").unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].details["api_token"], "[REDACTED]");
        assert_eq!(events[0].details["nested"]["password"], "[REDACTED]");
        assert_eq!(events[1].previous_checksum, events[0].checksum);
    }

    #[test]
    fn transaction_state_is_durable_and_updatable() {
        let directory = tempdir().unwrap();
        let store = SqliteStore::open(&directory.path().join("aether.db")).unwrap();
        store
            .upsert_transaction("transaction", "task", TransactionState::Prepared)
            .unwrap();
        store
            .upsert_transaction("transaction", "task", TransactionState::Committed)
            .unwrap();
        assert_eq!(
            store.transaction_state("transaction").unwrap(),
            Some(TransactionState::Committed)
        );
    }

    #[test]
    fn task_history_limit_is_applied_in_sql() {
        let directory = tempdir().unwrap();
        let store = SqliteStore::open(&directory.path().join("aether.db")).unwrap();
        for index in 0..3 {
            let now = Utc::now();
            store
                .insert_task(&TaskRecord {
                    task_id: format!("task-{index}"),
                    workflow_name: "test".into(),
                    status: TaskStatus::Committed,
                    created_at: now,
                    updated_at: now,
                    plan_json: serde_json::json!({}),
                    result_json: None,
                    error: None,
                })
                .unwrap();
        }
        assert_eq!(store.tasks_limited(Some(2)).unwrap().len(), 2);
        assert_eq!(store.tasks().unwrap().len(), 3);
    }

    #[test]
    fn checkpoints_are_ordered_and_durable() {
        let directory = tempdir().unwrap();
        let store = SqliteStore::open(&directory.path().join("aether.db")).unwrap();
        store
            .record_checkpoint("task", "one", "tx", &serde_json::json!({"ok": 1}))
            .unwrap();
        store
            .record_checkpoint("task", "two", "tx", &serde_json::json!({"ok": 2}))
            .unwrap();
        let checkpoints = store.checkpoints("task").unwrap();
        assert_eq!(
            checkpoints
                .iter()
                .map(|item| item.step_id.as_str())
                .collect::<Vec<_>>(),
            vec!["one", "two"]
        );
        assert_eq!(checkpoints[1].output["ok"], 2);
    }

    #[test]
    fn newer_schema_is_rejected_before_use() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("aether.db");
        let connection = Connection::open(&path).unwrap();
        connection
            .pragma_update(None, "user_version", 99_i64)
            .unwrap();
        drop(connection);
        assert!(SqliteStore::open(&path).is_err());
    }
}

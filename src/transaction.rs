use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    Created,
    Prepared,
    Executing,
    Verifying,
    Committing,
    Committed,
    RollingBack,
    RolledBack,
    RecoveryRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionEvent {
    pub sequence: u64,
    pub timestamp: chrono::DateTime<Utc>,
    pub kind: String,
    pub target: Option<String>,
    pub details: serde_json::Value,
    pub previous_checksum: String,
    pub checksum: String,
}

#[derive(Debug)]
pub struct Transaction {
    pub id: String,
    pub staging_dir: PathBuf,
    pub events: Vec<TransactionEvent>,
    pub state: TransactionState,
    journal_path: PathBuf,
    undo_actions: Vec<FsUndoAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FsUndoAction {
    RemoveFile { path: PathBuf },
    RemoveDirectory { path: PathBuf },
    Rename { from: PathBuf, to: PathBuf },
    WriteFile { path: PathBuf, contents: Vec<u8> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryRecord {
    pub transaction_id: String,
    pub state: TransactionState,
    pub journal_valid: bool,
}

impl Transaction {
    pub fn new(root: &Path) -> Result<Self> {
        let id = Uuid::new_v4().to_string();
        let staging_dir = root.join(&id);
        fs::create_dir_all(&staging_dir)?;
        let mut transaction = Self {
            id,
            journal_path: staging_dir.join("journal.jsonl"),
            staging_dir,
            events: Vec::new(),
            state: TransactionState::Created,
            undo_actions: Vec::new(),
        };
        transaction.transition(TransactionState::Prepared)?;
        Ok(transaction)
    }

    pub fn record(
        &mut self,
        kind: impl Into<String>,
        target: Option<String>,
        details: serde_json::Value,
    ) -> Result<()> {
        let kind = kind.into();
        let sequence = self.events.len() as u64 + 1;
        let previous_checksum = self
            .events
            .last()
            .map(|event| event.checksum.clone())
            .unwrap_or_default();
        let timestamp = Utc::now();
        let checksum = checksum_event(
            sequence,
            &timestamp,
            &kind,
            &target,
            &details,
            &previous_checksum,
        )?;
        let event = TransactionEvent {
            sequence,
            timestamp,
            kind,
            target,
            details,
            previous_checksum,
            checksum,
        };
        self.append_event(&event)?;
        self.events.push(event);
        Ok(())
    }

    pub fn transition(&mut self, state: TransactionState) -> Result<()> {
        if !valid_transition(self.state, state) {
            bail!(
                "invalid transaction transition {:?} -> {:?}",
                self.state,
                state
            );
        }
        self.record("state", None, serde_json::json!({"state": state}))?;
        self.state = state;
        Ok(())
    }

    pub fn commit(&mut self) -> Result<()> {
        if self.state == TransactionState::Prepared {
            self.transition(TransactionState::Executing)?;
        }
        if self.state == TransactionState::Executing {
            self.transition(TransactionState::Verifying)?;
        }
        self.transition(TransactionState::Committing)?;
        self.transition(TransactionState::Committed)?;
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<()> {
        if self.state != TransactionState::Committed && self.state != TransactionState::RolledBack {
            self.transition(TransactionState::RollingBack)?;
        }
        for action in self.undo_actions.iter().rev() {
            match action {
                FsUndoAction::RemoveFile { path } if path.exists() => fs::remove_file(path)?,
                FsUndoAction::RemoveDirectory { path } if path.exists() => fs::remove_dir(path)?,
                FsUndoAction::Rename { from, to } if from.exists() && !to.exists() => {
                    fs::rename(from, to)?
                }
                FsUndoAction::WriteFile { path, contents } => fs::write(path, contents)?,
                _ => {}
            }
        }
        self.record(
            "rollback",
            None,
            serde_json::json!({"actions": self.undo_actions}),
        )?;
        if self.state == TransactionState::RollingBack {
            self.transition(TransactionState::RolledBack)?;
        }
        Ok(())
    }

    pub fn is_committed(&self) -> bool {
        self.state == TransactionState::Committed
    }

    pub fn register_undo(&mut self, action: FsUndoAction) -> Result<()> {
        self.record("undo_registered", None, serde_json::to_value(&action)?)?;
        self.undo_actions.push(action);
        Ok(())
    }

    /// Applies the reverse actions stored in a committed transaction journal.
    /// This is intentionally fail-closed: an invalid journal is never acted on.
    pub fn undo_committed(root: &Path, transaction_id: &str) -> Result<()> {
        let journal = root.join(transaction_id).join("journal.jsonl");
        let events = read_journal(&journal)?;
        if !verify_chain(&events)? {
            bail!("transaction journal integrity verification failed");
        }
        let committed = events.iter().any(|event| {
            event.kind == "state"
                && event.details.get("state")
                    == Some(&serde_json::json!(TransactionState::Committed))
        });
        if !committed {
            bail!("only committed transactions can be undone");
        }
        let actions = events
            .iter()
            .filter(|event| event.kind == "undo_registered")
            .map(|event| serde_json::from_value::<FsUndoAction>(event.details.clone()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if actions.is_empty() {
            bail!("transaction has no reversible actions");
        }
        for action in actions.iter().rev() {
            apply_undo(action)?;
        }
        Ok(())
    }

    /// Finds uncommitted transaction journals left by a terminated process. This
    /// routine never deletes or replays mutations: a supervisor must select a
    /// resource-specific recovery strategy after inspecting the returned record.
    pub fn recover_incomplete(root: &Path) -> Result<Vec<RecoveryRecord>> {
        Ok(Self::verify_all_journals(root)?
            .into_iter()
            .filter(|record| {
                record.state != TransactionState::Committed
                    && record.state != TransactionState::RolledBack
            })
            .collect())
    }

    /// Verifies every transaction journal beneath `root`, including committed
    /// and rolled-back journals. This is read-only and never replays actions.
    pub fn verify_all_journals(root: &Path) -> Result<Vec<RecoveryRecord>> {
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let journal = entry.path().join("journal.jsonl");
            if !journal.exists() {
                continue;
            }
            let transaction_id = entry.file_name().to_string_lossy().into_owned();
            let events = match read_journal(&journal) {
                Ok(events) => events,
                Err(_) => {
                    records.push(RecoveryRecord {
                        transaction_id,
                        state: TransactionState::RecoveryRequired,
                        journal_valid: false,
                    });
                    continue;
                }
            };
            let journal_valid = verify_chain(&events)?;
            let state = events
                .iter()
                .rev()
                .find_map(|event| {
                    if event.kind == "state" {
                        event
                            .details
                            .get("state")
                            .cloned()
                            .and_then(|value| serde_json::from_value(value).ok())
                    } else {
                        None
                    }
                })
                .unwrap_or(TransactionState::RecoveryRequired);
            records.push(RecoveryRecord {
                transaction_id,
                state,
                journal_valid,
            });
        }
        Ok(records)
    }

    fn append_event(&self, event: &TransactionEvent) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal_path)
            .with_context(|| {
                format!(
                    "failed opening transaction journal {}",
                    self.journal_path.display()
                )
            })?;
        serde_json::to_writer(&mut file, event)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }
}

fn read_journal(journal: &Path) -> Result<Vec<TransactionEvent>> {
    fs::read_to_string(journal)?
        .lines()
        .map(serde_json::from_str::<TransactionEvent>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("invalid transaction journal {}", journal.display()))
}

fn apply_undo(action: &FsUndoAction) -> Result<()> {
    match action {
        FsUndoAction::RemoveFile { path } if path.exists() => {
            fs::remove_file(path).map_err(Into::into)
        }
        FsUndoAction::RemoveDirectory { path } if path.exists() => {
            fs::remove_dir(path).map_err(Into::into)
        }
        FsUndoAction::Rename { from, to } if from.exists() && !to.exists() => {
            fs::rename(from, to).map_err(Into::into)
        }
        FsUndoAction::WriteFile { path, contents } => fs::write(path, contents).map_err(Into::into),
        FsUndoAction::Rename { to, .. } if to.exists() => {
            bail!("undo destination already exists: {}", to.display())
        }
        _ => Ok(()),
    }
}

fn valid_transition(from: TransactionState, to: TransactionState) -> bool {
    use TransactionState::*;
    matches!(
        (from, to),
        (Created, Prepared)
            | (Prepared, Executing)
            | (Executing, Verifying | Committing)
            | (Verifying, Committing)
            | (Committing, Committed)
            | (Prepared | Executing | Verifying | Committing, RollingBack)
            | (RollingBack, RolledBack)
            | (
                Prepared | Executing | Verifying | Committing,
                RecoveryRequired
            )
    )
}

fn checksum_event(
    sequence: u64,
    timestamp: &chrono::DateTime<Utc>,
    kind: &str,
    target: &Option<String>,
    details: &serde_json::Value,
    previous_checksum: &str,
) -> Result<String> {
    let bytes = serde_json::to_vec(&(
        sequence,
        timestamp,
        kind,
        target,
        details,
        previous_checksum,
    ))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn verify_chain(events: &[TransactionEvent]) -> Result<bool> {
    let mut previous = String::new();
    for (index, event) in events.iter().enumerate() {
        if event.sequence != index as u64 + 1 || event.previous_checksum != previous {
            return Ok(false);
        }
        let expected = checksum_event(
            event.sequence,
            &event.timestamp,
            &event.kind,
            &event.target,
            &event.details,
            &event.previous_checksum,
        )?;
        if expected != event.checksum {
            return Ok(false);
        }
        previous = event.checksum.clone();
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{Transaction, TransactionState};
    use tempfile::tempdir;

    #[test]
    fn journal_is_durable_and_hash_chained_before_commit() {
        let root = tempdir().unwrap();
        let mut transaction = Transaction::new(root.path()).unwrap();
        transaction.transition(TransactionState::Executing).unwrap();
        transaction
            .record(
                "intent",
                Some("target".into()),
                serde_json::json!({"op": "copy"}),
            )
            .unwrap();
        transaction.commit().unwrap();
        let text = std::fs::read_to_string(&transaction.journal_path).unwrap();
        let events = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<super::TransactionEvent>>();
        assert_eq!(events[0].sequence, 1);
        assert_eq!(events[1].previous_checksum, events[0].checksum);
        assert_eq!(transaction.state, TransactionState::Committed);
    }

    #[test]
    fn verify_all_journals_includes_committed_transactions() {
        let root = tempdir().unwrap();
        let mut transaction = Transaction::new(root.path()).unwrap();
        transaction.commit().unwrap();
        let records = Transaction::verify_all_journals(root.path()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].state, TransactionState::Committed);
        assert!(records[0].journal_valid);
        assert!(Transaction::recover_incomplete(root.path())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn corrupted_incomplete_journal_requires_recovery() {
        let root = tempdir().unwrap();
        let transaction = Transaction::new(root.path()).unwrap();
        std::fs::write(&transaction.journal_path, "not-json\n").unwrap();
        let records = Transaction::recover_incomplete(root.path()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].state, TransactionState::RecoveryRequired);
        assert!(!records[0].journal_valid);
    }

    #[test]
    fn tampered_hash_chain_is_reported_without_replay() {
        let root = tempdir().unwrap();
        let mut transaction = Transaction::new(root.path()).unwrap();
        transaction
            .record("intent", None, serde_json::json!({"path": "safe"}))
            .unwrap();
        let mut lines = std::fs::read_to_string(&transaction.journal_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        lines[1] = lines[1].replace("safe", "tampered");
        std::fs::write(&transaction.journal_path, lines.join("\n") + "\n").unwrap();
        let records = Transaction::recover_incomplete(root.path()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].state, TransactionState::Prepared);
        assert!(!records[0].journal_valid);
    }
}

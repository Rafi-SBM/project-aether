use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    transaction::FsUndoAction,
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};

const MAX_JSONL_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_JSONL_RECORDS: usize = 100_000;

pub struct ReadJsonl;
pub struct WriteJsonl;
pub struct ReadSqlite;
pub struct ReadCsv;
pub struct WriteCsv;
pub struct CombineCsv;
pub struct JsonToCsv;
pub struct TransformRecords;
pub struct ValidateRecords;
pub struct ReadJson;
pub struct ReadToml;
pub struct WriteJson;
pub struct WriteToml;
pub struct ReadYaml;
pub struct ReadText;
pub struct WriteText;
pub struct WriteYaml;
pub struct CompareRecords;
pub struct WriteSqlite;

#[derive(Debug, Deserialize)]
struct ReadArgs {
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct WriteArgs {
    path: PathBuf,
    records: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct SqliteReadArgs {
    database: PathBuf,
    sql: String,
    #[serde(default = "default_row_limit")]
    max_rows: usize,
}

#[derive(Debug, Deserialize)]
struct CsvReadArgs {
    path: PathBuf,
    #[serde(default = "default_row_limit")]
    max_rows: usize,
}

#[derive(Debug, Deserialize)]
struct CsvWriteArgs {
    path: PathBuf,
    headers: Vec<String>,
    rows: Vec<Vec<Value>>,
}

fn validate_max_rows(max_rows: usize) -> Result<()> {
    if max_rows == 0 || max_rows > 100_000 {
        bail!("max_rows must be between 1 and 100000");
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct CsvCombineArgs {
    inputs: Vec<PathBuf>,
    output: PathBuf,
}

#[derive(Debug, Deserialize)]
struct JsonToCsvArgs {
    input: PathBuf,
    output: PathBuf,
}

#[derive(Debug, Deserialize)]
struct TransformArgs {
    records: Vec<Value>,
    #[serde(default)]
    filter: Option<FieldFilter>,
    #[serde(default)]
    sort_by: Option<String>,
    #[serde(default)]
    descending: bool,
    #[serde(default)]
    deduplicate_by: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FieldFilter {
    field: String,
    equals: Value,
}

#[derive(Debug, Deserialize)]
struct ValidateArgs {
    records: Vec<Value>,
    schema: BTreeMap<String, String>,
}
#[derive(Debug, Deserialize)]
struct StructuredReadArgs {
    path: PathBuf,
}
#[derive(Debug, Deserialize)]
struct StructuredWriteArgs {
    path: PathBuf,
    value: Value,
}
#[derive(Debug, Deserialize)]
struct CompareArgs {
    left: Vec<Value>,
    right: Vec<Value>,
}
#[derive(Debug, Deserialize)]
struct SqliteWriteArgs {
    database: PathBuf,
    statements: Vec<String>,
}

fn default_row_limit() -> usize {
    10_000
}

fn preview(
    id: String,
    summary: String,
    targets: Vec<String>,
    permissions: Vec<String>,
    risk: RiskLevel,
) -> ImpactPreview {
    ImpactPreview {
        capability: id,
        risk,
        reversibility: Reversibility::Reversible,
        summary,
        targets,
        permissions,
        estimated: BTreeMap::new(),
    }
}

#[async_trait]
impl Capability for ReadJsonl {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.read_jsonl".into(),
            version: 1,
            description: "Stream and parse newline-delimited JSON records".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ReadArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Read JSONL records from {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ReadArgs = serde_json::from_value(arguments.clone())?;
        let file = fs::File::open(&args.path)
            .with_context(|| format!("failed opening {}", args.path.display()))?;
        let mut records = Vec::new();
        let mut reader = BufReader::new(file);
        let mut line_number = 0;
        while let Some(line) = read_bounded_line(&mut reader)? {
            line_number += 1;
            if line.len() > MAX_JSONL_RECORD_BYTES {
                bail!(
                    "JSONL record {} exceeds {} bytes",
                    line_number,
                    MAX_JSONL_RECORD_BYTES
                );
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if records.len() >= MAX_JSONL_RECORDS {
                bail!("JSONL input exceeds {MAX_JSONL_RECORDS} records");
            }
            records.push(
                serde_json::from_slice::<Value>(&line)
                    .with_context(|| format!("invalid JSONL record {}", line_number))?,
            );
        }
        let mut output = StepOutput::empty();
        output.values.insert("records".into(), json!(records));
        Ok(output)
    }
}

fn read_bounded_line(reader: &mut BufReader<fs::File>) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(chunk.len(), |index| index + 1);
        if line.len().saturating_add(take) > MAX_JSONL_RECORD_BYTES + 1 {
            bail!("JSONL record exceeds {} bytes", MAX_JSONL_RECORD_BYTES);
        }
        line.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if newline.is_some() {
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

#[async_trait]
impl Capability for WriteJsonl {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.write_jsonl".into(),
            version: 1,
            description: "Write newline-delimited JSON records transactionally".into(),
            permissions: vec!["filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: WriteArgs = serde_json::from_value(arguments.clone())?;
        if args.records.is_empty() || args.records.len() > MAX_JSONL_RECORDS {
            bail!("JSONL records must contain between 1 and {MAX_JSONL_RECORDS} records");
        }
        Ok(preview(
            self.descriptor().id,
            format!(
                "Write {} JSONL records to {}",
                args.records.len(),
                args.path.display()
            ),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: WriteArgs = serde_json::from_value(arguments.clone())?;
        if args.records.is_empty() || args.records.len() > MAX_JSONL_RECORDS {
            bail!("JSONL records must contain between 1 and {MAX_JSONL_RECORDS} records");
        }
        if args.path.exists() {
            bail!("destination already exists: {}", args.path.display());
        }
        if let Some(parent) = args.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let staged = context
            .transaction
            .staging_dir
            .join(format!("jsonl-{}", uuid::Uuid::new_v4()));
        let mut file = fs::File::create(&staged)?;
        for (index, record) in args.records.iter().enumerate() {
            let bytes = serde_json::to_vec(record)
                .with_context(|| format!("failed serializing record {}", index + 1))?;
            if bytes.len() > MAX_JSONL_RECORD_BYTES {
                bail!(
                    "JSONL record {} exceeds {} bytes",
                    index + 1,
                    MAX_JSONL_RECORD_BYTES
                );
            }
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
        fs::rename(&staged, &args.path)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: args.path.clone(),
            })?;
        let mut output = StepOutput::empty();
        output
            .values
            .insert("record_count".into(), json!(args.records.len()));
        output.artifacts.push(args.path.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for ReadSqlite {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.sqlite_read".into(),
            version: 1,
            description: "Run a bounded read-only query against a local SQLite database".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: SqliteReadArgs = serde_json::from_value(arguments.clone())?;
        validate_max_rows(args.max_rows)?;
        Ok(preview(
            self.descriptor().id,
            format!("Read SQLite database {}", args.database.display()),
            vec![args.database.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: SqliteReadArgs = serde_json::from_value(arguments.clone())?;
        let statement = args.sql.trim_start().to_ascii_lowercase();
        if !(statement.starts_with("select ")
            || statement.starts_with("select\n")
            || statement.starts_with("with ")
            || statement == "select")
        {
            bail!("sqlite_read only accepts SELECT or WITH queries");
        }
        validate_max_rows(args.max_rows)?;
        let connection = rusqlite::Connection::open_with_flags(
            &args.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let mut query = connection.prepare(&args.sql)?;
        let columns = query
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut rows = query.query([])?;
        let mut values = Vec::new();
        while let Some(row) = rows.next()? {
            let mut object = serde_json::Map::new();
            for (index, column) in columns.iter().enumerate() {
                let value = row.get_ref(index)?;
                let json_value = match value {
                    rusqlite::types::ValueRef::Null => Value::Null,
                    rusqlite::types::ValueRef::Integer(value) => json!(value),
                    rusqlite::types::ValueRef::Real(value) => json!(value),
                    rusqlite::types::ValueRef::Text(value) => json!(String::from_utf8_lossy(value)),
                    rusqlite::types::ValueRef::Blob(value) => {
                        json!({"blob_hex": hex::encode(value)})
                    }
                };
                object.insert(column.clone(), json_value);
            }
            values.push(Value::Object(object));
            if values.len() == args.max_rows {
                break;
            }
        }
        let mut output = StepOutput::empty();
        let truncated = values.len() == args.max_rows;
        let row_count = values.len();
        output.values.insert("rows".into(), Value::Array(values));
        output.values.insert("columns".into(), json!(columns));
        output.values.insert("truncated".into(), json!(truncated));
        output.values.insert("row_count".into(), json!(row_count));
        Ok(output)
    }
}

#[async_trait]
impl Capability for ReadCsv {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.read_csv".into(),
            version: 1,
            description: "Stream and parse RFC 4180 CSV records".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CsvReadArgs = serde_json::from_value(arguments.clone())?;
        validate_max_rows(args.max_rows)?;
        Ok(preview(
            self.descriptor().id,
            format!("Read CSV records from {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CsvReadArgs = serde_json::from_value(arguments.clone())?;
        validate_max_rows(args.max_rows)?;
        let mut reader = csv::Reader::from_path(&args.path)?;
        let headers = reader
            .headers()?
            .iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        for record in reader.records().take(args.max_rows) {
            let record = record?;
            if record.len() != headers.len() {
                bail!(
                    "CSV record has {} fields; expected {}",
                    record.len(),
                    headers.len()
                );
            }
            let mut object = serde_json::Map::new();
            for (header, value) in headers.iter().zip(record.iter()) {
                object.insert(header.clone(), Value::String(value.to_owned()));
            }
            rows.push(Value::Object(object));
        }
        let truncated = rows.len() == args.max_rows && reader.records().next().is_some();
        let mut output = StepOutput::empty();
        output.values.insert("headers".into(), json!(headers));
        output.values.insert("rows".into(), Value::Array(rows));
        output.values.insert("truncated".into(), json!(truncated));
        Ok(output)
    }
}

#[async_trait]
impl Capability for WriteCsv {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.write_csv".into(),
            version: 1,
            description: "Write RFC 4180 CSV records transactionally".into(),
            permissions: vec!["filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CsvWriteArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!(
                "Write {} CSV rows to {}",
                args.rows.len(),
                args.path.display()
            ),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CsvWriteArgs = serde_json::from_value(arguments.clone())?;
        if args.headers.is_empty() || args.headers.iter().any(|header| header.is_empty()) {
            bail!("CSV headers cannot be empty");
        }
        if args.rows.iter().any(|row| row.len() != args.headers.len()) {
            bail!("CSV row width does not match header width");
        }
        if args.path.exists() {
            bail!("destination already exists: {}", args.path.display());
        }
        if let Some(parent) = args.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let staged = context
            .transaction
            .staging_dir
            .join(format!("csv-{}", uuid::Uuid::new_v4()));
        let file = fs::File::create(&staged)?;
        let mut writer = csv::Writer::from_writer(file);
        writer.write_record(&args.headers)?;
        for row in &args.rows {
            writer.write_record(row.iter().map(csv_value))?;
        }
        writer
            .into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        fs::rename(&staged, &args.path)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: args.path.clone(),
            })?;
        let mut output = StepOutput::empty();
        output
            .values
            .insert("row_count".into(), json!(args.rows.len()));
        output.artifacts.push(args.path.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for CombineCsv {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.combine_csv".into(),
            version: 1,
            description: "Combine bounded RFC 4180 CSV files with a shared header".into(),
            permissions: vec!["filesystem.read".into(), "filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CsvCombineArgs = serde_json::from_value(arguments.clone())?;
        if args.inputs.is_empty() || args.inputs.len() > 100 {
            bail!("inputs must contain between 1 and 100 CSV files");
        }
        if args.output.as_os_str().is_empty() {
            bail!("output path cannot be empty");
        }
        let mut targets = args
            .inputs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        targets.push(args.output.display().to_string());
        Ok(preview(
            self.descriptor().id,
            format!("Combine {} CSV files", args.inputs.len()),
            targets,
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }

    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CsvCombineArgs = serde_json::from_value(arguments.clone())?;
        if args.inputs.is_empty() || args.inputs.len() > 100 {
            bail!("inputs must contain between 1 and 100 CSV files");
        }
        if args.output.exists() {
            bail!("destination already exists: {}", args.output.display());
        }
        let mut headers: Option<Vec<String>> = None;
        let mut rows: Vec<Vec<String>> = Vec::new();
        for path in &args.inputs {
            let mut reader = csv::Reader::from_path(path)?;
            let current = reader
                .headers()?
                .iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if current.is_empty() {
                bail!("CSV input has no headers: {}", path.display());
            }
            if let Some(expected) = &headers {
                if expected != &current {
                    bail!("CSV headers differ in {}", path.display());
                }
            } else {
                headers = Some(current);
            }
            for record in reader.records() {
                let record = record?;
                if record.len() != headers.as_ref().expect("headers set").len() {
                    bail!(
                        "CSV record width does not match headers in {}",
                        path.display()
                    );
                }
                rows.push(record.iter().map(str::to_owned).collect());
                if rows.len() > 100_000 {
                    bail!("combined CSV exceeds 100000 rows");
                }
            }
        }
        let headers = headers.expect("inputs is non-empty");
        if let Some(parent) = args.output.parent() {
            fs::create_dir_all(parent)?;
        }
        let staged = context
            .transaction
            .staging_dir
            .join(format!("csv-combine-{}", uuid::Uuid::new_v4()));
        let file = fs::File::create(&staged)?;
        let mut writer = csv::Writer::from_writer(file);
        writer.write_record(&headers)?;
        for row in &rows {
            writer.write_record(row)?;
        }
        writer
            .into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        fs::rename(&staged, &args.output)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: args.output.clone(),
            })?;
        let mut output = StepOutput::empty();
        output.values.insert("headers".into(), json!(headers));
        output.values.insert("row_count".into(), json!(rows.len()));
        output
            .values
            .insert("input_count".into(), json!(args.inputs.len()));
        output.artifacts.push(args.output.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for JsonToCsv {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.json_to_csv".into(),
            version: 1,
            description: "Convert a bounded JSON array of objects to CSV transactionally".into(),
            permissions: vec!["filesystem.read".into(), "filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: JsonToCsvArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!(
                "Convert JSON {} to CSV {}",
                args.input.display(),
                args.output.display()
            ),
            vec![
                args.input.display().to_string(),
                args.output.display().to_string(),
            ],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }

    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: JsonToCsvArgs = serde_json::from_value(arguments.clone())?;
        let metadata = fs::metadata(&args.input)?;
        if metadata.len() > 16 * 1024 * 1024 {
            bail!("JSON input exceeds 16 MiB");
        }
        let parsed: Value = serde_json::from_slice(&fs::read(&args.input)?)?;
        let records = parsed
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("JSON input must be an array of objects"))?;
        if records.is_empty() || records.len() > 100_000 {
            bail!("JSON array must contain between 1 and 100000 records");
        }
        let mut headers = std::collections::BTreeSet::new();
        for record in records {
            let object = record
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("JSON records must be objects"))?;
            headers.extend(object.keys().cloned());
        }
        if headers.is_empty() {
            bail!("JSON objects must contain at least one field");
        }
        if args.output.exists() {
            bail!("destination already exists: {}", args.output.display());
        }
        if let Some(parent) = args.output.parent() {
            fs::create_dir_all(parent)?;
        }
        let headers = headers.into_iter().collect::<Vec<_>>();
        let staged = context
            .transaction
            .staging_dir
            .join(format!("json-csv-{}", uuid::Uuid::new_v4()));
        let file = fs::File::create(&staged)?;
        let mut writer = csv::Writer::from_writer(file);
        writer.write_record(&headers)?;
        for record in records {
            let object = record.as_object().expect("validated above");
            writer.write_record(
                headers
                    .iter()
                    .map(|header| object.get(header).map_or_else(String::new, csv_value)),
            )?;
        }
        writer
            .into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        fs::rename(&staged, &args.output)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: args.output.clone(),
            })?;
        let mut output = StepOutput::empty();
        output.values.insert("headers".into(), json!(headers));
        output
            .values
            .insert("row_count".into(), json!(records.len()));
        output.artifacts.push(args.output.display().to_string());
        Ok(output)
    }
}

fn csv_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

#[async_trait]
impl Capability for TransformRecords {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.transform_records".into(),
            version: 1,
            description: "Filter, sort, and deduplicate structured records deterministically"
                .into(),
            permissions: vec![],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: TransformArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Transform {} structured records", args.records.len()),
            Vec::new(),
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: TransformArgs = serde_json::from_value(arguments.clone())?;
        if args.records.len() > 100_000 {
            bail!("record input exceeds 100000 entries");
        }
        if args
            .filter
            .as_ref()
            .is_some_and(|filter| filter.field.is_empty())
            || args.sort_by.as_ref().is_some_and(String::is_empty)
            || args.deduplicate_by.as_ref().is_some_and(String::is_empty)
        {
            bail!("record operation fields cannot be empty");
        }
        let mut records = args.records;
        if let Some(filter) = args.filter {
            records.retain(|record| record.get(&filter.field) == Some(&filter.equals));
        }
        if let Some(field) = args.sort_by {
            records.sort_by(|left, right| {
                let ordering = compare_json(left.get(&field), right.get(&field));
                if args.descending {
                    ordering.reverse()
                } else {
                    ordering
                }
            });
        }
        if let Some(field) = args.deduplicate_by {
            let mut seen = std::collections::BTreeSet::new();
            records.retain(|record| {
                seen.insert(
                    record
                        .get(&field)
                        .cloned()
                        .unwrap_or(Value::Null)
                        .to_string(),
                )
            });
        }
        let mut output = StepOutput::empty();
        output
            .values
            .insert("records".into(), Value::Array(records));
        Ok(output)
    }
}

#[async_trait]
impl Capability for ValidateRecords {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.validate_records".into(),
            version: 1,
            description: "Validate records against an explicit JSON field-type schema".into(),
            permissions: vec![],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ValidateArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!(
                "Validate {} records against {} fields",
                args.records.len(),
                args.schema.len()
            ),
            Vec::new(),
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ValidateArgs = serde_json::from_value(arguments.clone())?;
        if args.records.len() > 100_000 {
            bail!("record input exceeds 100000 entries");
        }
        for expected in args.schema.values() {
            if !matches!(
                expected.as_str(),
                "string" | "number" | "integer" | "boolean" | "object" | "array" | "null"
            ) {
                bail!("unsupported schema type: {expected}");
            }
        }
        let mut errors = Vec::new();
        for (index, record) in args.records.iter().enumerate() {
            let Some(object) = record.as_object() else {
                errors.push(json!({"record": index, "error": "record is not an object"}));
                continue;
            };
            for (field, expected) in &args.schema {
                let Some(value) = object.get(field) else {
                    errors.push(json!({"record": index, "field": field, "error": "missing field"}));
                    continue;
                };
                if !matches_type(value, expected) {
                    errors.push(json!({"record": index, "field": field, "error": "type mismatch", "expected": expected}));
                }
            }
        }
        let mut output = StepOutput::empty();
        output
            .values
            .insert("valid".into(), json!(errors.is_empty()));
        output.values.insert("errors".into(), Value::Array(errors));
        Ok(output)
    }
}

#[async_trait]
impl Capability for ReadJson {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.read_json".into(),
            version: 1,
            description: "Read a bounded local JSON document".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Read JSON from {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        let metadata = fs::metadata(&args.path)?;
        if metadata.len() > 16 * 1024 * 1024 {
            bail!("JSON document exceeds 16 MiB");
        }
        let value: Value = serde_json::from_slice(&fs::read(&args.path)?)?;
        let mut output = StepOutput::empty();
        output.values.insert("value".into(), value);
        Ok(output)
    }
}

#[async_trait]
impl Capability for ReadToml {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.read_toml".into(),
            version: 1,
            description: "Read a bounded local TOML document".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Read TOML from {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        let metadata = fs::metadata(&args.path)?;
        if metadata.len() > 16 * 1024 * 1024 {
            bail!("TOML document exceeds 16 MiB");
        }
        let parsed: toml::Value = toml::from_str(&fs::read_to_string(&args.path)?)?;
        let mut output = StepOutput::empty();
        output
            .values
            .insert("value".into(), serde_json::to_value(parsed)?);
        Ok(output)
    }
}

async fn write_structured(
    context: &mut CapabilityContext<'_>,
    args: &StructuredWriteArgs,
    contents: &[u8],
) -> Result<StepOutput> {
    if args.path.exists() {
        bail!("destination already exists: {}", args.path.display());
    }
    if let Some(parent) = args.path.parent() {
        fs::create_dir_all(parent)?;
    }
    let staged = context
        .transaction
        .staging_dir
        .join(format!("structured-{}", uuid::Uuid::new_v4()));
    let mut file = fs::File::create(&staged)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(&staged, &args.path)?;
    context
        .transaction
        .register_undo(FsUndoAction::RemoveFile {
            path: args.path.clone(),
        })?;
    let mut output = StepOutput::empty();
    output.artifacts.push(args.path.display().to_string());
    Ok(output)
}

#[async_trait]
impl Capability for WriteJson {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.write_json".into(),
            version: 1,
            description: "Write a JSON document transactionally".into(),
            permissions: vec!["filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Write JSON to {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        let contents = serde_json::to_vec_pretty(&args.value)?;
        write_structured(context, &args, &contents).await
    }
}

#[async_trait]
impl Capability for WriteToml {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.write_toml".into(),
            version: 1,
            description: "Write a TOML document transactionally".into(),
            permissions: vec!["filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Write TOML to {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        let toml_value: toml::Value = serde_json::from_value(args.value.clone())
            .context("TOML output must be a table-like JSON value")?;
        let contents = toml::to_string_pretty(&toml_value)?.into_bytes();
        write_structured(context, &args, &contents).await
    }
}

#[async_trait]
impl Capability for ReadYaml {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.read_yaml".into(),
            version: 1,
            description: "Read a bounded local YAML document".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Read YAML from {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        let metadata = fs::metadata(&args.path)?;
        if metadata.len() > 16 * 1024 * 1024 {
            bail!("YAML document exceeds 16 MiB");
        }
        let parsed: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(&args.path)?)?;
        let mut output = StepOutput::empty();
        output
            .values
            .insert("value".into(), serde_json::to_value(parsed)?);
        Ok(output)
    }
}

#[async_trait]
impl Capability for ReadText {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.read_text".into(),
            version: 1,
            description: "Read a bounded UTF-8 text document".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Read text from {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredReadArgs = serde_json::from_value(arguments.clone())?;
        let metadata = fs::metadata(&args.path)?;
        if metadata.len() > 16 * 1024 * 1024 {
            bail!("text document exceeds 16 MiB");
        }
        let text =
            String::from_utf8(fs::read(&args.path)?).context("text document is not valid UTF-8")?;
        let mut output = StepOutput::empty();
        output.values.insert("text".into(), Value::String(text));
        Ok(output)
    }
}

#[async_trait]
impl Capability for WriteText {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.write_text".into(),
            version: 1,
            description: "Write a bounded UTF-8 text document transactionally".into(),
            permissions: vec!["filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        let text = args
            .value
            .as_str()
            .context("data.write_text value must be a string")?;
        if text.len() > 16 * 1024 * 1024 {
            bail!("text document exceeds 16 MiB");
        }
        Ok(preview(
            self.descriptor().id,
            format!("Write text to {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        let text = args
            .value
            .as_str()
            .context("data.write_text value must be a string")?;
        if text.len() > 16 * 1024 * 1024 {
            bail!("text document exceeds 16 MiB");
        }
        write_structured(context, &args, text.as_bytes()).await
    }
}

#[async_trait]
impl Capability for WriteYaml {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.write_yaml".into(),
            version: 1,
            description: "Write a YAML document transactionally".into(),
            permissions: vec!["filesystem.create".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!("Write YAML to {}", args.path.display()),
            vec![args.path.display().to_string()],
            self.descriptor().permissions,
            RiskLevel::Medium,
        ))
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: StructuredWriteArgs = serde_json::from_value(arguments.clone())?;
        let contents = serde_yaml::to_string(&args.value)?.into_bytes();
        write_structured(context, &args, &contents).await
    }
}

#[async_trait]
impl Capability for CompareRecords {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.compare_records".into(),
            version: 1,
            description: "Compare bounded structured record sets deterministically".into(),
            permissions: vec![],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CompareArgs = serde_json::from_value(arguments.clone())?;
        Ok(preview(
            self.descriptor().id,
            format!(
                "Compare {} records with {} records",
                args.left.len(),
                args.right.len()
            ),
            Vec::new(),
            self.descriptor().permissions,
            RiskLevel::Low,
        ))
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CompareArgs = serde_json::from_value(arguments.clone())?;
        if args.left.len() > 100_000 || args.right.len() > 100_000 {
            bail!("record input exceeds 100000 entries");
        }
        let left = args
            .left
            .into_iter()
            .map(|value| (canonical_json(&value), value))
            .collect::<BTreeMap<_, _>>();
        let right = args
            .right
            .into_iter()
            .map(|value| (canonical_json(&value), value))
            .collect::<BTreeMap<_, _>>();
        let added = right
            .keys()
            .filter(|key| !left.contains_key(*key))
            .filter_map(|key| right.get(key))
            .cloned()
            .collect::<Vec<_>>();
        let removed = left
            .keys()
            .filter(|key| !right.contains_key(*key))
            .filter_map(|key| left.get(key))
            .cloned()
            .collect::<Vec<_>>();
        let common = left
            .keys()
            .filter(|key| right.contains_key(*key))
            .filter_map(|key| left.get(key))
            .cloned()
            .collect::<Vec<_>>();
        let mut output = StepOutput::empty();
        output.values.insert("added".into(), json!(added));
        output.values.insert("removed".into(), json!(removed));
        output.values.insert("common".into(), json!(common));
        Ok(output)
    }
}

#[async_trait]
impl Capability for WriteSqlite {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "data.sqlite_write".into(),
            version: 1,
            description: "Execute bounded SQLite mutations inside a native transaction".into(),
            permissions: vec!["filesystem.modify".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: SqliteWriteArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Irreversible,
            summary: format!(
                "Execute {} SQLite statements in {}",
                args.statements.len(),
                args.database.display()
            ),
            targets: vec![args.database.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: SqliteWriteArgs = serde_json::from_value(arguments.clone())?;
        if args.statements.is_empty() || args.statements.len() > 100 {
            bail!("SQLite write requires 1 to 100 statements");
        }
        for statement in &args.statements {
            if statement.trim().is_empty() || statement.len() > 1_048_576 {
                bail!("SQLite statement is empty or exceeds 1 MiB");
            }
            if contains_forbidden_sql_keyword(statement) {
                bail!("SQLite statement is not permitted");
            }
        }
        let connection = rusqlite::Connection::open(&args.database)?;
        let transaction = connection.unchecked_transaction()?;
        let mut rows_affected = 0_u64;
        for statement in &args.statements {
            transaction.execute_batch(statement)?;
            rows_affected = rows_affected.saturating_add(transaction.query_row(
                "SELECT changes()",
                [],
                |row| row.get::<_, u64>(0),
            )?);
        }
        transaction.commit()?;
        let mut output = StepOutput::empty();
        output
            .values
            .insert("statement_count".into(), json!(args.statements.len()));
        output
            .values
            .insert("rows_affected".into(), json!(rows_affected));
        Ok(output)
    }
}

/// Detects SQLite control statements without treating text literals, quoted
/// identifiers, or comments as executable keywords. This is intentionally a
/// small lexical guard; SQLite remains the parser and transaction authority.
fn contains_forbidden_sql_keyword(statement: &str) -> bool {
    let bytes = statement.as_bytes();
    let mut index = 0;
    let mut token = String::new();
    let flush = |token: &mut String| {
        let forbidden = matches!(
            token.as_str(),
            "attach" | "pragma" | "load_extension" | "vacuum"
        );
        token.clear();
        forbidden
    };
    while index < bytes.len() {
        match bytes[index] {
            b'\'' | b'"' | b'`' | b'[' => {
                if flush(&mut token) {
                    return true;
                }
                let closing = if bytes[index] == b'[' {
                    b']'
                } else {
                    bytes[index]
                };
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == closing {
                        if index + 1 < bytes.len() && bytes[index + 1] == closing {
                            index += 2;
                            continue;
                        }
                        index += 1;
                        break;
                    }
                    index += 1;
                }
            }
            b'-' if index + 1 < bytes.len() && bytes[index + 1] == b'-' => {
                if flush(&mut token) {
                    return true;
                }
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if index + 1 < bytes.len() && bytes[index + 1] == b'*' => {
                if flush(&mut token) {
                    return true;
                }
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
            }
            byte if byte.is_ascii_alphanumeric() || byte == b'_' => {
                token.push((byte as char).to_ascii_lowercase());
                index += 1;
            }
            _ => {
                if flush(&mut token) {
                    return true;
                }
                index += 1;
            }
        }
    }
    flush(&mut token)
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(object) => {
            let mut ordered = BTreeMap::new();
            for (key, value) in object {
                ordered.insert(key, canonical_json(value));
            }
            serde_json::to_string(&ordered).unwrap_or_default()
        }
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        _ => value.to_string(),
    }
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn compare_json(left: Option<&Value>, right: Option<&Value>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (left, right) {
        (Some(Value::Number(a)), Some(Value::Number(b))) => a
            .as_f64()
            .partial_cmp(&b.as_f64())
            .unwrap_or(Ordering::Equal),
        (Some(Value::String(a)), Some(Value::String(b))) => a.cmp(b),
        (Some(Value::Bool(a)), Some(Value::Bool(b))) => a.cmp(b),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => a.to_string().cmp(&b.to_string()),
    }
}

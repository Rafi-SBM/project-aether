use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    transaction::FsUndoAction,
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};

const MAX_DISCOVERED_FILES: usize = 10_000;
const MAX_BATCH_ITEMS: usize = 100;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const MAX_ARCHIVE_BYTES: u64 = 1 << 30;

pub struct ScanDirectory;

#[derive(Debug, Deserialize)]
struct ScanArgs {
    directory: PathBuf,
    #[serde(default)]
    include_hidden: bool,
}

#[async_trait]
impl Capability for ScanDirectory {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "filesystem.scan".into(),
            version: 1,
            description: "Recursively scan a local directory".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ScanArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Scan {} without modifying files", args.directory.display()),
            targets: vec![args.directory.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ScanArgs = serde_json::from_value(arguments.clone())?;
        let mut files = Vec::new();
        for entry in WalkDir::new(&args.directory).follow_links(false) {
            let entry = entry?;
            if entry.file_type().is_file() {
                if !args.include_hidden && is_hidden(entry.path()) {
                    continue;
                }
                if files.len() >= MAX_DISCOVERED_FILES {
                    anyhow::bail!("directory scan exceeds {MAX_DISCOVERED_FILES} files");
                }
                files.push(entry.path().display().to_string());
            }
        }
        let mut output = StepOutput::empty();
        output.values.insert("files".into(), json!(files));
        output
            .messages
            .push(format!("Discovered {} files", files.len()));
        Ok(output)
    }
}

pub struct FindDuplicates;
pub struct HashFile;
pub struct VerifyFile;
pub struct VerifyBatch;
pub struct CompareDirectories;
pub struct Metadata;
pub struct FindFiles;

pub struct CopyFile;
pub struct CopyBatch;
pub struct MoveFile;
pub struct MoveBatch;
pub struct RenameFile;
pub struct CreateDirectory;
pub struct CreateDirectoryBatch;
pub struct QuarantineFile;
pub struct DeleteFile;
pub struct DeleteBatch;
pub struct RestoreFile;
pub struct RestoreBatch;
pub struct CreateArchive;
pub struct ExtractArchive;

#[derive(Debug, Deserialize, Serialize)]
struct FileTransferArgs {
    source: PathBuf,
    destination: PathBuf,
    #[serde(default)]
    expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CopyBatchArgs {
    items: Vec<FileTransferArgs>,
}

#[derive(Debug, Deserialize, Serialize)]
struct QuarantineArgs {
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct PathBatchArgs {
    items: Vec<QuarantineArgs>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RestoreArgs {
    quarantine_id: String,
    destination: PathBuf,
}

#[derive(Debug, Deserialize)]
struct RestoreBatchArgs {
    items: Vec<RestoreArgs>,
}

#[derive(Debug, Deserialize, Serialize)]
struct DirectoryArgs {
    directory: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
struct DirectoryBatchArgs {
    items: Vec<DirectoryArgs>,
}

#[derive(Debug, Deserialize)]
struct HashArgs {
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct VerifyArgs {
    path: PathBuf,
    expected_sha256: String,
}

#[derive(Debug, Deserialize)]
struct VerifyBatchArgs {
    items: Vec<VerifyArgs>,
}

#[derive(Debug, Deserialize)]
struct CompareDirectoriesArgs {
    left: PathBuf,
    right: PathBuf,
}

#[derive(Debug, Deserialize)]
struct MetadataArgs {
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct FindArgs {
    directory: PathBuf,
    #[serde(default)]
    name_contains: Option<String>,
    #[serde(default)]
    min_size_bytes: Option<u64>,
    #[serde(default)]
    max_size_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ArchiveArgs {
    source: PathBuf,
    archive: PathBuf,
}

#[derive(Debug, Deserialize)]
struct ExtractArgs {
    archive: PathBuf,
    destination: PathBuf,
}

macro_rules! descriptor {
    ($id:literal, $description:literal, [$($permission:literal),*]) => { CapabilityDescriptor { id: $id.into(), version: 1, description: $description.into(), permissions: vec![$($permission.into()),*], platforms: vec!["linux".into(), "windows".into(), "macos".into()] } };
}

#[async_trait]
impl Capability for HashFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.hash",
            "Compute a SHA-256 hash for one file",
            ["filesystem.read"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: HashArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Hash {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: HashArgs = serde_json::from_value(arguments.clone())?;
        validate_regular_file(&args.path)?;
        let mut output = StepOutput::empty();
        output
            .values
            .insert("sha256".into(), json!(sha256_file(&args.path)?));
        output.artifacts.push(args.path.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for VerifyFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.verify",
            "Verify a file against an expected SHA-256 hash",
            ["filesystem.read"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: VerifyArgs = serde_json::from_value(arguments.clone())?;
        if args.expected_sha256.len() != 64
            || !args
                .expected_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            anyhow::bail!("expected_sha256 must be a 64-character hexadecimal digest");
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Verify {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: VerifyArgs = serde_json::from_value(arguments.clone())?;
        validate_regular_file(&args.path)?;
        let actual = sha256_file(&args.path)?;
        if !actual.eq_ignore_ascii_case(&args.expected_sha256) {
            anyhow::bail!("file hash verification failed for {}", args.path.display());
        }
        let mut output = StepOutput::empty();
        output.values.insert("verified".into(), json!(true));
        output.values.insert("sha256".into(), json!(actual));
        output.artifacts.push(args.path.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for VerifyBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.verify_batch",
            "Verify a bounded batch of files against SHA-256 hashes",
            ["filesystem.read"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: VerifyBatchArgs = serde_json::from_value(arguments.clone())?;
        if args.items.is_empty() || args.items.len() > 100 {
            anyhow::bail!("filesystem verification batch requires 1 to 100 items");
        }
        let mut targets = Vec::with_capacity(args.items.len());
        for item in &args.items {
            if item.expected_sha256.len() != 64
                || !item
                    .expected_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                anyhow::bail!("expected_sha256 must be a 64-character hexadecimal digest");
            }
            targets.push(item.path.display().to_string());
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Verify {} files", args.items.len()),
            targets,
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: VerifyBatchArgs = serde_json::from_value(arguments.clone())?;
        let mut results = Vec::with_capacity(args.items.len());
        for item in args.items {
            let result = (|| -> Result<Value> {
                validate_regular_file(&item.path)?;
                let actual = sha256_file(&item.path)?;
                if !actual.eq_ignore_ascii_case(&item.expected_sha256) {
                    anyhow::bail!("file hash verification failed");
                }
                Ok(json!({"path": item.path, "verified": true, "sha256": actual}))
            })();
            match result {
                Ok(value) => results.push(value),
                Err(error) => results.push(
                    json!({"path": item.path, "verified": false, "error": error.to_string()}),
                ),
            }
        }
        let mut output = StepOutput::empty();
        output
            .values
            .insert("results".into(), Value::Array(results));
        Ok(output)
    }
}

#[async_trait]
impl Capability for CompareDirectories {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.compare_directories",
            "Compare two directories by relative file paths and SHA-256",
            ["filesystem.read"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CompareDirectoriesArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!(
                "Compare {} and {}",
                args.left.display(),
                args.right.display()
            ),
            targets: vec![
                args.left.display().to_string(),
                args.right.display().to_string(),
            ],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CompareDirectoriesArgs = serde_json::from_value(arguments.clone())?;
        let collect = |root: &PathBuf| -> Result<BTreeMap<String, String>> {
            let mut files = BTreeMap::new();
            for entry in WalkDir::new(root).follow_links(false) {
                let entry = entry?;
                if entry.file_type().is_file() {
                    if files.len() >= MAX_DISCOVERED_FILES {
                        anyhow::bail!("directory comparison exceeds {MAX_DISCOVERED_FILES} files");
                    }
                    let relative = entry.path().strip_prefix(root)?.display().to_string();
                    files.insert(relative, sha256_file(&entry.path().to_path_buf())?);
                }
            }
            Ok(files)
        };
        let left = collect(&args.left)?;
        let right = collect(&args.right)?;
        let mut differences = Vec::new();
        for path in left.keys().chain(right.keys()) {
            if left.get(path) != right.get(path) {
                differences.push(path.clone());
            }
        }
        differences.sort();
        differences.dedup();
        let mut output = StepOutput::empty();
        output
            .values
            .insert("equal".into(), json!(differences.is_empty()));
        output
            .values
            .insert("differences".into(), json!(differences));
        Ok(output)
    }
}

#[async_trait]
impl Capability for Metadata {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.metadata",
            "Read metadata for one filesystem path",
            ["filesystem.read"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: MetadataArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Informational,
            reversibility: Reversibility::Reversible,
            summary: format!("Read metadata for {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: MetadataArgs = serde_json::from_value(arguments.clone())?;
        let metadata = fs::symlink_metadata(&args.path)?;
        let modified_unix_ms = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis() as u64);
        let mut output = StepOutput::empty();
        output.values.insert("path".into(), json!(args.path));
        output
            .values
            .insert("is_file".into(), json!(metadata.file_type().is_file()));
        output
            .values
            .insert("is_directory".into(), json!(metadata.file_type().is_dir()));
        output.values.insert(
            "is_symlink".into(),
            json!(metadata.file_type().is_symlink()),
        );
        output
            .values
            .insert("size_bytes".into(), json!(metadata.len()));
        output
            .values
            .insert("modified_unix_ms".into(), json!(modified_unix_ms));
        Ok(output)
    }
}

#[async_trait]
impl Capability for FindFiles {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.find",
            "Find files by name and size",
            ["filesystem.read"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: FindArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Find files under {}", args.directory.display()),
            targets: vec![args.directory.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: FindArgs = serde_json::from_value(arguments.clone())?;
        if args
            .min_size_bytes
            .zip(args.max_size_bytes)
            .is_some_and(|(min, max)| min > max)
        {
            anyhow::bail!("min_size_bytes cannot exceed max_size_bytes");
        }
        let mut files = Vec::new();
        for entry in WalkDir::new(&args.directory).follow_links(false) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            if args
                .name_contains
                .as_ref()
                .is_some_and(|needle| !name.contains(needle))
            {
                continue;
            }
            let size = entry.metadata()?.len();
            if args.min_size_bytes.is_some_and(|min| size < min)
                || args.max_size_bytes.is_some_and(|max| size > max)
            {
                continue;
            }
            if files.len() >= MAX_DISCOVERED_FILES {
                anyhow::bail!("file search exceeds {MAX_DISCOVERED_FILES} matching files");
            }
            files.push(entry.path().display().to_string());
        }
        files.sort();
        let mut output = StepOutput::empty();
        output.values.insert("files".into(), json!(files));
        Ok(output)
    }
}

#[async_trait]
impl Capability for CreateDirectory {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.create_directory",
            "Create one empty directory",
            ["filesystem.create"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: DirectoryArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Create directory {}", args.directory.display()),
            targets: vec![args.directory.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: DirectoryArgs = serde_json::from_value(arguments.clone())?;
        if args.directory.exists() {
            anyhow::bail!("directory already exists: {}", args.directory.display());
        }
        fs::create_dir(&args.directory)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveDirectory {
                path: args.directory.clone(),
            })?;
        let mut output = StepOutput::empty();
        output.artifacts.push(args.directory.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for CreateDirectoryBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.create_directory_batch",
            "Create up to 100 empty directories transactionally",
            ["filesystem.create"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: DirectoryBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_directory_batch(&args)?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Create {} directories", args.items.len()),
            targets: args
                .items
                .iter()
                .map(|item| item.directory.display().to_string())
                .collect(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: DirectoryBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_directory_batch(&args)?;
        let mut results = Vec::with_capacity(args.items.len());
        for item in args.items {
            let output = CreateDirectory
                .execute(context, &serde_json::to_value(&item)?)
                .await?;
            results.push(serde_json::to_value(output)?);
        }
        let mut output = StepOutput::empty();
        output.values.insert("results".into(), json!(results));
        Ok(output)
    }
}

fn validate_directory_batch(args: &DirectoryBatchArgs) -> Result<()> {
    if args.items.is_empty() || args.items.len() > MAX_BATCH_ITEMS {
        anyhow::bail!("create_directory_batch requires between 1 and {MAX_BATCH_ITEMS} items");
    }
    let mut directories = BTreeSet::new();
    for item in &args.items {
        if !directories.insert(lexical_path_key(&item.directory)) {
            anyhow::bail!("create_directory_batch contains a duplicate directory");
        }
    }
    Ok(())
}

async fn transfer_preview(
    arguments: &Value,
    capability: CapabilityDescriptor,
    operation: &str,
) -> Result<ImpactPreview> {
    let args: FileTransferArgs = serde_json::from_value(arguments.clone())?;
    Ok(ImpactPreview {
        capability: capability.id,
        risk: RiskLevel::Medium,
        reversibility: Reversibility::Reversible,
        summary: format!(
            "{operation} {} to {} with content verification",
            args.source.display(),
            args.destination.display()
        ),
        targets: vec![
            args.source.display().to_string(),
            args.destination.display().to_string(),
        ],
        permissions: capability.permissions,
        estimated: BTreeMap::new(),
    })
}

fn validate_regular_file(path: &PathBuf) -> Result<()> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        anyhow::bail!("only regular files are supported: {}", path.display());
    }
    Ok(())
}

fn validate_hash(path: &PathBuf, expected: &Option<String>) -> Result<String> {
    let actual = sha256_file(path)?;
    if expected
        .as_ref()
        .is_some_and(|expected| expected != &actual)
    {
        anyhow::bail!(
            "source changed or hash does not match for {}",
            path.display()
        );
    }
    Ok(actual)
}

#[async_trait]
impl Capability for CopyFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.copy",
            "Copy one file through a transaction staging area",
            ["filesystem.read", "filesystem.create"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        transfer_preview(arguments, self.descriptor(), "Copy").await
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: FileTransferArgs = serde_json::from_value(arguments.clone())?;
        validate_regular_file(&args.source)?;
        if args.destination.exists() {
            anyhow::bail!("destination already exists: {}", args.destination.display());
        }
        let before = validate_hash(&args.source, &args.expected_sha256)?;
        fs::create_dir_all(
            args.destination
                .parent()
                .context("destination has no parent")?,
        )?;
        let staged = context
            .transaction
            .staging_dir
            .join(format!("copy-{}", uuid::Uuid::new_v4()));
        fs::copy(&args.source, &staged)?;
        if sha256_file(&staged)? != before {
            anyhow::bail!("staged copy verification failed");
        }
        fs::rename(&staged, &args.destination)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: args.destination.clone(),
            })?;
        let mut output = StepOutput::empty();
        output.values.insert("sha256".into(), json!(before));
        output
            .artifacts
            .push(args.destination.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for CopyBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.copy_batch",
            "Copy up to 100 files transactionally with per-item verification",
            ["filesystem.read", "filesystem.create"]
        )
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CopyBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_copy_batch(&args)?;
        let mut targets = Vec::with_capacity(args.items.len() * 2);
        for item in args.items {
            targets.push(item.source.display().to_string());
            targets.push(item.destination.display().to_string());
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Reversible,
            summary: format!("Copy {} files transactionally", targets.len() / 2),
            targets,
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CopyBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_copy_batch(&args)?;
        let mut results = Vec::with_capacity(args.items.len());
        for item in args.items {
            let output = CopyFile
                .execute(context, &serde_json::to_value(&item)?)
                .await?;
            results.push(serde_json::to_value(output)?);
        }
        let mut output = StepOutput::empty();
        output.values.insert("results".into(), json!(results));
        Ok(output)
    }
}

fn validate_copy_batch(args: &CopyBatchArgs) -> Result<()> {
    if args.items.is_empty() || args.items.len() > MAX_BATCH_ITEMS {
        anyhow::bail!("copy_batch requires between 1 and {MAX_BATCH_ITEMS} items");
    }
    let mut destinations = BTreeSet::new();
    for item in &args.items {
        if item.source == item.destination {
            anyhow::bail!("copy_batch source and destination must differ");
        }
        if !destinations.insert(lexical_path_key(&item.destination)) {
            anyhow::bail!("copy_batch contains duplicate destination");
        }
    }
    Ok(())
}

#[async_trait]
impl Capability for MoveFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.move",
            "Move one file with hash verification and rollback",
            ["filesystem.read", "filesystem.move"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        transfer_preview(arguments, self.descriptor(), "Move").await
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: FileTransferArgs = serde_json::from_value(arguments.clone())?;
        move_file_execute(context, &args).await
    }
}

#[async_trait]
impl Capability for MoveBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.move_batch",
            "Move up to 100 files transactionally with per-item verification",
            ["filesystem.read", "filesystem.move"]
        )
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: CopyBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_copy_batch(&args)?;
        let mut targets = Vec::with_capacity(args.items.len() * 2);
        for item in args.items {
            targets.push(item.source.display().to_string());
            targets.push(item.destination.display().to_string());
        }
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Reversible,
            summary: format!("Move {} files transactionally", targets.len() / 2),
            targets,
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: CopyBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_copy_batch(&args)?;
        let mut results = Vec::with_capacity(args.items.len());
        for item in args.items {
            let output = MoveFile
                .execute(context, &serde_json::to_value(&item)?)
                .await?;
            results.push(serde_json::to_value(output)?);
        }
        let mut output = StepOutput::empty();
        output.values.insert("results".into(), json!(results));
        Ok(output)
    }
}

#[async_trait]
impl Capability for RenameFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.rename",
            "Rename one file with hash verification and rollback",
            ["filesystem.read", "filesystem.move"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        transfer_preview(arguments, self.descriptor(), "Rename").await
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: FileTransferArgs = serde_json::from_value(arguments.clone())?;
        move_file_execute(context, &args).await
    }
}

async fn move_file_execute(
    context: &mut CapabilityContext<'_>,
    args: &FileTransferArgs,
) -> Result<StepOutput> {
    validate_regular_file(&args.source)?;
    if args.destination.exists() {
        anyhow::bail!("destination already exists: {}", args.destination.display());
    }
    let hash = validate_hash(&args.source, &args.expected_sha256)?;
    fs::create_dir_all(
        args.destination
            .parent()
            .context("destination has no parent")?,
    )?;
    fs::rename(&args.source, &args.destination)?;
    if sha256_file(&args.destination)? != hash {
        anyhow::bail!("moved file verification failed");
    }
    context.transaction.register_undo(FsUndoAction::Rename {
        from: args.destination.clone(),
        to: args.source.clone(),
    })?;
    let mut output = StepOutput::empty();
    output.values.insert("sha256".into(), json!(hash));
    output
        .artifacts
        .push(args.destination.display().to_string());
    Ok(output)
}

#[async_trait]
impl Capability for QuarantineFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.quarantine",
            "Move a file to Aether quarantine instead of deleting it",
            ["filesystem.delete"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: QuarantineArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Reversible,
            summary: format!("Quarantine {}", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: QuarantineArgs = serde_json::from_value(arguments.clone())?;
        validate_regular_file(&args.path)?;
        let id = uuid::Uuid::new_v4().to_string();
        let destination = context.config.quarantine_dir.join(&id);
        fs::rename(&args.path, &destination)?;
        context.transaction.register_undo(FsUndoAction::Rename {
            from: destination.clone(),
            to: args.path.clone(),
        })?;
        let metadata_path = context.config.quarantine_dir.join(format!("{id}.json"));
        let metadata = serde_json::to_vec(
            &json!({"original_path": args.path, "sha256": sha256_file(&destination)?}),
        )?;
        fs::write(&metadata_path, &metadata)?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: metadata_path,
            })?;
        let mut output = StepOutput::empty();
        output.values.insert("quarantine_id".into(), json!(id));
        Ok(output)
    }
}

#[async_trait]
impl Capability for DeleteFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.delete",
            "Remove a file through reversible quarantine",
            ["filesystem.delete"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: QuarantineArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Reversible,
            summary: format!("Remove {} into reversible quarantine", args.path.display()),
            targets: vec![args.path.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        Capability::execute(&QuarantineFile, context, arguments).await
    }
}

#[async_trait]
impl Capability for DeleteBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.delete_batch",
            "Quarantine up to 100 files transactionally",
            ["filesystem.delete"]
        )
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: PathBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_path_batch(&args)?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Reversible,
            summary: format!("Quarantine {} files", args.items.len()),
            targets: args
                .items
                .iter()
                .map(|item| item.path.display().to_string())
                .collect(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: PathBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_path_batch(&args)?;
        let mut results = Vec::with_capacity(args.items.len());
        for item in args.items {
            let output = QuarantineFile
                .execute(context, &serde_json::to_value(&item)?)
                .await?;
            results.push(serde_json::to_value(output)?);
        }
        let mut output = StepOutput::empty();
        output.values.insert("results".into(), json!(results));
        Ok(output)
    }
}

fn validate_path_batch(args: &PathBatchArgs) -> Result<()> {
    if args.items.is_empty() || args.items.len() > MAX_BATCH_ITEMS {
        anyhow::bail!("delete_batch requires between 1 and {MAX_BATCH_ITEMS} items");
    }
    let mut paths = BTreeSet::new();
    for item in &args.items {
        if !paths.insert(lexical_path_key(&item.path)) {
            anyhow::bail!("delete_batch contains duplicate path");
        }
    }
    Ok(())
}

#[async_trait]
impl Capability for RestoreFile {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.restore",
            "Restore a quarantined file to a chosen unused destination",
            ["filesystem.create"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: RestoreArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Reversible,
            summary: format!(
                "Restore quarantine entry {} to {}",
                args.quarantine_id,
                args.destination.display()
            ),
            targets: vec![args.destination.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: RestoreArgs = serde_json::from_value(arguments.clone())?;
        let source = context.config.quarantine_dir.join(&args.quarantine_id);
        validate_regular_file(&source)?;
        if args.destination.exists() {
            anyhow::bail!("destination already exists: {}", args.destination.display());
        }
        fs::create_dir_all(
            args.destination
                .parent()
                .context("destination has no parent")?,
        )?;
        let metadata_path = context
            .config
            .quarantine_dir
            .join(format!("{}.json", args.quarantine_id));
        let metadata = fs::read(&metadata_path).ok();
        fs::rename(&source, &args.destination)?;
        context.transaction.register_undo(FsUndoAction::Rename {
            from: args.destination.clone(),
            to: source,
        })?;
        if let Some(contents) = metadata {
            fs::remove_file(&metadata_path)?;
            context.transaction.register_undo(FsUndoAction::WriteFile {
                path: metadata_path,
                contents,
            })?;
        }
        let mut output = StepOutput::empty();
        output
            .artifacts
            .push(args.destination.display().to_string());
        Ok(output)
    }
}

#[async_trait]
impl Capability for RestoreBatch {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.restore_batch",
            "Restore up to 100 quarantined files transactionally",
            ["filesystem.create"]
        )
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: RestoreBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_restore_batch(&args)?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Reversible,
            summary: format!("Restore {} quarantined files", args.items.len()),
            targets: args
                .items
                .iter()
                .map(|item| item.destination.display().to_string())
                .collect(),
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: RestoreBatchArgs = serde_json::from_value(arguments.clone())?;
        validate_restore_batch(&args)?;
        let mut results = Vec::with_capacity(args.items.len());
        for item in args.items {
            let output = RestoreFile
                .execute(context, &serde_json::to_value(&item)?)
                .await?;
            results.push(serde_json::to_value(output)?);
        }
        let mut output = StepOutput::empty();
        output.values.insert("results".into(), json!(results));
        Ok(output)
    }
}

fn validate_restore_batch(args: &RestoreBatchArgs) -> Result<()> {
    if args.items.is_empty() || args.items.len() > MAX_BATCH_ITEMS {
        anyhow::bail!("restore_batch requires between 1 and {MAX_BATCH_ITEMS} items");
    }
    let mut destinations = BTreeSet::new();
    for item in &args.items {
        if item.quarantine_id.is_empty()
            || !destinations.insert(lexical_path_key(&item.destination))
        {
            anyhow::bail!("restore_batch contains an invalid or duplicate item");
        }
    }
    Ok(())
}

fn lexical_path_key(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
        }
    }
    normalized
}

#[async_trait]
impl Capability for CreateArchive {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.archive",
            "Create a deterministic tar archive",
            ["filesystem.read", "filesystem.create"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ArchiveArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Medium,
            reversibility: Reversibility::Reversible,
            summary: format!(
                "Archive {} into {}",
                args.source.display(),
                args.archive.display()
            ),
            targets: vec![
                args.source.display().to_string(),
                args.archive.display().to_string(),
            ],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ArchiveArgs = serde_json::from_value(arguments.clone())?;
        if !args.source.is_dir() {
            anyhow::bail!("archive source must be a directory")
        }
        let mut entry_count = 0_usize;
        let mut archive_bytes = 0_u64;
        for entry in WalkDir::new(&args.source).follow_links(false) {
            let entry = entry?;
            entry_count += 1;
            if entry_count > MAX_ARCHIVE_ENTRIES {
                anyhow::bail!("archive source contains more than {MAX_ARCHIVE_ENTRIES} entries");
            }
            if entry.file_type().is_file() {
                archive_bytes = archive_bytes.saturating_add(entry.metadata()?.len());
                if archive_bytes > MAX_ARCHIVE_BYTES {
                    anyhow::bail!("archive source exceeds {MAX_ARCHIVE_BYTES} bytes");
                }
            }
        }
        if args.archive.exists() {
            anyhow::bail!("archive already exists: {}", args.archive.display())
        }
        if let Some(parent) = args.archive.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&args.archive)?;
        let mut builder = tar::Builder::new(file);
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &args.source)?;
        builder.finish()?;
        context
            .transaction
            .register_undo(FsUndoAction::RemoveFile {
                path: args.archive.clone(),
            })?;
        let mut output = StepOutput::empty();
        output.artifacts.push(args.archive.display().to_string());
        output
            .values
            .insert("sha256".into(), json!(sha256_file(&args.archive)?));
        Ok(output)
    }
}

#[async_trait]
impl Capability for ExtractArchive {
    fn descriptor(&self) -> CapabilityDescriptor {
        descriptor!(
            "filesystem.extract",
            "Safely extract a tar archive",
            ["filesystem.read", "filesystem.create"]
        )
    }
    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ExtractArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::High,
            reversibility: Reversibility::Reversible,
            summary: format!(
                "Extract {} into {}",
                args.archive.display(),
                args.destination.display()
            ),
            targets: vec![
                args.archive.display().to_string(),
                args.destination.display().to_string(),
            ],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }
    async fn execute(
        &self,
        context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ExtractArgs = serde_json::from_value(arguments.clone())?;
        validate_regular_file(&args.archive)?;
        fs::create_dir_all(&args.destination)?;
        let file = File::open(&args.archive)?;
        let mut archive = tar::Archive::new(file);
        let mut created = Vec::new();
        let mut entry_count = 0_usize;
        let mut expanded_bytes = 0_u64;
        for entry in archive.entries()? {
            entry_count += 1;
            if entry_count > MAX_ARCHIVE_ENTRIES {
                anyhow::bail!("archive contains more than {MAX_ARCHIVE_ENTRIES} entries");
            }
            let mut entry = entry?;
            let path = entry.path()?.into_owned();
            if path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                anyhow::bail!("archive contains unsafe path: {}", path.display());
            }
            let entry_type = entry.header().entry_type();
            if entry_type.is_symlink() || entry_type.is_hard_link() {
                anyhow::bail!("archive links are not allowed: {}", path.display());
            }
            let target = args.destination.join(&path);
            if entry_type.is_dir() {
                fs::create_dir_all(&target)?;
                created.push(FsUndoAction::RemoveDirectory { path: target });
            } else if entry_type.is_file() {
                let size = entry.header().size()?;
                expanded_bytes = expanded_bytes.saturating_add(size);
                if expanded_bytes > MAX_ARCHIVE_BYTES {
                    anyhow::bail!("archive expands beyond {MAX_ARCHIVE_BYTES} bytes");
                }
                if target.exists() {
                    anyhow::bail!("archive would overwrite {}", target.display());
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                entry.unpack(&target)?;
                created.push(FsUndoAction::RemoveFile { path: target });
            } else {
                anyhow::bail!("unsupported archive entry: {}", path.display());
            }
        }
        for action in created {
            context.transaction.register_undo(action)?;
        }
        let mut output = StepOutput::empty();
        output
            .artifacts
            .push(args.destination.display().to_string());
        Ok(output)
    }
}

#[derive(Debug, Deserialize)]
struct DuplicateArgs {
    directory: PathBuf,
}

#[async_trait]
impl Capability for FindDuplicates {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "filesystem.find_duplicates".into(),
            version: 1,
            description: "Find exact duplicate files using size and SHA-256".into(),
            permissions: vec!["filesystem.read".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: DuplicateArgs = serde_json::from_value(arguments.clone())?;
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!(
                "Hash files under {} and report exact duplicates",
                args.directory.display()
            ),
            targets: vec![args.directory.display().to_string()],
            permissions: self.descriptor().permissions,
            estimated: BTreeMap::new(),
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: DuplicateArgs = serde_json::from_value(arguments.clone())?;
        let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
        for entry in WalkDir::new(&args.directory).follow_links(false) {
            let entry = entry?;
            if entry.file_type().is_file() {
                let discovered: usize = by_size.values().map(Vec::len).sum();
                if discovered >= MAX_DISCOVERED_FILES {
                    anyhow::bail!("duplicate scan exceeds {MAX_DISCOVERED_FILES} files");
                }
                let metadata = entry.metadata()?;
                by_size
                    .entry(metadata.len())
                    .or_default()
                    .push(entry.path().to_owned());
            }
        }

        let mut by_hash: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for paths in by_size.into_values().filter(|paths| paths.len() > 1) {
            for path in paths {
                let hash = sha256_file(&path)?;
                by_hash
                    .entry(hash)
                    .or_default()
                    .push(path.display().to_string());
            }
        }
        by_hash.retain(|_, paths| paths.len() > 1);

        let duplicate_bytes: u64 = by_hash
            .values()
            .map(|paths| {
                let size = paths
                    .first()
                    .and_then(|path| std::fs::metadata(path).ok())
                    .map(|meta| meta.len())
                    .unwrap_or(0);
                size.saturating_mul(paths.len().saturating_sub(1) as u64)
            })
            .sum();

        let mut output = StepOutput::empty();
        output.values.insert("groups".into(), json!(by_hash));
        output
            .values
            .insert("recoverable_bytes".into(), json!(duplicate_bytes));
        output.messages.push(format!(
            "Found {} duplicate groups with {} potentially recoverable bytes",
            by_hash.len(),
            duplicate_bytes
        ));
        Ok(output)
    }
}

fn sha256_file(path: &PathBuf) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("failed opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn is_hidden(path: &std::path::Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.starts_with('.'))
        .unwrap_or(false)
}

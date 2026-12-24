mod data;
mod development;
mod document;
mod filesystem;
mod media;
mod network;
mod process;

use crate::capability::CapabilityRegistry;
use data::{
    CombineCsv, CompareRecords, JsonToCsv, ReadCsv, ReadJson, ReadJsonl, ReadSqlite, ReadText,
    ReadToml, ReadYaml, TransformRecords, ValidateRecords, WriteCsv, WriteJson, WriteJsonl,
    WriteSqlite, WriteText, WriteToml, WriteYaml,
};
use development::{DiscoverCommand, GitStatus, SearchRepository, TestCommand};
use document::{ExtractText, Metadata as DocumentMetadata, SearchText};
use filesystem::{
    CompareDirectories, CopyBatch, CopyFile, CreateArchive, CreateDirectory, CreateDirectoryBatch,
    DeleteBatch, DeleteFile, ExtractArchive, FindDuplicates, FindFiles, HashFile, Metadata,
    MoveBatch, MoveFile, QuarantineFile, RenameFile, RestoreBatch, RestoreFile, ScanDirectory,
    VerifyBatch, VerifyFile,
};
use media::{Convert, ConvertBatch, Probe};
use network::{CheckConnectivity, ResolveDns};

pub(crate) fn validate_media_format(format: &str) -> anyhow::Result<()> {
    media::validate_format(format)
}

pub(crate) fn validate_media_dimensions(
    width: Option<u32>,
    height: Option<u32>,
) -> anyhow::Result<()> {
    media::validate_dimensions(width, height)
}
use process::{InspectResources, ListPorts, ListProcesses, RunProcess};

pub fn builtin_registry() -> CapabilityRegistry {
    let mut registry = CapabilityRegistry::default();
    registry.register(ScanDirectory);
    registry.register(FindDuplicates);
    registry.register(HashFile);
    registry.register(VerifyFile);
    registry.register(VerifyBatch);
    registry.register(CompareDirectories);
    registry.register(FindFiles);
    registry.register(Metadata);
    registry.register(CopyFile);
    registry.register(CopyBatch);
    registry.register(CreateDirectory);
    registry.register(CreateDirectoryBatch);
    registry.register(MoveFile);
    registry.register(MoveBatch);
    registry.register(RenameFile);
    registry.register(QuarantineFile);
    registry.register(DeleteFile);
    registry.register(DeleteBatch);
    registry.register(RestoreFile);
    registry.register(RestoreBatch);
    registry.register(CreateArchive);
    registry.register(ExtractArchive);
    registry.register(RunProcess);
    registry.register(ListProcesses);
    registry.register(ListPorts);
    registry.register(InspectResources);
    registry.register(ReadJsonl);
    registry.register(WriteJsonl);
    registry.register(ReadSqlite);
    registry.register(ReadCsv);
    registry.register(CombineCsv);
    registry.register(JsonToCsv);
    registry.register(WriteCsv);
    registry.register(TransformRecords);
    registry.register(ValidateRecords);
    registry.register(ReadJson);
    registry.register(ReadToml);
    registry.register(WriteJson);
    registry.register(WriteToml);
    registry.register(ReadYaml);
    registry.register(ReadText);
    registry.register(WriteText);
    registry.register(ExtractText);
    registry.register(SearchText);
    registry.register(DocumentMetadata);
    registry.register(WriteYaml);
    registry.register(CompareRecords);
    registry.register(WriteSqlite);
    registry.register(GitStatus);
    registry.register(SearchRepository);
    registry.register(DiscoverCommand);
    registry.register(TestCommand);
    registry.register(Probe);
    registry.register(Convert);
    registry.register(ConvertBatch);
    registry.register(ResolveDns);
    registry.register(CheckConnectivity);
    registry
}

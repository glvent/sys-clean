use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::Serialize;

use super::exclusions::Exclusions;
use crate::network::types::{NetworkCategory, NetworkReport, NetworkSeverity};
use crate::processes::types::{ProcessCategory, ProcessReport, ProcessSeverity};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    Json,
    Markdown,
    Both,
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub min_size_mb: u64,
    pub max_depth: Option<usize>,
    pub include_hidden: bool,
    pub hash_duplicates: bool,
    pub no_default_excludes: bool,
    pub extra_excludes: Vec<String>,
    pub output_format: OutputFormat,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            min_size_mb: 10,
            max_depth: None,
            include_hidden: false,
            hash_duplicates: false,
            no_default_excludes: false,
            extra_excludes: Vec::new(),
            output_format: OutputFormat::Json,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProgressStats {
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub candidates_found: usize,
    pub skipped_paths: u64,
    pub errors: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProgressEvent {
    Started {
        root: String,
    },
    Scanning {
        path: String,
        stats: ProgressStats,
    },
    Hashing {
        path: String,
        stats: ProgressStats,
    },
    Ranking {
        stats: ProgressStats,
    },
    ScanComplete {
        stats: ProgressStats,
    },
    WritingReport {
        format: OutputFormat,
    },
    Done {
        stats: ProgressStats,
    },
    NetworkProbing {
        kind: &'static str,
    },
    NetworkFinding {
        category: NetworkCategory,
        severity: NetworkSeverity,
    },
    ProcessProbing {
        kind: &'static str,
    },
    ProcessFinding {
        category: ProcessCategory,
        severity: ProcessSeverity,
    },
}

pub trait ProgressSink {
    fn on_event(&mut self, event: ProgressEvent);
}

#[derive(Default)]
pub struct NullProgress;

impl ProgressSink for NullProgress {
    fn on_event(&mut self, _event: ProgressEvent) {}
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateCategory {
    TempOrCache,
    LogOrDump,
    Installer,
    Archive,
    DuplicateCandidate,
    LargeFile,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    LowRiskCleanup,
    ReviewRecommended,
    Informational,
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanupCandidate {
    pub path: String,
    pub size_bytes: u64,
    pub created_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub extension: Option<String>,
    pub attributes: Vec<String>,
    pub category: CandidateCategory,
    pub risk_tier: RiskTier,
    pub confidence: u8,
    pub reasons: Vec<String>,
    pub suggested_action: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanError {
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportSummary {
    pub total_files_scanned: u64,
    pub bytes_scanned: u64,
    pub skipped_paths: u64,
    pub access_denied_count: u64,
    pub top_categories: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanupReport {
    pub generated_at: DateTime<Utc>,
    pub host: String,
    pub scan_roots: Vec<String>,
    pub exclusions: Exclusions,
    pub summary: ReportSummary,
    pub candidates: Vec<CleanupCandidate>,
    pub errors: Vec<ScanError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes: Option<ProcessReport>,
}

pub(crate) fn progress_stats(
    files_scanned: u64,
    bytes_scanned: u64,
    candidates_found: usize,
    skipped_paths: u64,
    errors: usize,
) -> ProgressStats {
    ProgressStats {
        files_scanned,
        bytes_scanned,
        candidates_found,
        skipped_paths,
        errors: errors as u64,
    }
}

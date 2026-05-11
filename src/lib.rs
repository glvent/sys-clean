mod analyze;
mod model;
pub mod network;
pub mod processes;
mod report;
mod scan;
mod sys_cmd;
mod util;

pub use analyze::analyze_path;
pub use model::exclusions::{Exclusions, default_exclusions};
pub use model::types::{
    CandidateCategory, CleanupCandidate, CleanupReport, NullProgress, OutputFormat, ProgressEvent,
    ProgressSink, ProgressStats, ReportSummary, RiskTier, ScanError, ScanOptions,
};
pub use report::{
    build_report, empty_report, format_markdown, report_progress_stats, write_report,
};
pub use scan::{scan_root, scan_root_with_progress};

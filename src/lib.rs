use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use clap::ValueEnum;
use globset::{Glob, GlobSetBuilder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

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
    Started { root: String },
    Scanning { path: String, stats: ProgressStats },
    Hashing { path: String, stats: ProgressStats },
    Ranking { stats: ProgressStats },
    ScanComplete { stats: ProgressStats },
    WritingReport { format: OutputFormat },
    Done { stats: ProgressStats },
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
}

#[derive(Clone, Debug, Serialize)]
pub struct Exclusions {
    patterns: Vec<String>,
}

#[derive(Clone, Debug)]
struct FileRecord {
    path: String,
    size_bytes: u64,
    file_name: String,
    extension: Option<String>,
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
    hash: Option<String>,
}

impl Exclusions {
    pub fn new(patterns: Vec<String>) -> Self {
        Self { patterns }
    }

    pub fn is_excluded(&self, path: impl AsRef<str>) -> bool {
        let normalized_path = normalize_path_text(path.as_ref());
        self.patterns
            .iter()
            .map(|pattern| normalize_path_text(pattern))
            .any(|pattern| {
                normalized_path == pattern
                    || normalized_path.starts_with(&format!("{pattern}/"))
                    || glob_excludes_path(&pattern, &normalized_path)
            })
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn extend(&mut self, patterns: impl IntoIterator<Item = String>) {
        self.patterns.extend(patterns);
    }
}

pub fn default_exclusions() -> Exclusions {
    Exclusions::new(vec![
        r"C:\Windows".into(),
        r"C:\Program Files".into(),
        r"C:\Program Files (x86)".into(),
        r"C:\System Volume Information".into(),
        r"C:\Recovery".into(),
        r"C:\$Windows.~BT".into(),
        r"C:\$WinREAgent".into(),
        r"C:\Config.Msi".into(),
        r"C:\Windows.old\Windows".into(),
    ])
}

pub fn analyze_path(
    path: impl AsRef<str>,
    size_bytes: u64,
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
) -> Option<CleanupCandidate> {
    let path = path.as_ref();
    let normalized = normalize_path_text(path);
    let extension = Path::new(path)
        .extension()
        .and_then(OsStr::to_str)
        .map(|value| value.to_ascii_lowercase());
    let age_days = modified
        .and_then(|time| SystemTime::now().duration_since(time).ok())
        .map(|duration| duration.as_secs() / 86_400);
    let size_mb = size_bytes / (1024 * 1024);

    let mut reasons = Vec::new();
    let (category, risk_tier, confidence, suggested_action) =
        if is_temp_or_cache_path(&normalized, &extension) {
            reasons
                .push("Path is in a Temp, cache, or disposable application data location".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::TempOrCache,
                RiskTier::LowRiskCleanup,
                90,
                "Remove after closing related applications or using the app's cleanup control"
                    .into(),
            )
        } else if is_log_or_dump_path(&normalized, &extension) {
            reasons
                .push("Path or extension indicates logs, crash dumps, or diagnostic output".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::LogOrDump,
                RiskTier::LowRiskCleanup,
                85,
                "Remove if no longer needed for troubleshooting".into(),
            )
        } else if is_installer(&extension) {
            reasons.push("File extension indicates an installer package".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::Installer,
                RiskTier::ReviewRecommended,
                78,
                "Review whether the installer can be downloaded again before removing".into(),
            )
        } else if is_archive(&extension) {
            reasons.push("File extension indicates an archive".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::Archive,
                RiskTier::ReviewRecommended,
                70,
                "Review archive contents and backups before removing".into(),
            )
        } else if size_mb >= 512 {
            reasons.push(format!("Large file: {size_mb} MB"));
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::LargeFile,
                RiskTier::Informational,
                55,
                "Review manually; size alone is not evidence that this is removable".into(),
            )
        } else {
            return None;
        };

    Some(CleanupCandidate {
        path: path.to_string(),
        size_bytes,
        created_at: created.map(system_time_to_utc),
        modified_at: modified.map(system_time_to_utc),
        extension,
        attributes: Vec::new(),
        category,
        risk_tier,
        confidence,
        reasons,
        suggested_action,
    })
}

pub fn scan_root(root: impl AsRef<Path>, options: &ScanOptions) -> Result<CleanupReport> {
    let mut progress = NullProgress;
    scan_root_with_progress(root, options, &mut progress)
}

pub fn scan_root_with_progress(
    root: impl AsRef<Path>,
    options: &ScanOptions,
    progress: &mut impl ProgressSink,
) -> Result<CleanupReport> {
    let root = root.as_ref();
    let mut exclusions = if options.no_default_excludes {
        Exclusions::new(Vec::new())
    } else {
        default_exclusions()
    };
    exclusions.extend(options.extra_excludes.clone());

    let mut candidates = Vec::new();
    let mut file_records = Vec::new();
    let mut errors = Vec::new();
    let mut total_files_scanned = 0;
    let mut bytes_scanned = 0;
    let skipped_paths = Cell::new(0);
    let min_size_bytes = options.min_size_mb.saturating_mul(1024 * 1024);
    let root_string = path_to_report_string(root);
    progress.on_event(ProgressEvent::Started {
        root: root_string.clone(),
    });

    let mut walker = WalkDir::new(root).follow_links(false);
    if let Some(max_depth) = options.max_depth {
        walker = walker.max_depth(max_depth);
    }

    let filter_exclusions = exclusions.clone();
    let include_hidden = options.include_hidden;
    for entry in walker.into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let path_text = path_to_report_string(entry.path());
        if filter_exclusions.is_excluded(&path_text) {
            skipped_paths.set(skipped_paths.get() + 1);
            return false;
        }
        if !include_hidden && is_hidden(entry.path(), entry) {
            skipped_paths.set(skipped_paths.get() + 1);
            return false;
        }
        true
    }) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let path = error
                    .path()
                    .map(path_to_report_string)
                    .unwrap_or_else(|| "<unknown>".into());
                if error.to_string().to_ascii_lowercase().contains("denied") {
                    errors.push(ScanError {
                        path,
                        message: "access denied".into(),
                    });
                } else {
                    errors.push(ScanError {
                        path,
                        message: error.to_string(),
                    });
                }
                progress.on_event(ProgressEvent::Scanning {
                    path: "<error>".into(),
                    stats: progress_stats(
                        total_files_scanned,
                        bytes_scanned,
                        candidates.len(),
                        skipped_paths.get(),
                        errors.len(),
                    ),
                });
                continue;
            }
        };

        let path_text = path_to_report_string(entry.path());
        if !entry.file_type().is_file() {
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(ScanError {
                    path: path_text.clone(),
                    message: error.to_string(),
                });
                progress.on_event(ProgressEvent::Scanning {
                    path: path_text,
                    stats: progress_stats(
                        total_files_scanned,
                        bytes_scanned,
                        candidates.len(),
                        skipped_paths.get(),
                        errors.len(),
                    ),
                });
                continue;
            }
        };

        let size = metadata.len();
        total_files_scanned += 1;
        bytes_scanned += size;

        if size < min_size_bytes {
            continue;
        }

        let extension = entry
            .path()
            .extension()
            .and_then(OsStr::to_str)
            .map(|value| value.to_ascii_lowercase());
        let created = metadata.created().ok();
        let modified = metadata.modified().ok();
        let hash = if options.hash_duplicates {
            progress.on_event(ProgressEvent::Hashing {
                path: path_text.clone(),
                stats: progress_stats(
                    total_files_scanned,
                    bytes_scanned,
                    candidates.len(),
                    skipped_paths.get(),
                    errors.len(),
                ),
            });
            hash_file(entry.path()).ok()
        } else {
            None
        };
        file_records.push(FileRecord {
            path: path_text.clone(),
            size_bytes: size,
            file_name: entry.file_name().to_string_lossy().to_ascii_lowercase(),
            extension,
            created,
            modified,
            hash,
        });

        if let Some(mut candidate) = analyze_path(&path_text, size, created, modified) {
            candidate.attributes = metadata_attributes(entry.path(), &metadata);
            candidates.push(candidate);
        }
        progress.on_event(ProgressEvent::Scanning {
            path: path_text,
            stats: progress_stats(
                total_files_scanned,
                bytes_scanned,
                candidates.len(),
                skipped_paths.get(),
                errors.len(),
            ),
        });
    }

    candidates.extend(duplicate_candidates(&file_records, options.hash_duplicates));
    let stats = progress_stats(
        total_files_scanned,
        bytes_scanned,
        candidates.len(),
        skipped_paths.get(),
        errors.len(),
    );
    progress.on_event(ProgressEvent::Ranking {
        stats: stats.clone(),
    });
    progress.on_event(ProgressEvent::ScanComplete {
        stats: stats.clone(),
    });

    Ok(build_report_with_skipped(
        vec![root_string],
        exclusions,
        candidates,
        errors,
        total_files_scanned,
        bytes_scanned,
        skipped_paths.get(),
    ))
}

pub fn report_progress_stats(report: &CleanupReport) -> ProgressStats {
    progress_stats(
        report.summary.total_files_scanned,
        report.summary.bytes_scanned,
        report.candidates.len(),
        report.summary.skipped_paths,
        report.errors.len(),
    )
}

fn progress_stats(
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

pub fn build_report(
    scan_roots: Vec<String>,
    exclusions: Exclusions,
    candidates: Vec<CleanupCandidate>,
    errors: Vec<ScanError>,
    total_files_scanned: u64,
    bytes_scanned: u64,
) -> CleanupReport {
    build_report_with_skipped(
        scan_roots,
        exclusions,
        candidates,
        errors,
        total_files_scanned,
        bytes_scanned,
        0,
    )
}

fn build_report_with_skipped(
    scan_roots: Vec<String>,
    exclusions: Exclusions,
    mut candidates: Vec<CleanupCandidate>,
    errors: Vec<ScanError>,
    total_files_scanned: u64,
    bytes_scanned: u64,
    skipped_paths: u64,
) -> CleanupReport {
    candidates.sort_by(|left, right| {
        left.risk_tier
            .cmp(&right.risk_tier)
            .then_with(|| right.size_bytes.cmp(&left.size_bytes))
    });

    let mut top_categories = BTreeMap::new();
    for candidate in &candidates {
        let key = serde_json::to_value(&candidate.category)
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "unknown".into());
        *top_categories.entry(key).or_insert(0) += 1;
    }

    let access_denied_count = errors
        .iter()
        .filter(|error| error.message.to_ascii_lowercase().contains("denied"))
        .count() as u64;

    CleanupReport {
        generated_at: Utc::now(),
        host: hostname::get()
            .ok()
            .and_then(|host| host.into_string().ok())
            .unwrap_or_else(|| "unknown".into()),
        scan_roots,
        exclusions,
        summary: ReportSummary {
            total_files_scanned,
            bytes_scanned,
            skipped_paths,
            access_denied_count,
            top_categories,
        },
        candidates,
        errors,
    }
}

pub fn format_markdown(report: &CleanupReport) -> String {
    let mut output = String::new();
    output.push_str("# Filesystem Cleanup Audit\n\n");
    output.push_str(&format!("- Generated: {}\n", report.generated_at));
    output.push_str(&format!("- Host: {}\n", report.host));
    output.push_str(&format!(
        "- Files scanned: {}\n",
        report.summary.total_files_scanned
    ));
    output.push_str(&format!(
        "- Bytes scanned: {}\n\n",
        report.summary.bytes_scanned
    ));
    output.push_str("| Risk | Category | Size | Path | Evidence |\n");
    output.push_str("| --- | --- | ---: | --- | --- |\n");
    for candidate in &report.candidates {
        let reasons = candidate.reasons.join("; ").replace('|', "/");
        output.push_str(&format!(
            "| {:?} | {:?} | {} | `{}` | {} |\n",
            candidate.risk_tier, candidate.category, candidate.size_bytes, candidate.path, reasons
        ));
    }
    output
        .replace("LowRiskCleanup", "low_risk_cleanup")
        .replace("ReviewRecommended", "review_recommended")
        .replace("Informational", "informational")
        .replace("TempOrCache", "temp_or_cache")
        .replace("LogOrDump", "log_or_dump")
        .replace("LargeFile", "large_file")
        .replace("DuplicateCandidate", "duplicate_candidate")
        .replace("Installer", "installer")
        .replace("Archive", "archive")
}

pub fn write_report(
    report: &CleanupReport,
    format: OutputFormat,
    out: Option<&Path>,
) -> Result<()> {
    match out {
        Some(path) => {
            write_report_to_path(report, format, path)?;
            Ok(())
        }
        None => {
            let paths = write_report_to_path(report, format, Path::new("."))?;
            println!(
                "Report written: {}",
                paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(())
        }
    }
}

fn write_report_to_path(
    report: &CleanupReport,
    format: OutputFormat,
    out: &Path,
) -> Result<Vec<PathBuf>> {
    let looks_like_dir = out.extension().is_none();
    if looks_like_dir {
        fs::create_dir_all(out)
            .with_context(|| format!("create output directory {}", out.display()))?;
    }

    let mut written_paths = Vec::new();
    match format {
        OutputFormat::Json => {
            let path = output_file(out, looks_like_dir, "fs-cleanup-audit.json");
            fs::write(&path, serde_json::to_vec_pretty(report)?)?;
            written_paths.push(path);
        }
        OutputFormat::Markdown => {
            let path = output_file(out, looks_like_dir, "fs-cleanup-audit.md");
            fs::write(&path, format_markdown(report))?;
            written_paths.push(path);
        }
        OutputFormat::Both => {
            let json_path = output_file(out, looks_like_dir, "fs-cleanup-audit.json");
            fs::write(&json_path, serde_json::to_vec_pretty(report)?)?;
            written_paths.push(json_path);

            let markdown_path = output_file(out, looks_like_dir, "fs-cleanup-audit.md");
            fs::write(&markdown_path, format_markdown(report))?;
            written_paths.push(markdown_path);
        }
    }
    Ok(written_paths)
}

fn output_file(out: &Path, is_dir: bool, default_name: &str) -> PathBuf {
    if is_dir {
        out.join(default_name)
    } else {
        out.to_path_buf()
    }
}

fn normalize_path_text(path: &str) -> String {
    path.replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn glob_excludes_path(pattern: &str, normalized_path: &str) -> bool {
    if !pattern.contains(['*', '?', '[', ']']) {
        return false;
    }

    let mut builder = GlobSetBuilder::new();
    let exact = Glob::new(pattern);
    let descendants = Glob::new(&format!("{pattern}/**"));
    match (exact, descendants) {
        (Ok(exact), Ok(descendants)) => {
            builder.add(exact);
            builder.add(descendants);
            builder
                .build()
                .map(|set| set.is_match(normalized_path))
                .unwrap_or(false)
        }
        _ => false,
    }
}

fn path_to_report_string(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn system_time_to_utc(time: SystemTime) -> DateTime<Utc> {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    DateTime::<Utc>::from(UNIX_EPOCH + duration)
}

fn is_temp_or_cache_path(normalized: &str, extension: &Option<String>) -> bool {
    normalized.contains("/temp/")
        || normalized.ends_with("/temp")
        || normalized.contains("/tmp/")
        || normalized.contains("/cache/")
        || normalized.contains("/caches/")
        || normalized.contains("/temporary internet files/")
        || matches!(
            extension.as_deref(),
            Some("tmp") | Some("temp") | Some("cache")
        )
}

fn is_log_or_dump_path(normalized: &str, extension: &Option<String>) -> bool {
    normalized.contains("/crashdumps/")
        || normalized.contains("/logs/")
        || normalized.contains("/log/")
        || matches!(
            extension.as_deref(),
            Some("log") | Some("dmp") | Some("etl")
        )
}

fn is_installer(extension: &Option<String>) -> bool {
    matches!(
        extension.as_deref(),
        Some("exe") | Some("msi") | Some("msix") | Some("msixbundle") | Some("appx")
    )
}

fn is_archive(extension: &Option<String>) -> bool {
    matches!(
        extension.as_deref(),
        Some("zip") | Some("7z") | Some("rar") | Some("tar") | Some("gz") | Some("iso")
    )
}

fn duplicate_candidates(records: &[FileRecord], use_hash: bool) -> Vec<CleanupCandidate> {
    let mut groups: BTreeMap<String, Vec<&FileRecord>> = BTreeMap::new();
    for record in records {
        let key = if use_hash {
            record
                .hash
                .as_ref()
                .map(|hash| format!("hash:{}:{}", record.size_bytes, hash))
                .unwrap_or_else(|| format!("metadata:{}:{}", record.file_name, record.size_bytes))
        } else {
            format!("metadata:{}:{}", record.file_name, record.size_bytes)
        };
        groups.entry(key).or_default().push(record);
    }

    let mut candidates = Vec::new();
    for group in groups.values().filter(|group| group.len() > 1) {
        for record in group {
            let evidence = if use_hash && record.hash.is_some() {
                "Another scanned file has the same SHA-256 hash and size"
            } else {
                "Another scanned file has the same file name and size"
            };
            candidates.push(CleanupCandidate {
                path: record.path.clone(),
                size_bytes: record.size_bytes,
                created_at: record.created.map(system_time_to_utc),
                modified_at: record.modified.map(system_time_to_utc),
                extension: record.extension.clone(),
                attributes: Vec::new(),
                category: CandidateCategory::DuplicateCandidate,
                risk_tier: RiskTier::ReviewRecommended,
                confidence: if use_hash && record.hash.is_some() {
                    92
                } else {
                    65
                },
                reasons: vec![evidence.into()],
                suggested_action:
                    "Compare locations and keep the authoritative copy before removing duplicates"
                        .into(),
            });
        }
    }
    candidates
}

fn hash_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("hash {}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

fn is_hidden(path: &Path, entry: &walkdir::DirEntry) -> bool {
    if entry
        .file_name()
        .to_str()
        .is_some_and(|name| name.starts_with('.'))
    {
        return true;
    }
    is_windows_hidden(path)
}

#[cfg(windows)]
fn is_windows_hidden(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    fs::metadata(path)
        .map(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_windows_hidden(_path: &Path) -> bool {
    false
}

fn metadata_attributes(path: &Path, metadata: &fs::Metadata) -> Vec<String> {
    let mut attributes = Vec::new();
    if metadata.permissions().readonly() {
        attributes.push("readonly".into());
    }
    if is_windows_hidden_path(path) {
        attributes.push("hidden".into());
    }
    attributes
}

#[cfg(windows)]
fn is_windows_hidden_path(path: &Path) -> bool {
    is_windows_hidden(path)
}

#[cfg(not(windows))]
fn is_windows_hidden_path(_path: &Path) -> bool {
    false
}

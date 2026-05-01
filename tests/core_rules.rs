use std::fs;
use std::time::{Duration, SystemTime};

use fs_cleanup_auditor::{
    CandidateCategory, OutputFormat, ProgressEvent, ProgressSink, RiskTier, ScanOptions,
    analyze_path, build_report, default_exclusions, format_markdown, scan_root,
    scan_root_with_progress,
};

#[derive(Default)]
struct RecordingProgress {
    events: Vec<ProgressEvent>,
}

impl ProgressSink for RecordingProgress {
    fn on_event(&mut self, event: ProgressEvent) {
        self.events.push(event);
    }
}

#[test]
fn default_exclusions_protect_windows_and_program_files() {
    let exclusions = default_exclusions();

    assert!(exclusions.is_excluded(r"C:\Windows\System32\kernel32.dll"));
    assert!(exclusions.is_excluded(r"C:\Program Files\App\app.exe"));
    assert!(exclusions.is_excluded(r"C:\Program Files (x86)\App\app.exe"));
    assert!(exclusions.is_excluded(r"C:\System Volume Information\tracking.log"));
    assert!(!exclusions.is_excluded(r"C:\Users\Gvent\Downloads\installer.exe"));
}

#[test]
fn exclusions_support_glob_patterns_for_custom_rules() {
    let exclusions = fs_cleanup_auditor::Exclusions::new(vec![r"C:\Users\*\Downloads".into()]);

    assert!(exclusions.is_excluded(r"C:\Users\Gvent\Downloads\old.zip"));
    assert!(!exclusions.is_excluded(r"C:\Users\Gvent\Desktop\old.zip"));
}

#[test]
fn cache_and_temp_paths_are_low_risk_cleanup_candidates() {
    let candidate = analyze_path(
        r"C:\Users\Gvent\AppData\Local\Temp\leftover.tmp",
        12 * 1024 * 1024,
        Some(SystemTime::now() - Duration::from_secs(14 * 24 * 60 * 60)),
        Some(SystemTime::now() - Duration::from_secs(14 * 24 * 60 * 60)),
    )
    .expect("temp file should be a cleanup candidate");

    assert_eq!(candidate.category, CandidateCategory::TempOrCache);
    assert_eq!(candidate.risk_tier, RiskTier::LowRiskCleanup);
    assert!(candidate.confidence >= 80);
    assert!(
        candidate
            .reasons
            .iter()
            .any(|reason| reason.contains("Temp"))
    );
}

#[test]
fn stale_installer_downloads_require_review() {
    let candidate = analyze_path(
        r"C:\Users\Gvent\Downloads\driver-installer.msi",
        250 * 1024 * 1024,
        Some(SystemTime::now() - Duration::from_secs(120 * 24 * 60 * 60)),
        Some(SystemTime::now() - Duration::from_secs(120 * 24 * 60 * 60)),
    )
    .expect("old installer should be surfaced");

    assert_eq!(candidate.category, CandidateCategory::Installer);
    assert_eq!(candidate.risk_tier, RiskTier::ReviewRecommended);
    assert!(
        candidate
            .reasons
            .iter()
            .any(|reason| reason.contains("installer"))
    );
    assert!(
        candidate
            .reasons
            .iter()
            .any(|reason| reason.contains("120 days"))
    );
}

#[test]
fn large_unknown_files_are_informational_only() {
    let candidate = analyze_path(
        r"C:\Users\Gvent\Videos\capture.raw",
        5 * 1024 * 1024 * 1024,
        Some(SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60)),
        Some(SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60)),
    )
    .expect("large file should be surfaced");

    assert_eq!(candidate.category, CandidateCategory::LargeFile);
    assert_eq!(candidate.risk_tier, RiskTier::Informational);
    assert!(candidate.suggested_action.contains("Review"));
}

#[test]
fn report_serializes_for_agent_consumption() {
    let report = build_report(
        vec![r"C:\Users\Gvent".into()],
        default_exclusions(),
        vec![
            analyze_path(
                r"C:\Users\Gvent\Downloads\old.zip",
                90 * 1024 * 1024,
                Some(SystemTime::now() - Duration::from_secs(90 * 24 * 60 * 60)),
                Some(SystemTime::now() - Duration::from_secs(90 * 24 * 60 * 60)),
            )
            .unwrap(),
        ],
        Vec::new(),
        3,
        128 * 1024 * 1024,
    );

    let json = serde_json::to_value(&report).expect("report should serialize");

    assert!(json.get("generated_at").is_some());
    assert_eq!(json["scan_roots"][0], r"C:\Users\Gvent");
    assert_eq!(json["summary"]["total_files_scanned"], 3);
    assert_eq!(json["candidates"][0]["risk_tier"], "review_recommended");
}

#[test]
fn markdown_output_contains_ranked_candidates() {
    let report = build_report(
        vec![r"C:\Users\Gvent".into()],
        default_exclusions(),
        vec![
            analyze_path(
                r"C:\Users\Gvent\AppData\Local\CrashDumps\app.dmp",
                300 * 1024 * 1024,
                Some(SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60)),
                Some(SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60)),
            )
            .unwrap(),
        ],
        Vec::new(),
        1,
        300 * 1024 * 1024,
    );

    let markdown = format_markdown(&report);

    assert!(markdown.contains("# Filesystem Cleanup Audit"));
    assert!(markdown.contains("low_risk_cleanup"));
    assert!(markdown.contains("CrashDumps"));
}

#[test]
fn fixture_scan_collects_metadata_without_reading_file_contents() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let cache_dir = temp_dir.path().join("Users/Gvent/AppData/Local/Temp");
    fs::create_dir_all(&cache_dir).expect("cache dir");
    fs::write(cache_dir.join("stale.tmp"), vec![0_u8; 2 * 1024 * 1024]).expect("fixture file");

    let report = scan_root(
        temp_dir.path(),
        &ScanOptions {
            min_size_mb: 1,
            output_format: OutputFormat::Json,
            ..ScanOptions::default()
        },
    )
    .expect("scan should complete");

    assert_eq!(report.summary.total_files_scanned, 1);
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(
        report.candidates[0].category,
        CandidateCategory::TempOrCache
    );
    assert!(report.errors.is_empty());
}

#[test]
fn fixture_scan_flags_duplicate_name_and_size_by_metadata() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let downloads = temp_dir.path().join("Users/Gvent/Downloads");
    let desktop = temp_dir.path().join("Users/Gvent/Desktop");
    fs::create_dir_all(&downloads).expect("downloads dir");
    fs::create_dir_all(&desktop).expect("desktop dir");
    fs::write(
        downloads.join("archive-copy.zip"),
        vec![1_u8; 2 * 1024 * 1024],
    )
    .expect("first duplicate fixture");
    fs::write(
        desktop.join("archive-copy.zip"),
        vec![1_u8; 2 * 1024 * 1024],
    )
    .expect("second duplicate fixture");

    let report = scan_root(
        temp_dir.path(),
        &ScanOptions {
            min_size_mb: 1,
            output_format: OutputFormat::Json,
            ..ScanOptions::default()
        },
    )
    .expect("scan should complete");

    let duplicate = report
        .candidates
        .iter()
        .find(|candidate| candidate.category == CandidateCategory::DuplicateCandidate)
        .expect("duplicate metadata candidate");

    assert_eq!(duplicate.risk_tier, RiskTier::ReviewRecommended);
    assert!(
        duplicate
            .reasons
            .iter()
            .any(|reason| reason.contains("same file name and size"))
    );
}

#[test]
fn scan_emits_progress_events_without_changing_report_schema() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let cache_dir = temp_dir.path().join("Users/Gvent/AppData/Local/Temp");
    fs::create_dir_all(&cache_dir).expect("cache dir");
    fs::write(cache_dir.join("stale.tmp"), vec![0_u8; 2 * 1024 * 1024]).expect("fixture file");

    let mut progress = RecordingProgress::default();
    let report = scan_root_with_progress(
        temp_dir.path(),
        &ScanOptions {
            min_size_mb: 1,
            output_format: OutputFormat::Json,
            ..ScanOptions::default()
        },
        &mut progress,
    )
    .expect("scan should complete");

    assert_eq!(report.summary.total_files_scanned, 1);
    assert!(
        progress
            .events
            .iter()
            .any(|event| matches!(event, ProgressEvent::Started { .. }))
    );
    assert!(progress.events.iter().any(|event| matches!(
        event,
        ProgressEvent::Scanning {
            stats,
            ..
        } if stats.files_scanned == 1
    )));
    assert!(progress.events.iter().any(
        |event| matches!(event, ProgressEvent::Ranking { stats } if stats.candidates_found == 1)
    ));
    assert!(progress.events.iter().any(|event| matches!(
        event,
        ProgressEvent::ScanComplete { stats } if stats.files_scanned == 1
    )));

    let json = serde_json::to_value(&report).expect("report should serialize");
    assert!(json.get("progress").is_none());
}

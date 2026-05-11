use std::fs;
use std::path::Path;

use sys_clean::{
    CandidateCategory, OutputFormat, ProgressEvent, ProgressSink, ScanOptions, scan_root,
    scan_root_with_progress,
};

fn base_options() -> ScanOptions {
    ScanOptions {
        min_size_mb: 0,
        max_depth: None,
        include_hidden: false,
        hash_duplicates: false,
        no_default_excludes: true,
        extra_excludes: Vec::new(),
        output_format: OutputFormat::Json,
    }
}

fn write_payload(path: &Path, bytes: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parents");
    }
    fs::write(path, vec![0_u8; bytes]).expect("write fixture");
}

#[test]
fn dot_prefixed_files_are_skipped_unless_include_hidden_set() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write_payload(&root.join(".cache.tmp"), 1024 * 1024);

    let report = scan_root(root, &base_options()).expect("scan default");
    assert!(
        report.candidates.is_empty(),
        "expected hidden file to be skipped: {:?}",
        report.candidates,
    );

    let mut options = base_options();
    options.include_hidden = true;
    let report = scan_root(root, &options).expect("scan with hidden");
    assert_eq!(
        report.candidates.len(),
        1,
        "expected exactly one candidate: {:?}",
        report.candidates,
    );
    assert_eq!(
        report.candidates[0].category,
        CandidateCategory::TempOrCache
    );
}

#[test]
fn max_depth_caps_traversal() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    let nested = root.join("a/b/c/d/deep.tmp");
    write_payload(&nested, 1024 * 1024);

    let mut shallow = base_options();
    shallow.max_depth = Some(2);
    let report = scan_root(root, &shallow).expect("shallow scan");
    assert_eq!(
        report.summary.total_files_scanned, 0,
        "max-depth 2 should not reach 4-deep file",
    );

    let mut deep = base_options();
    deep.max_depth = Some(5);
    let report = scan_root(root, &deep).expect("deep scan");
    assert_eq!(
        report.summary.total_files_scanned, 1,
        "max-depth 5 should reach 4-deep file",
    );
}

#[test]
fn exclude_glob_skips_subtrees() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write_payload(&root.join("Downloads/old.tmp"), 1024 * 1024);
    write_payload(&root.join("Documents/report.tmp"), 1024 * 1024);

    let mut options = base_options();
    options.extra_excludes = vec!["**/Downloads/**".into()];
    let report = scan_root(root, &options).expect("scan with exclude");

    let paths: Vec<&str> = report
        .candidates
        .iter()
        .map(|candidate| candidate.path.as_str())
        .collect();
    assert!(
        paths
            .iter()
            .all(|path| !path.to_ascii_lowercase().contains("downloads")),
        "expected Downloads to be excluded, got {paths:?}",
    );
    assert!(
        paths
            .iter()
            .any(|path| path.to_ascii_lowercase().contains("documents")),
        "expected Documents fixture to remain: {paths:?}",
    );
}

#[test]
fn hash_duplicates_finds_byte_identical_files_with_different_names() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    let payload = vec![7_u8; 2 * 1024 * 1024];
    fs::write(root.join("a.bin"), &payload).expect("write a");
    fs::write(root.join("b.bin"), &payload).expect("write b");

    let mut options = base_options();
    options.hash_duplicates = true;
    let report = scan_root(root, &options).expect("scan with hashing");

    let duplicates: Vec<_> = report
        .candidates
        .iter()
        .filter(|candidate| candidate.category == CandidateCategory::DuplicateCandidate)
        .collect();
    assert_eq!(
        duplicates.len(),
        2,
        "expected both copies flagged: {:?}",
        report.candidates,
    );
    for candidate in &duplicates {
        assert!(
            candidate.confidence >= 90,
            "expected high confidence, got {} on {}",
            candidate.confidence,
            candidate.path,
        );
    }
}

#[derive(Default)]
struct EventCollector {
    events: Vec<ProgressEvent>,
}

impl ProgressSink for EventCollector {
    fn on_event(&mut self, event: ProgressEvent) {
        self.events.push(event);
    }
}

#[test]
fn progress_emits_hashing_event_when_hash_duplicates_set() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write_payload(&root.join("payload.bin"), 1024 * 1024);

    let mut options = base_options();
    options.hash_duplicates = true;
    let mut collector = EventCollector::default();
    scan_root_with_progress(root, &options, &mut collector).expect("scan");

    assert!(
        collector
            .events
            .iter()
            .any(|event| matches!(event, ProgressEvent::Hashing { .. })),
        "expected a Hashing event, got {:?}",
        collector.events,
    );
}

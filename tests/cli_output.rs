use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

fn create_scan_fixture(root: &Path) {
    let cache_dir = root.join("Users/Gvent/AppData/Local/Temp");
    fs::create_dir_all(&cache_dir).expect("cache dir");
    fs::write(cache_dir.join("stale.tmp"), vec![0_u8; 2 * 1024 * 1024]).expect("fixture file");
}

fn create_downloads_fixture(root: &Path) {
    let downloads = root.join("Users/Gvent/Downloads");
    fs::create_dir_all(&downloads).expect("downloads dir");
    fs::write(downloads.join("old.exe"), vec![0_u8; 6 * 1024 * 1024]).expect("downloads file");
}

fn read_json(path: &Path) -> Value {
    let body = fs::read_to_string(path).expect("read json");
    serde_json::from_str(&body).expect("valid json")
}

fn sysclean() -> Command {
    Command::cargo_bin("sysclean").expect("locate sysclean binary")
}

#[test]
fn default_run_writes_json_report_instead_of_printing_full_payload() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Report written:"))
        .stdout(predicate::str::contains("sys-clean-audit.json"))
        .stdout(predicate::str::contains("\"candidates\"").not())
        .stdout(predicate::str::contains("\"scan_roots\"").not());

    assert!(temp_dir.path().join("sys-clean-audit.json").exists());
}

#[test]
fn format_both_writes_reports_instead_of_printing_full_payloads() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--format",
            "both",
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("sys-clean-audit.json"))
        .stdout(predicate::str::contains("sys-clean-audit.md"))
        .stdout(predicate::str::contains("\"candidates\"").not())
        .stdout(predicate::str::contains("# Filesystem Cleanup Audit").not());

    assert!(temp_dir.path().join("sys-clean-audit.json").exists());
    assert!(temp_dir.path().join("sys-clean-audit.md").exists());
}

#[test]
fn markdown_only_format_writes_only_md() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--format",
            "markdown",
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("sys-clean-audit.md"));

    assert!(temp_dir.path().join("sys-clean-audit.md").exists());
    assert!(!temp_dir.path().join("sys-clean-audit.json").exists());
}

#[test]
fn exclude_flag_prunes_matching_paths() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);
    create_downloads_fixture(&root);

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--exclude",
            "**/Downloads/**",
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success();

    let json = read_json(&temp_dir.path().join("sys-clean-audit.json"));
    let candidates = json["candidates"].as_array().expect("candidates array");
    for candidate in candidates {
        let path = candidate["path"].as_str().unwrap_or("");
        assert!(
            !path.to_ascii_lowercase().contains("downloads"),
            "expected Downloads to be excluded, found {path}",
        );
    }
}

#[test]
fn max_depth_zero_finds_no_files_under_root() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--max-depth",
            "0",
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success();

    let json = read_json(&temp_dir.path().join("sys-clean-audit.json"));
    assert_eq!(
        json["summary"]["total_files_scanned"].as_u64(),
        Some(0),
        "expected zero files at max-depth 0",
    );
}

#[test]
fn progress_never_writes_no_stderr_progress_lines() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("sysclean v").not());
}

#[cfg(target_os = "windows")]
#[test]
fn scan_network_with_no_scan_files_writes_network_block() {
    let temp_dir = tempfile::tempdir().expect("temp dir");

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--scan-network",
            "--no-scan-files",
            "--progress",
            "never",
        ])
        .assert()
        .success();

    let json = read_json(&temp_dir.path().join("sys-clean-audit.json"));
    assert!(
        json.get("network").is_some(),
        "expected network field in JSON: {json}",
    );
    let network = &json["network"];
    assert_eq!(network["probed_active"].as_bool(), Some(false));
    assert!(network["findings"].is_array());
    assert!(network["errors"].is_array());

    let summary = &json["summary"];
    assert_eq!(summary["total_files_scanned"].as_u64(), Some(0));
}

#[test]
fn network_active_without_scan_network_is_rejected() {
    sysclean()
        .args(["--network-active", "--progress", "never"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--scan-network"));
}

#[test]
fn nonexistent_root_still_completes_cleanly() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let bogus_root = temp_dir.path().join("does-not-exist-zzz");

    sysclean()
        .current_dir(temp_dir.path())
        .args([
            "--root",
            bogus_root.to_str().expect("utf-8 root"),
            "--out",
            temp_dir.path().to_str().expect("utf-8 temp dir"),
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .assert()
        .success();

    let json = read_json(&temp_dir.path().join("sys-clean-audit.json"));
    let candidates = json["candidates"].as_array().expect("candidates array");
    assert!(
        candidates.is_empty(),
        "expected no candidates for missing root"
    );
    let errors = json["errors"].as_array().expect("errors array");
    assert!(
        !errors.is_empty(),
        "expected at least one error for missing root",
    );
}

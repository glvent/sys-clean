use std::fs;
use std::process::Command;

fn create_scan_fixture(root: &std::path::Path) {
    let cache_dir = root.join("Users/Gvent/AppData/Local/Temp");
    fs::create_dir_all(&cache_dir).expect("cache dir");
    fs::write(cache_dir.join("stale.tmp"), vec![0_u8; 2 * 1024 * 1024]).expect("fixture file");
}

#[test]
fn default_run_writes_json_report_instead_of_printing_full_payload() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    let output = Command::new(env!("CARGO_BIN_EXE_sysclean"))
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .output()
        .expect("run sysclean");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    assert!(!stdout.contains("\"candidates\""));
    assert!(!stdout.contains("\"scan_roots\""));
    assert!(stdout.contains("Report written:"));
    assert!(stdout.contains("fs-cleanup-audit.json"));
    assert!(temp_dir.path().join("fs-cleanup-audit.json").exists());
}

#[test]
fn format_both_writes_reports_instead_of_printing_full_payloads() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let root = temp_dir.path().join("root");
    create_scan_fixture(&root);

    let output = Command::new(env!("CARGO_BIN_EXE_sysclean"))
        .current_dir(temp_dir.path())
        .args([
            "--root",
            root.to_str().expect("utf-8 root"),
            "--format",
            "both",
            "--min-size-mb",
            "1",
            "--progress",
            "never",
        ])
        .output()
        .expect("run sysclean");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    assert!(!stdout.contains("\"candidates\""));
    assert!(!stdout.contains("# Filesystem Cleanup Audit"));
    assert!(stdout.contains("fs-cleanup-audit.json"));
    assert!(stdout.contains("fs-cleanup-audit.md"));
    assert!(temp_dir.path().join("fs-cleanup-audit.json").exists());
    assert!(temp_dir.path().join("fs-cleanup-audit.md").exists());
}

use std::collections::BTreeMap;

use chrono::TimeZone;
use insta::{assert_snapshot, assert_yaml_snapshot, with_settings};
use sys_clean::network::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};
use sys_clean::{
    CandidateCategory, CleanupCandidate, CleanupReport, Exclusions, ReportSummary, RiskTier,
    ScanError, format_markdown,
};

fn fixed_report() -> CleanupReport {
    let modified = chrono::Utc.with_ymd_and_hms(2025, 1, 4, 10, 30, 0).unwrap();
    let created = chrono::Utc.with_ymd_and_hms(2024, 6, 15, 8, 0, 0).unwrap();
    let generated = chrono::Utc.with_ymd_and_hms(2025, 5, 4, 19, 0, 0).unwrap();

    let mut top_categories = BTreeMap::new();
    top_categories.insert("temp_or_cache".into(), 1);
    top_categories.insert("installer".into(), 1);
    top_categories.insert("large_file".into(), 1);

    let candidates = vec![
        CleanupCandidate {
            path: r"C:\Users\Gvent\AppData\Local\Temp\report.tmp".into(),
            size_bytes: 5 * 1024 * 1024,
            created_at: Some(created),
            modified_at: Some(modified),
            extension: Some("tmp".into()),
            attributes: vec!["temp_dir".into()],
            category: CandidateCategory::TempOrCache,
            risk_tier: RiskTier::LowRiskCleanup,
            confidence: 90,
            reasons: vec!["located under user Temp".into()],
            suggested_action: "Safe to delete".into(),
        },
        CleanupCandidate {
            path: r"C:\Installers\setup-app.msi".into(),
            size_bytes: 80 * 1024 * 1024,
            created_at: Some(created),
            modified_at: Some(modified),
            extension: Some("msi".into()),
            attributes: vec!["installer".into()],
            category: CandidateCategory::Installer,
            risk_tier: RiskTier::ReviewRecommended,
            confidence: 70,
            reasons: vec!["installer extension".into(), "older than 90 days".into()],
            suggested_action: "Review before deletion".into(),
        },
        CleanupCandidate {
            path: r"C:\Users\Gvent\Videos\large-clip.mkv".into(),
            size_bytes: 3 * 1024 * 1024 * 1024,
            created_at: Some(created),
            modified_at: Some(modified),
            extension: Some("mkv".into()),
            attributes: vec!["large_file".into()],
            category: CandidateCategory::LargeFile,
            risk_tier: RiskTier::Informational,
            confidence: 40,
            reasons: vec!["size >= 1 GB".into()],
            suggested_action: "Inspect manually".into(),
        },
    ];

    let errors = vec![ScanError {
        path: r"C:\Users\Gvent\AppData\Local\Locked".into(),
        message: "access denied".into(),
    }];

    let network = NetworkReport {
        probed_active: true,
        findings: vec![
            NetworkFinding {
                category: NetworkCategory::MappedDrive,
                severity: NetworkSeverity::Action,
                title: "disconnected mapped drive: Y:".into(),
                evidence: vec!["remote: \\\\old-nas\\backup".into()],
                suggested_action: "Remove with `net use Y: /delete`".into(),
            },
            NetworkFinding {
                category: NetworkCategory::Latency,
                severity: NetworkSeverity::Warning,
                title: "gateway latency avg 12 ms (0% loss)".into(),
                evidence: vec![
                    "target: 192.168.1.1".into(),
                    "min/avg/max: 11/12/14 ms".into(),
                ],
                suggested_action:
                    "Latency or loss is higher than expected; investigate if persistent".into(),
            },
            NetworkFinding {
                category: NetworkCategory::HostsFile,
                severity: NetworkSeverity::Info,
                title: "hosts file has 612 entries".into(),
                evidence: vec![r"C:\Windows\System32\drivers\etc\hosts".into()],
                suggested_action:
                    "Large hosts files (often ad-block lists) can slow name resolution; review if unintended"
                        .into(),
            },
        ],
        errors: vec![NetworkScanError {
            source: "wifi".into(),
            message: "wireless service is not running".into(),
        }],
    };

    CleanupReport {
        generated_at: generated,
        host: "fixture-host".into(),
        scan_roots: vec![r"C:\Users\Gvent".into()],
        exclusions: Exclusions::new(vec![r"C:\Windows".into(), r"C:\Program Files".into()]),
        summary: ReportSummary {
            total_files_scanned: 2_345,
            bytes_scanned: 7 * 1024 * 1024 * 1024,
            skipped_paths: 12,
            access_denied_count: 1,
            top_categories,
        },
        candidates,
        errors,
        network: Some(network),
        processes: None,
    }
}

#[test]
fn format_markdown_snapshot() {
    let report = fixed_report();
    with_settings!({
        filters => vec![
            (r"Generated: .*", "Generated: [ts]"),
            (r"Host: .*", "Host: [host]"),
        ],
    }, {
        assert_snapshot!("format_markdown", format_markdown(&report));
    });
}

#[test]
fn report_json_snapshot() {
    let report = fixed_report();
    with_settings!({
        filters => vec![
            (r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z", "[ts]"),
        ],
    }, {
        assert_yaml_snapshot!("report_yaml", report, {
            ".host" => "[host]",
            ".generated_at" => "[ts]",
        });
    });
}

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::Utc;

use crate::model::exclusions::Exclusions;
use crate::model::types::{
    CleanupCandidate, CleanupReport, OutputFormat, ProgressStats, ReportSummary, ScanError,
    progress_stats,
};
use crate::network::types::{NetworkFinding, NetworkSeverity};

pub fn report_progress_stats(report: &CleanupReport) -> ProgressStats {
    progress_stats(
        report.summary.total_files_scanned,
        report.summary.bytes_scanned,
        report.candidates.len(),
        report.summary.skipped_paths,
        report.errors.len(),
    )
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

pub(crate) fn build_report_with_skipped(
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
        network: None,
        processes: None,
    }
}

pub fn empty_report(scan_roots: Vec<String>) -> CleanupReport {
    build_report_with_skipped(
        scan_roots,
        Exclusions::new(Vec::new()),
        Vec::new(),
        Vec::new(),
        0,
        0,
        0,
    )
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
    let mut output = output
        .replace("LowRiskCleanup", "low_risk_cleanup")
        .replace("ReviewRecommended", "review_recommended")
        .replace("Informational", "informational")
        .replace("TempOrCache", "temp_or_cache")
        .replace("LogOrDump", "log_or_dump")
        .replace("LargeFile", "large_file")
        .replace("DuplicateCandidate", "duplicate_candidate")
        .replace("Installer", "installer")
        .replace("Archive", "archive");

    if let Some(network) = &report.network {
        append_network_section(&mut output, network);
    }
    output
}

fn append_network_section(output: &mut String, network: &crate::network::types::NetworkReport) {
    output.push_str("\n## Network\n\n");
    if network.findings.is_empty() && network.errors.is_empty() {
        output.push_str("No network findings.\n");
        return;
    }
    output.push_str(&format!(
        "- Active probes: {}\n",
        if network.probed_active { "yes" } else { "no" },
    ));
    if !network.findings.is_empty() {
        output.push_str("\n### Findings\n\n");
        for severity in [
            NetworkSeverity::Action,
            NetworkSeverity::Warning,
            NetworkSeverity::Info,
        ] {
            let group: Vec<&NetworkFinding> = network
                .findings
                .iter()
                .filter(|finding| finding.severity == severity)
                .collect();
            if group.is_empty() {
                continue;
            }
            output.push_str(&format!("\n**{}**\n\n", severity_heading(severity)));
            for finding in group {
                output.push_str(&format!(
                    "- {} - {}\n",
                    category_slug(finding.category),
                    finding.title,
                ));
                if !finding.evidence.is_empty() {
                    output.push_str(&format!("  - {}\n", finding.evidence.join("; ")));
                }
                output.push_str(&format!("  - action: {}\n", finding.suggested_action));
            }
        }
    }
    if !network.errors.is_empty() {
        output.push_str("\n### Errors\n\n");
        for error in &network.errors {
            output.push_str(&format!("- {}: {}\n", error.source, error.message));
        }
    }
}

fn severity_heading(severity: NetworkSeverity) -> &'static str {
    match severity {
        NetworkSeverity::Action => "action",
        NetworkSeverity::Warning => "warning",
        NetworkSeverity::Info => "info",
    }
}

fn category_slug(category: crate::network::types::NetworkCategory) -> &'static str {
    use crate::network::types::NetworkCategory::*;
    match category {
        WifiProfile => "wifi_profile",
        Adapter => "adapter",
        HostsFile => "hosts_file",
        DnsCache => "dns_cache",
        MappedDrive => "mapped_drive",
        Latency => "latency",
        DnsLookup => "dns_lookup",
        Mtu => "mtu",
        LinkSpeed => "link_speed",
    }
}

pub fn write_report(
    report: &CleanupReport,
    format: OutputFormat,
    out: Option<&Path>,
) -> Result<()> {
    let default_dir;
    let target = match out {
        Some(path) => path,
        None => {
            default_dir = default_report_output_dir();
            default_dir.as_path()
        }
    };
    let paths = write_report_to_path(report, format, target)?;
    let listed = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    println!("Report written: {listed}");
    Ok(())
}

fn default_report_output_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("logs")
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
            let path = output_file(out, looks_like_dir, "sys-clean-audit.json");
            fs::write(&path, serde_json::to_vec_pretty(report)?)?;
            written_paths.push(path);
        }
        OutputFormat::Markdown => {
            let path = output_file(out, looks_like_dir, "sys-clean-audit.md");
            fs::write(&path, format_markdown(report))?;
            written_paths.push(path);
        }
        OutputFormat::Both => {
            let json_path = output_file(out, looks_like_dir, "sys-clean-audit.json");
            fs::write(&json_path, serde_json::to_vec_pretty(report)?)?;
            written_paths.push(json_path);

            let markdown_path = output_file(out, looks_like_dir, "sys-clean-audit.md");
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

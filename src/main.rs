mod cli;
mod tui;

use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use clap::Parser;
use sys_clean::network::{NetworkOptions, scan as scan_network};
use sys_clean::{
    CleanupReport, NullProgress, ProgressSink, ScanOptions, empty_report, report_progress_stats,
    scan_root_with_progress, write_report,
};

use crate::cli::{Cli, default_root, progress_enabled};
use crate::tui::TuiProgress;
use crate::tui::format::{format_count, format_elapsed, human_bytes};

fn filesystem_and_network_report(
    root: &Path,
    options: &ScanOptions,
    no_scan_files: bool,
    include_network: bool,
    net_opts: &NetworkOptions,
    progress: &mut impl ProgressSink,
) -> Result<CleanupReport> {
    let mut report = if no_scan_files {
        empty_report(vec![root.display().to_string()])
    } else {
        scan_root_with_progress(root, options, progress)?
    };
    if include_network {
        report.network = Some(scan_network(net_opts, progress));
    }
    Ok(report)
}

fn main() -> Result<()> {
    let mut cli = Cli::parse();
    let root = cli.root.take().unwrap_or_else(default_root);
    let started_at = Instant::now();

    let options = ScanOptions {
        min_size_mb: cli.min_size_mb,
        max_depth: cli.max_depth,
        include_hidden: cli.include_hidden,
        hash_duplicates: cli.hash_duplicates,
        no_default_excludes: cli.no_default_excludes,
        extra_excludes: cli.excludes,
        output_format: cli.format,
    };

    let net_opts = NetworkOptions {
        active: cli.network_active,
    };

    let report = if progress_enabled(cli.progress) {
        let mut tui = TuiProgress::new(root.clone(), cli.format, cli.out.clone(), started_at)?;
        let report = filesystem_and_network_report(
            &root,
            &options,
            cli.no_scan_files,
            cli.scan_network,
            &net_opts,
            &mut tui,
        )?;
        tui.teardown();
        report
    } else {
        let mut sink = NullProgress;
        filesystem_and_network_report(
            &root,
            &options,
            cli.no_scan_files,
            cli.scan_network,
            &net_opts,
            &mut sink,
        )?
    };

    write_report(&report, cli.format, cli.out.as_deref())?;

    if progress_enabled(cli.progress) {
        let stats = report_progress_stats(&report);
        let elapsed = started_at.elapsed();
        eprintln!(
            "Done in {} - {} files - {} - {} candidates - {} skipped - {} errors",
            format_elapsed(elapsed),
            format_count(stats.files_scanned),
            human_bytes(stats.bytes_scanned),
            stats.candidates_found,
            stats.skipped_paths,
            stats.errors,
        );
    }

    Ok(())
}

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use fs_cleanup_auditor::{
    OutputFormat, ProgressEvent, ProgressSink, ProgressStats, ScanOptions, report_progress_stats,
    scan_root_with_progress, write_report,
};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

#[derive(Debug, Parser)]
#[command(
    author,
    version,
    about = "Read-only Windows filesystem cleanup auditor"
)]
struct Cli {
    #[arg(long)]
    root: Option<PathBuf>,

    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,

    #[arg(long)]
    out: Option<PathBuf>,

    #[arg(long)]
    max_depth: Option<usize>,

    #[arg(long, default_value_t = 10)]
    min_size_mb: u64,

    #[arg(long)]
    include_hidden: bool,

    #[arg(long)]
    hash_duplicates: bool,

    #[arg(long)]
    no_default_excludes: bool,

    #[arg(long = "exclude")]
    excludes: Vec<String>,

    #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
    progress: ProgressMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ProgressMode {
    Auto,
    Always,
    Never,
}

impl std::fmt::Display for ProgressMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => formatter.write_str("auto"),
            Self::Always => formatter.write_str("always"),
            Self::Never => formatter.write_str("never"),
        }
    }
}

struct TerminalProgress {
    bar: Option<ProgressBar>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut progress = TerminalProgress::new(cli.progress);
    let options = ScanOptions {
        min_size_mb: cli.min_size_mb,
        max_depth: cli.max_depth,
        include_hidden: cli.include_hidden,
        hash_duplicates: cli.hash_duplicates,
        no_default_excludes: cli.no_default_excludes,
        extra_excludes: cli.excludes,
        output_format: cli.format,
    };
    let root = cli.root.unwrap_or_else(default_root);
    let report = scan_root_with_progress(&root, &options, &mut progress)?;
    progress.on_event(ProgressEvent::WritingReport { format: cli.format });
    write_report(&report, cli.format, cli.out.as_deref()).inspect(|_| {
        progress.on_event(ProgressEvent::Done {
            stats: report_progress_stats(&report),
        })
    })
}

fn default_root() -> PathBuf {
    std::env::var("SystemDrive")
        .map(|drive| format!("{drive}\\"))
        .unwrap_or_else(|_| String::from("C:\\"))
        .into()
}

impl TerminalProgress {
    fn new(mode: ProgressMode) -> Self {
        if !progress_enabled(mode) {
            return Self { bar: None };
        }

        let bar = ProgressBar::new_spinner();
        let draw_target = match mode {
            ProgressMode::Always => ProgressDrawTarget::term_like_with_hz(
                Box::new(console::Term::buffered_stderr()),
                20,
            ),
            ProgressMode::Auto | ProgressMode::Never => ProgressDrawTarget::stderr(),
        };
        bar.set_draw_target(draw_target);
        let style = ProgressStyle::with_template("{spinner} {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_spinner())
            .tick_strings(&["|", "/", "-", "\\"]);
        bar.set_style(style);
        bar.enable_steady_tick(Duration::from_millis(120));
        Self { bar: Some(bar) }
    }

    fn set_message(&self, message: String) {
        if let Some(bar) = &self.bar {
            bar.set_message(message);
        }
    }
}

impl ProgressSink for TerminalProgress {
    fn on_event(&mut self, event: ProgressEvent) {
        match event {
            ProgressEvent::Started { root } => {
                self.set_message(format!("Starting scan: {}", shorten_path(&root)));
            }
            ProgressEvent::Scanning { path, stats } => {
                self.set_message(format!(
                    "Scanning: {} | {}",
                    shorten_path(&path),
                    format_stats(&stats)
                ));
            }
            ProgressEvent::Hashing { path, stats } => {
                self.set_message(format!(
                    "Hashing duplicates: {} | {}",
                    shorten_path(&path),
                    format_stats(&stats)
                ));
            }
            ProgressEvent::Ranking { stats } => {
                self.set_message(format!("Ranking candidates | {}", format_stats(&stats)));
            }
            ProgressEvent::ScanComplete { stats } => {
                self.set_message(format!("Scan complete | {}", format_stats(&stats)));
            }
            ProgressEvent::WritingReport { format } => {
                self.set_message(format!("Writing report: {format:?}"));
            }
            ProgressEvent::Done { stats } => {
                if let Some(bar) = &self.bar {
                    bar.finish_with_message(format!("Done: {}", format_stats(&stats)));
                }
            }
        }
    }
}

fn progress_enabled(mode: ProgressMode) -> bool {
    match mode {
        ProgressMode::Always => true,
        ProgressMode::Never => false,
        ProgressMode::Auto => {
            use std::io::IsTerminal;
            std::io::stdout().is_terminal() && std::io::stderr().is_terminal()
        }
    }
}

fn format_stats(stats: &ProgressStats) -> String {
    format!(
        "{} files, {}, {} candidates, {} skipped, {} errors",
        stats.files_scanned,
        human_bytes(stats.bytes_scanned),
        stats.candidates_found,
        stats.skipped_paths,
        stats.errors
    )
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn shorten_path(path: &str) -> String {
    const MAX_CHARS: usize = 90;
    let char_count = path.chars().count();
    if char_count <= MAX_CHARS {
        return path.to_string();
    }

    let prefix: String = path.chars().take(35).collect();
    let suffix: String = path.chars().skip(char_count.saturating_sub(50)).collect();
    format!("{prefix}...{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_flag_accepts_supported_modes() {
        for mode in ["auto", "always", "never"] {
            let cli = Cli::try_parse_from(["sysclean", "--progress", mode])
                .expect("progress mode should parse");
            assert_eq!(cli.progress.to_string(), mode);
        }
    }

    #[test]
    fn progress_flag_rejects_unknown_modes() {
        assert!(Cli::try_parse_from(["sysclean", "--progress", "loud"]).is_err());
    }

    #[test]
    fn progress_never_creates_no_terminal_spinner() {
        let progress = TerminalProgress::new(ProgressMode::Never);
        assert!(progress.bar.is_none());
    }
}

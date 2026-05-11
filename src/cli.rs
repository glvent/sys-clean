use std::io;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use sys_clean::OutputFormat;

#[derive(Debug, Parser)]
#[command(author, version, about = "Read-only Windows system cleanup analyzer")]
pub(crate) struct Cli {
    #[arg(long)]
    pub(crate) root: Option<PathBuf>,

    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    pub(crate) format: OutputFormat,

    #[arg(long)]
    pub(crate) out: Option<PathBuf>,

    #[arg(long)]
    pub(crate) max_depth: Option<usize>,

    #[arg(long, default_value_t = 10)]
    pub(crate) min_size_mb: u64,

    #[arg(long)]
    pub(crate) include_hidden: bool,

    #[arg(long)]
    pub(crate) hash_duplicates: bool,

    #[arg(long)]
    pub(crate) no_default_excludes: bool,

    #[arg(long = "exclude")]
    pub(crate) excludes: Vec<String>,

    #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
    pub(crate) progress: ProgressMode,

    #[arg(long)]
    pub(crate) scan_network: bool,

    #[arg(long, requires = "scan_network")]
    pub(crate) network_active: bool,

    #[arg(long, requires = "scan_network")]
    pub(crate) no_scan_files: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum ProgressMode {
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

pub(crate) fn default_root() -> PathBuf {
    std::env::var("SystemDrive")
        .map(|drive| format!("{drive}\\"))
        .unwrap_or_else(|_| String::from("C:\\"))
        .into()
}

pub(crate) fn progress_enabled(mode: ProgressMode) -> bool {
    match mode {
        ProgressMode::Always => true,
        ProgressMode::Never => false,
        ProgressMode::Auto => {
            use std::io::IsTerminal;
            io::stdout().is_terminal() && io::stderr().is_terminal()
        }
    }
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
    fn progress_never_skips_tui() {
        assert!(!progress_enabled(ProgressMode::Never));
    }
}

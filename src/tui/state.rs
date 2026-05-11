use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ratatui::style::Color;
use sys_clean::{OutputFormat, ProgressStats};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    Starting,
    Scanning,
    Hashing,
    Ranking,
    ScanComplete,
    Network,
    Processes,
}

impl Stage {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Stage::Starting => "Starting",
            Stage::Scanning => "Scanning",
            Stage::Hashing => "Hashing",
            Stage::Ranking => "Ranking",
            Stage::ScanComplete => "Scan complete",
            Stage::Network => "Network",
            Stage::Processes => "Processes",
        }
    }

    pub(crate) fn color(self) -> Color {
        match self {
            Stage::Starting => Color::White,
            Stage::Scanning => Color::Cyan,
            Stage::Hashing => Color::Magenta,
            Stage::Ranking => Color::Yellow,
            Stage::ScanComplete => Color::Green,
            Stage::Network => Color::Blue,
            Stage::Processes => Color::LightMagenta,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ActivityEntry {
    pub(crate) stage: Stage,
    pub(crate) text: String,
}

pub(crate) const ACTIVITY_CAPACITY: usize = 12;

#[derive(Clone, Debug)]
pub(crate) struct UiState {
    pub(crate) root: PathBuf,
    pub(crate) format: OutputFormat,
    pub(crate) out: Option<PathBuf>,
    pub(crate) stage: Stage,
    pub(crate) activity: VecDeque<ActivityEntry>,
    pub(crate) stats: ProgressStats,
    pub(crate) started_at: Instant,
}

impl UiState {
    pub(crate) fn new(
        root: PathBuf,
        format: OutputFormat,
        out: Option<PathBuf>,
        started_at: Instant,
    ) -> Self {
        Self {
            root,
            format,
            out,
            stage: Stage::Starting,
            activity: VecDeque::with_capacity(ACTIVITY_CAPACITY),
            stats: ProgressStats::default(),
            started_at,
        }
    }

    pub(crate) fn push_activity(&mut self, stage: Stage, text: impl Into<String>) {
        if self.activity.len() == ACTIVITY_CAPACITY {
            self.activity.pop_front();
        }
        self.activity.push_back(ActivityEntry {
            stage,
            text: text.into(),
        });
    }

    pub(crate) fn out_display(&self) -> String {
        match &self.out {
            Some(p) => p.display().to_string(),
            None => Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("logs")
                .display()
                .to_string(),
        }
    }
}

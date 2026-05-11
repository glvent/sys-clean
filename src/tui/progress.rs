use std::io::{self, Stderr, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::cursor::{Hide, Show};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use sys_clean::network::{NetworkCategory, NetworkSeverity};
use sys_clean::processes::types::{ProcessCategory, ProcessSeverity};
use sys_clean::{OutputFormat, ProgressEvent, ProgressSink};

use super::render::render_ui;
use super::state::{Stage, UiState};

struct RestoreGuard;

impl RestoreGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stderr = io::stderr();
        execute!(stderr, EnterAlternateScreen, Hide)?;
        Ok(Self)
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        let mut stderr = io::stderr();
        let _ = execute!(stderr, LeaveAlternateScreen, Show);
        let _ = disable_raw_mode();
    }
}

pub(crate) struct TuiProgress {
    terminal: Option<Terminal<CrosstermBackend<Stderr>>>,
    guard: Option<RestoreGuard>,
    state: UiState,
    last_draw: Instant,
}

impl TuiProgress {
    pub(crate) fn new(
        root: PathBuf,
        format: OutputFormat,
        out: Option<PathBuf>,
        started_at: Instant,
    ) -> Result<Self> {
        let guard = RestoreGuard::enter()?;
        let backend = CrosstermBackend::new(io::stderr());
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok(Self {
            terminal: Some(terminal),
            guard: Some(guard),
            state: UiState::new(root, format, out, started_at),
            last_draw: Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now),
        })
    }

    fn draw(&mut self, force: bool) {
        if !force && self.last_draw.elapsed() < Duration::from_millis(33) {
            return;
        }
        if let Some(terminal) = self.terminal.as_mut() {
            let state = &self.state;
            let _ = terminal.draw(|frame| render_ui(frame, state));
            self.last_draw = Instant::now();
        }
    }

    pub(crate) fn teardown(&mut self) {
        if let Some(mut terminal) = self.terminal.take() {
            let _ = terminal.clear();
            let _ = terminal.show_cursor();
            drop(terminal);
        }
        self.guard.take();
        let mut stderr = io::stderr();
        let _ = stderr.flush();
    }
}

impl Drop for TuiProgress {
    fn drop(&mut self) {
        self.teardown();
    }
}

impl ProgressSink for TuiProgress {
    fn on_event(&mut self, event: ProgressEvent) {
        match event {
            ProgressEvent::Started { root } => {
                self.state.stage = Stage::Starting;
                self.state.push_activity(Stage::Starting, root);
                self.draw(true);
            }
            ProgressEvent::Scanning { path, stats } => {
                self.state.stage = Stage::Scanning;
                self.state.stats = stats;
                self.state.push_activity(Stage::Scanning, path);
                self.draw(false);
            }
            ProgressEvent::Hashing { path, stats } => {
                self.state.stage = Stage::Hashing;
                self.state.stats = stats;
                self.state.push_activity(Stage::Hashing, path);
                self.draw(false);
            }
            ProgressEvent::Ranking { stats } => {
                self.state.stage = Stage::Ranking;
                self.state.stats = stats;
                self.state
                    .push_activity(Stage::Ranking, "ranking candidates");
                self.draw(true);
            }
            ProgressEvent::ScanComplete { stats } => {
                self.state.stage = Stage::ScanComplete;
                self.state.stats = stats;
                self.draw(true);
            }
            ProgressEvent::WritingReport { format } => {
                let fmt = match format {
                    OutputFormat::Json => "json",
                    OutputFormat::Markdown => "markdown",
                    OutputFormat::Both => "both",
                };
                eprintln!("Writing {fmt} report...");
            }
            ProgressEvent::Done { .. } => {}
            ProgressEvent::NetworkProbing { kind } => {
                self.state.stage = Stage::Network;
                self.state
                    .push_activity(Stage::Network, format!("probing {kind}"));
                self.draw(false);
            }
            ProgressEvent::NetworkFinding { category, severity } => {
                self.state.push_activity(
                    Stage::Network,
                    format!("{} {}", severity_label(severity), category_label(category)),
                );
                self.draw(false);
            }
            ProgressEvent::ProcessProbing { kind } => {
                self.state.stage = Stage::Processes;
                self.state
                    .push_activity(Stage::Processes, format!("probing {kind}"));
                self.draw(false);
            }
            ProgressEvent::ProcessFinding { category, severity } => {
                self.state.push_activity(
                    Stage::Processes,
                    format!(
                        "{} {}",
                        process_severity_label(severity),
                        process_category_label(category)
                    ),
                );
                self.draw(false);
            }
        }
    }
}

fn category_label(category: NetworkCategory) -> &'static str {
    match category {
        NetworkCategory::WifiProfile => "wifi profile",
        NetworkCategory::Adapter => "adapter",
        NetworkCategory::HostsFile => "hosts file",
        NetworkCategory::DnsCache => "dns cache",
        NetworkCategory::MappedDrive => "mapped drive",
        NetworkCategory::Latency => "latency",
        NetworkCategory::DnsLookup => "dns lookup",
        NetworkCategory::Mtu => "mtu",
        NetworkCategory::LinkSpeed => "link speed",
    }
}

fn severity_label(severity: NetworkSeverity) -> &'static str {
    match severity {
        NetworkSeverity::Info => "info",
        NetworkSeverity::Warning => "warn",
        NetworkSeverity::Action => "action",
    }
}

fn process_category_label(category: ProcessCategory) -> &'static str {
    match category {
        ProcessCategory::ResourceHog => "resource hog",
        ProcessCategory::DuplicateInstance => "duplicate instance",
        ProcessCategory::StartupRunKey => "startup run key",
        ProcessCategory::StartupFolder => "startup folder",
        ProcessCategory::ScheduledTask => "scheduled task",
        ProcessCategory::AutoService => "auto service",
        ProcessCategory::UnsignedImage => "unsigned image",
        ProcessCategory::SuspiciousLocation => "suspicious location",
        ProcessCategory::OrphanRegistration => "orphan registration",
    }
}

fn process_severity_label(severity: ProcessSeverity) -> &'static str {
    match severity {
        ProcessSeverity::Info => "info",
        ProcessSeverity::Warning => "warn",
        ProcessSeverity::Action => "action",
    }
}

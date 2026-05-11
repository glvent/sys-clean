use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph};
use sys_clean::OutputFormat;

use super::format::{format_count, format_elapsed, human_bytes, shorten_path};
use super::state::UiState;

pub(crate) fn render_ui(frame: &mut Frame<'_>, state: &UiState) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(7),
        Constraint::Min(3),
    ])
    .split(area);

    render_header(frame, chunks[0], state);
    render_stats(frame, chunks[1], state);
    render_activity(frame, chunks[2], state);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &UiState) {
    let format_str = match state.format {
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "markdown",
        OutputFormat::Both => "both",
    };
    let title = format!(" sysclean v{} ", env!("CARGO_PKG_VERSION"));
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(Span::styled(
            title,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));

    let label = Style::default().add_modifier(Modifier::DIM);
    let lines = vec![
        Line::from(vec![
            Span::styled("  root    ", label),
            Span::raw(state.root.display().to_string()),
        ]),
        Line::from(vec![
            Span::styled("  format  ", label),
            Span::raw(format_str.to_string()),
            Span::styled("    out  ", label),
            Span::raw(state.out_display()),
        ]),
        Line::from(vec![
            Span::styled("  stage   ", label),
            Span::styled(
                state.stage.label(),
                Style::default()
                    .fg(state.stage.color())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("    elapsed  ", label),
            Span::raw(format_elapsed(state.started_at.elapsed())),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_stats(frame: &mut Frame<'_>, area: Rect, state: &UiState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(Span::styled(
            " Stats ",
            Style::default().add_modifier(Modifier::BOLD),
        ));
    let stats = &state.stats;
    let label = Style::default().add_modifier(Modifier::DIM);

    let candidates_style = if stats.candidates_found > 0 {
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    let skipped_style = if stats.skipped_paths > 0 {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };
    let errors_style = if stats.errors > 0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("  files       ", label),
            Span::raw(format_count(stats.files_scanned)),
        ]),
        Line::from(vec![
            Span::styled("  bytes       ", label),
            Span::raw(human_bytes(stats.bytes_scanned)),
        ]),
        Line::from(vec![
            Span::styled("  candidates  ", label),
            Span::styled(
                format_count(stats.candidates_found as u64),
                candidates_style,
            ),
        ]),
        Line::from(vec![
            Span::styled("  skipped     ", label),
            Span::styled(format_count(stats.skipped_paths), skipped_style),
        ]),
        Line::from(vec![
            Span::styled("  errors      ", label),
            Span::styled(format_count(stats.errors), errors_style),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .alignment(Alignment::Left),
        area,
    );
}

fn render_activity(frame: &mut Frame<'_>, area: Rect, state: &UiState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(Span::styled(
            " Activity ",
            Style::default().add_modifier(Modifier::BOLD),
        ));

    let inner_width = area.width.saturating_sub(2) as usize;
    let label_width: usize = state
        .activity
        .iter()
        .map(|entry| entry.stage.label().chars().count())
        .max()
        .unwrap_or(8);
    let path_budget = inner_width.saturating_sub(label_width + 3).max(8);

    let items: Vec<ListItem> = state
        .activity
        .iter()
        .rev()
        .map(|entry| {
            let stage_text = format!("{:>width$}", entry.stage.label(), width = label_width);
            let path = shorten_path(&entry.text, path_budget);
            ListItem::new(Line::from(vec![
                Span::styled(
                    stage_text,
                    Style::default()
                        .fg(entry.stage.color())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::raw(path),
            ]))
        })
        .collect();

    frame.render_widget(List::new(items).block(block), area);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sys_clean::{OutputFormat, ProgressStats};

    use super::super::state::{Stage, UiState};
    use super::render_ui;

    fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<String>()
    }

    fn fixture_state(stats: ProgressStats) -> UiState {
        let mut state = UiState::new(
            PathBuf::from("C:\\"),
            OutputFormat::Json,
            Some(PathBuf::from("D:\\out")),
            Instant::now(),
        );
        state.stage = Stage::Scanning;
        state.stats = stats;
        state.push_activity(Stage::Scanning, "C:\\Users\\demo\\file.tmp".to_string());
        state
    }

    #[test]
    fn header_renders_root_format_and_out() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let state = fixture_state(ProgressStats::default());
        terminal.draw(|f| render_ui(f, &state)).expect("draw");
        let text = buffer_to_string(&terminal);
        assert!(text.contains("sysclean v"), "header missing in: {text}");
        assert!(text.contains("root"), "root label missing in: {text}");
        assert!(text.contains("format"), "format label missing in: {text}");
        assert!(text.contains("out"), "out label missing in: {text}");
        assert!(text.contains("D:\\out"), "out value missing in: {text}");
    }

    #[test]
    fn stats_block_shows_thousands_and_human_bytes() {
        let stats = ProgressStats {
            files_scanned: 12_345,
            bytes_scanned: 4_400_000_000,
            candidates_found: 7,
            skipped_paths: 0,
            errors: 0,
        };
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let state = fixture_state(stats);
        terminal.draw(|f| render_ui(f, &state)).expect("draw");
        let text = buffer_to_string(&terminal);
        assert!(text.contains("12,345"), "thousands sep missing in: {text}");
        assert!(text.contains("4.1 GB"), "human bytes missing in: {text}");
        assert!(
            text.contains("Activity"),
            "activity panel missing in: {text}"
        );
    }

    fn buffer_grid(terminal: &Terminal<TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        let area = buffer.area();
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tui_renders_full_dashboard_snapshot() {
        let stats = ProgressStats {
            files_scanned: 4_321,
            bytes_scanned: 2_000_000_000,
            candidates_found: 3,
            skipped_paths: 1,
            errors: 0,
        };
        let backend = TestBackend::new(80, 18);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let state = fixture_state(stats);
        terminal.draw(|f| render_ui(f, &state)).expect("draw");
        let dashboard = buffer_grid(&terminal);
        insta::with_settings!({
            filters => vec![
                (r"\d+m\d+s", "[elapsed]"),
                (r"\d+\.\d+s", "[elapsed]"),
                (r"\d+ms", "[elapsed]"),
            ],
        }, {
            insta::assert_snapshot!("tui_full_dashboard", dashboard);
        });
    }
}

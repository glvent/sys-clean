use std::time::Duration;

use crate::processes::types::{ProcessReport, ProcessScanError, StartupEntry, StartupSource};
use crate::sys_cmd::run_with_timeout;

const RUN_KEYS: &[(&str, StartupSource)] = &[
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        StartupSource::HkcuRun,
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        StartupSource::HkcuRunOnce,
    ),
    (
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        StartupSource::HklmRun,
    ),
    (
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        StartupSource::HklmRunOnce,
    ),
    (
        r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        StartupSource::HklmRun,
    ),
];

pub(crate) fn parse(text: &str, source: StartupSource) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim_start();
        let (name, rest) = match split_columns(trimmed) {
            Some(parts) => parts,
            None => continue,
        };
        let (kind, value) = match split_columns(rest) {
            Some(parts) => parts,
            None => continue,
        };
        if !kind.starts_with("REG_") {
            continue;
        }
        let image = extract_image_path(value);
        entries.push(StartupEntry {
            source,
            name: name.to_string(),
            command: value.to_string(),
            image_path: image,
            principal: None,
        });
    }
    entries
}

fn split_columns(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && !is_whitespace(bytes[idx]) {
        idx += 1;
    }
    if idx == 0 {
        return None;
    }
    let key = &line[..idx];
    while idx < bytes.len() && is_whitespace(bytes[idx]) {
        idx += 1;
    }
    Some((key, &line[idx..]))
}

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn extract_image_path(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return Some(rest[..end].to_string());
    }
    let cut = trimmed
        .find(|c: char| c.is_whitespace())
        .unwrap_or(trimmed.len());
    Some(trimmed[..cut].to_string())
}

pub(crate) fn collect(report: &mut ProcessReport) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for (path, source) in RUN_KEYS {
        match run_with_timeout(
            "reg",
            ["query", path],
            Duration::from_secs(5),
        ) {
            Ok(output) => entries.extend(parse(&output.stdout, *source)),
            Err(error) => {
                let lower = error.to_string().to_ascii_lowercase();
                if lower.contains("unable to find")
                    || lower.contains("not find")
                    || lower.contains("error 2")
                {
                    continue;
                }
                report.errors.push(ProcessScanError {
                    source: format!("startup_run/{path}"),
                    message: error.to_string(),
                });
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
\r\n\
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n\
    OneDrive    REG_SZ    \"C:\\Users\\Gvent\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background\r\n\
    Spotify    REG_SZ    \"C:\\Users\\Gvent\\AppData\\Roaming\\Spotify\\Spotify.exe\"\r\n\
    Plain    REG_SZ    C:\\Tools\\plain.exe --start\r\n\
\r\n\
";

    #[test]
    fn parse_extracts_three_run_entries_with_image_paths() {
        let entries = parse(FIXTURE, StartupSource::HkcuRun);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "OneDrive");
        assert_eq!(
            entries[0].image_path.as_deref(),
            Some(r"C:\Users\Gvent\AppData\Local\Microsoft\OneDrive\OneDrive.exe"),
        );
        assert_eq!(entries[1].name, "Spotify");
        assert_eq!(entries[2].name, "Plain");
        assert_eq!(entries[2].image_path.as_deref(), Some(r"C:\Tools\plain.exe"));
    }

    #[test]
    fn parse_skips_headers_and_blanks() {
        assert!(parse("HKEY_CURRENT_USER\\Foo\n", StartupSource::HkcuRun).is_empty());
        assert!(parse("", StartupSource::HkcuRun).is_empty());
    }
}

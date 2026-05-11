use std::time::Duration;

use crate::processes::types::{ProcessReport, ProcessScanError, StartupEntry, StartupSource};
use crate::sys_cmd::run_with_timeout;

#[derive(Clone, Debug, Default)]
pub(crate) struct TaskRow {
    pub task_name: String,
    pub task_to_run: String,
    pub run_as_user: String,
    pub schedule_type: String,
}

pub(crate) fn parse(csv: &str) -> Vec<TaskRow> {
    let mut rows = Vec::new();
    let mut header: Option<Vec<String>> = None;
    for line in csv.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let fields = parse_csv_row(line);
        if fields.iter().all(|field| field.is_empty()) {
            continue;
        }
        match &header {
            None => header = Some(fields),
            Some(columns) => {
                if fields == *columns {
                    continue;
                }
                let lookup =
                    |key: &str| -> String { lookup_column(columns, &fields, key).unwrap_or_default() };
                rows.push(TaskRow {
                    task_name: lookup("TaskName"),
                    task_to_run: lookup("Task To Run"),
                    run_as_user: lookup("Run As User"),
                    schedule_type: lookup("Schedule Type"),
                });
            }
        }
    }
    rows
}

fn lookup_column(headers: &[String], fields: &[String], key: &str) -> Option<String> {
    let index = headers
        .iter()
        .position(|column| column.eq_ignore_ascii_case(key))?;
    fields.get(index).cloned()
}

fn parse_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

fn is_startup_trigger(schedule_type: &str) -> bool {
    let lower = schedule_type.to_ascii_lowercase();
    lower.contains("logon")
        || lower.contains("system start")
        || lower.contains("boot")
        || lower == "at startup"
}

fn extract_image_path(task_to_run: &str) -> Option<String> {
    let trimmed = task_to_run.trim();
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
    let output = match run_with_timeout(
        "schtasks",
        ["/query", "/fo", "CSV", "/v"],
        Duration::from_secs(15),
    ) {
        Ok(output) => output,
        Err(error) => {
            report.errors.push(ProcessScanError {
                source: "tasks".into(),
                message: error.to_string(),
            });
            return Vec::new();
        }
    };
    parse(&output.stdout)
        .into_iter()
        .filter(|task| is_startup_trigger(&task.schedule_type))
        .map(|task| StartupEntry {
            source: StartupSource::ScheduledTask,
            name: task.task_name.clone(),
            command: task.task_to_run.clone(),
            image_path: extract_image_path(&task.task_to_run),
            principal: Some(task.run_as_user),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
\"HostName\",\"TaskName\",\"Task To Run\",\"Run As User\",\"Schedule Type\"\r\n\
\"PC\",\"\\\\Microsoft\\\\Windows\\\\OneDrive Standalone Update Task\",\"%LOCALAPPDATA%\\\\Microsoft\\\\OneDrive\\\\OneDriveStandaloneUpdater.exe\",\"Gvent\",\"At logon\"\r\n\
\"PC\",\"\\\\GoogleUpdaterTaskSystem\",\"\\\"C:\\\\Program Files\\\\GoogleUpdater.exe\\\" /run\",\"SYSTEM\",\"On a schedule\"\r\n\
\"PC\",\"\\\\AdobeReader Boot\",\"C:\\\\Tools\\\\adobe.exe\",\"Gvent\",\"At system start up time\"\r\n\
";

    #[test]
    fn parse_returns_rows_with_known_columns() {
        let rows = parse(FIXTURE);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].task_name, "\\Microsoft\\Windows\\OneDrive Standalone Update Task");
        assert_eq!(rows[1].schedule_type, "On a schedule");
    }

    #[test]
    fn collect_filter_keeps_only_startup_triggers() {
        let startup_only: Vec<_> = parse(FIXTURE)
            .into_iter()
            .filter(|row| is_startup_trigger(&row.schedule_type))
            .collect();
        assert_eq!(startup_only.len(), 2);
        assert!(extract_image_path(&startup_only[1].task_to_run)
            .map(|path| path.eq("C:\\Tools\\adobe.exe"))
            .unwrap_or(false));
    }

    #[test]
    fn parse_handles_empty_input() {
        assert!(parse("").is_empty());
    }
}

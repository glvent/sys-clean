use std::time::Duration;

use serde_json::Value;

use crate::processes::types::{ProcessReport, ProcessScanError, StartupEntry, StartupSource};
use crate::sys_cmd::run_with_timeout;

const SERVICE_COMMAND: &str = "Get-CimInstance Win32_Service -Filter 'StartMode=\"Auto\"' | Select-Object Name, DisplayName, PathName, StartName, State | ConvertTo-Json -Compress -Depth 3";

#[derive(Clone, Debug, Default)]
pub(crate) struct ServiceRow {
    pub name: String,
    pub display_name: String,
    pub path_name: String,
    pub start_name: String,
    pub state: String,
}

pub(crate) fn parse(json: &str) -> Vec<ServiceRow> {
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let rows: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => return Vec::new(),
    };
    rows.into_iter()
        .filter_map(|row| {
            Some(ServiceRow {
                name: row.get("Name")?.as_str().unwrap_or("").to_string(),
                display_name: row
                    .get("DisplayName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                path_name: row
                    .get("PathName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                start_name: row
                    .get("StartName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                state: row
                    .get("State")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect()
}

pub(crate) fn extract_image_path(path_name: &str) -> Option<String> {
    let trimmed = path_name.trim();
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
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", SERVICE_COMMAND],
        Duration::from_secs(10),
    ) {
        Ok(output) => output,
        Err(error) => {
            report.errors.push(ProcessScanError {
                source: "services".into(),
                message: error.to_string(),
            });
            return Vec::new();
        }
    };
    parse(&output.stdout)
        .into_iter()
        .map(|row| StartupEntry {
            source: StartupSource::AutoService,
            name: if row.display_name.is_empty() {
                row.name.clone()
            } else {
                row.display_name.clone()
            },
            command: row.path_name.clone(),
            image_path: extract_image_path(&row.path_name),
            principal: Some(row.start_name),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
        {
          "Name": "Spooler",
          "DisplayName": "Print Spooler",
          "PathName": "C:\\Windows\\System32\\spoolsv.exe",
          "StartName": "LocalSystem",
          "State": "Running"
        },
        {
          "Name": "ThirdParty",
          "DisplayName": "Third Party Helper",
          "PathName": "\"C:\\Program Files\\Vendor\\helper.exe\" /service --silent",
          "StartName": ".\\Gvent",
          "State": "Running"
        }
    ]"#;

    #[test]
    fn parse_returns_two_rows() {
        let rows = parse(FIXTURE);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "Spooler");
        assert_eq!(rows[1].start_name, ".\\Gvent");
    }

    #[test]
    fn extract_image_path_handles_quoted_and_unquoted() {
        assert_eq!(
            extract_image_path("\"C:\\Program Files\\Vendor\\helper.exe\" /service"),
            Some(r"C:\Program Files\Vendor\helper.exe".into()),
        );
        assert_eq!(
            extract_image_path(r"C:\Windows\System32\svc.exe -k arg"),
            Some(r"C:\Windows\System32\svc.exe".into()),
        );
        assert_eq!(extract_image_path(""), None);
    }

    #[test]
    fn parse_handles_empty_or_garbage() {
        assert!(parse("").is_empty());
        assert!(parse("not json").is_empty());
    }
}

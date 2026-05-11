use std::collections::BTreeMap;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::processes::types::{ProcessReport, ProcessScanError, ProcessSnapshot};
use crate::sys_cmd::run_with_timeout;

const CIM_PROCESS_COMMAND: &str = "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,WorkingSetSize,KernelModeTime,UserModeTime,CreationDate | ConvertTo-Json -Compress -Depth 3";

const SAMPLE_DELAY_MS: u64 = 1500;

#[derive(Clone, Debug, Default)]
pub(crate) struct RunningSnapshot {
    pub processes: Vec<ProcessSnapshot>,
    pub cpu_percent_by_pid: BTreeMap<u32, f64>,
}

pub(crate) fn parse_snapshot(json: &str) -> Vec<ProcessSnapshot> {
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let rows: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => return Vec::new(),
    };
    rows.into_iter().filter_map(parse_row).collect()
}

fn parse_row(row: &Value) -> Option<ProcessSnapshot> {
    let pid = row.get("ProcessId")?.as_u64()? as u32;
    let parent_pid = row
        .get("ParentProcessId")
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let name = row
        .get("Name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let path = row
        .get("ExecutablePath")
        .and_then(|value| {
            if value.is_null() {
                None
            } else {
                value.as_str().map(ToOwned::to_owned)
            }
        });
    let working_set_bytes = row
        .get("WorkingSetSize")
        .and_then(parse_u64_loose)
        .unwrap_or(0);
    let kernel = row
        .get("KernelModeTime")
        .and_then(parse_u64_loose)
        .unwrap_or(0);
    let user = row
        .get("UserModeTime")
        .and_then(parse_u64_loose)
        .unwrap_or(0);
    let cpu_seconds = (kernel.saturating_add(user)) as f64 / 1e7;
    let start_time_unix_ms = row
        .get("CreationDate")
        .and_then(parse_cim_date_ms);

    Some(ProcessSnapshot {
        pid,
        parent_pid,
        name,
        path,
        working_set_bytes,
        cpu_seconds,
        start_time_unix_ms,
        company: None,
    })
}

fn parse_u64_loose(value: &Value) -> Option<u64> {
    if let Some(num) = value.as_u64() {
        return Some(num);
    }
    if let Some(text) = value.as_str() {
        return text.parse().ok();
    }
    None
}

fn parse_cim_date_ms(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    let inner = text.strip_prefix("/Date(")?.strip_suffix(")/")?;
    let cut = inner.find(['+', '-']).unwrap_or(inner.len());
    inner[..cut].parse().ok()
}

pub(crate) fn collect(deep: bool, report: &mut ProcessReport) -> RunningSnapshot {
    let _ = deep;
    let first = match capture_snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            report.errors.push(ProcessScanError {
                source: "running".into(),
                message: error.to_string(),
            });
            return RunningSnapshot::default();
        }
    };
    let started_at = Instant::now();
    thread::sleep(Duration::from_millis(SAMPLE_DELAY_MS));
    let second = capture_snapshot().unwrap_or_default();
    let elapsed = started_at.elapsed().as_secs_f64().max(0.001);

    let mut cpu_percent_by_pid: BTreeMap<u32, f64> = BTreeMap::new();
    let initial: BTreeMap<u32, f64> = first
        .iter()
        .map(|process| (process.pid, process.cpu_seconds))
        .collect();
    for process in &second {
        if let Some(prev) = initial.get(&process.pid) {
            let delta = (process.cpu_seconds - prev).max(0.0);
            let percent = (delta / elapsed) * 100.0;
            cpu_percent_by_pid.insert(process.pid, percent);
        }
    }

    let processes = if second.is_empty() { first } else { second };
    report.running_count = processes.len() as u32;
    RunningSnapshot {
        processes,
        cpu_percent_by_pid,
    }
}

fn capture_snapshot() -> std::io::Result<Vec<ProcessSnapshot>> {
    let output = run_with_timeout(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", CIM_PROCESS_COMMAND],
        Duration::from_secs(8),
    )?;
    Ok(parse_snapshot(&output.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
        {
          "ProcessId": 1234,
          "ParentProcessId": 4,
          "Name": "explorer.exe",
          "ExecutablePath": "C:\\Windows\\explorer.exe",
          "WorkingSetSize": 104857600,
          "KernelModeTime": 50000000,
          "UserModeTime": 50000000,
          "CreationDate": "/Date(1700000000000)/"
        },
        {
          "ProcessId": 4321,
          "ParentProcessId": null,
          "Name": "System",
          "ExecutablePath": null,
          "WorkingSetSize": 0,
          "KernelModeTime": "0",
          "UserModeTime": "0",
          "CreationDate": "/Date(1690000000000-0500)/"
        }
    ]"#;

    #[test]
    fn parse_snapshot_handles_array_and_nullable_path() {
        let processes = parse_snapshot(FIXTURE);
        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].pid, 1234);
        assert_eq!(processes[0].path.as_deref(), Some("C:\\Windows\\explorer.exe"));
        assert!((processes[0].cpu_seconds - 10.0).abs() < f64::EPSILON);
        assert_eq!(processes[0].start_time_unix_ms, Some(1_700_000_000_000));
        assert!(processes[1].path.is_none());
        assert_eq!(processes[1].start_time_unix_ms, Some(1_690_000_000_000));
    }

    #[test]
    fn parse_snapshot_accepts_single_object() {
        let processes = parse_snapshot(
            r#"{"ProcessId":1,"ParentProcessId":0,"Name":"x","ExecutablePath":null,"WorkingSetSize":0,"KernelModeTime":0,"UserModeTime":0,"CreationDate":null}"#,
        );
        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].pid, 1);
        assert!(processes[0].start_time_unix_ms.is_none());
    }

    #[test]
    fn parse_snapshot_returns_empty_on_garbage() {
        assert!(parse_snapshot("not json").is_empty());
    }
}

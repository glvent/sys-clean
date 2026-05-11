use std::collections::BTreeMap;

use crate::processes::types::{
    ProcessCategory, ProcessFinding, ProcessReport, ProcessSeverity, ProcessSnapshot,
};

const TOP_RAM_LIMIT: usize = 5;
const TOP_CPU_LIMIT: usize = 5;
const RAM_WARN_BYTES: u64 = 1024 * 1024 * 1024;
const RAM_AGGREGATE_WARN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const CPU_WARN_PERCENT: f64 = 25.0;
const CPU_ACTION_PERCENT: f64 = 80.0;

pub(crate) fn classify(
    processes: &[ProcessSnapshot],
    cpu_percent_by_pid: &BTreeMap<u32, f64>,
    report: &mut ProcessReport,
) {
    let mut by_ram: Vec<&ProcessSnapshot> = processes
        .iter()
        .filter(|process| process.working_set_bytes >= RAM_WARN_BYTES)
        .collect();
    by_ram.sort_by(|left, right| right.working_set_bytes.cmp(&left.working_set_bytes));
    for process in by_ram.into_iter().take(TOP_RAM_LIMIT) {
        report.findings.push(ProcessFinding {
            category: ProcessCategory::ResourceHog,
            severity: ProcessSeverity::Warning,
            title: format!(
                "{} (pid {}) using {} of RAM",
                process.name,
                process.pid,
                human_bytes(process.working_set_bytes),
            ),
            evidence: vec![
                format!("working set: {} bytes", process.working_set_bytes),
                process.path.clone().unwrap_or_default(),
            ],
            suggested_action: "Restart the application or close unused windows if memory pressure is real"
                .into(),
        });
    }

    let mut aggregates: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    for process in processes {
        let key = process.name.to_ascii_lowercase();
        let entry = aggregates.entry(key).or_insert((0, 0));
        entry.0 += process.working_set_bytes;
        entry.1 += 1;
    }
    let mut hot: Vec<(String, u64, u32)> = aggregates
        .into_iter()
        .filter(|(_, (bytes, count))| *count > 1 && *bytes >= RAM_AGGREGATE_WARN_BYTES)
        .map(|(name, (bytes, count))| (name, bytes, count))
        .collect();
    hot.sort_by(|left, right| right.1.cmp(&left.1));
    for (name, bytes, count) in hot.into_iter().take(TOP_RAM_LIMIT) {
        report.findings.push(ProcessFinding {
            category: ProcessCategory::DuplicateInstance,
            severity: ProcessSeverity::Warning,
            title: format!(
                "{count} instances of {name} using {} aggregate RAM",
                human_bytes(bytes),
            ),
            evidence: vec![format!("aggregate working set: {bytes} bytes")],
            suggested_action: "Consolidate windows or restart the parent app to release memory".into(),
        });
    }

    let mut cpu_rows: Vec<(&ProcessSnapshot, f64)> = processes
        .iter()
        .filter_map(|process| {
            cpu_percent_by_pid
                .get(&process.pid)
                .copied()
                .filter(|percent| *percent >= CPU_WARN_PERCENT)
                .map(|percent| (process, percent))
        })
        .collect();
    cpu_rows.sort_by(|left, right| {
        right
            .1
            .partial_cmp(&left.1)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for (process, percent) in cpu_rows.into_iter().take(TOP_CPU_LIMIT) {
        let severity = if percent >= CPU_ACTION_PERCENT {
            ProcessSeverity::Action
        } else {
            ProcessSeverity::Warning
        };
        report.findings.push(ProcessFinding {
            category: ProcessCategory::ResourceHog,
            severity,
            title: format!("{} (pid {}) using {percent:.1}% CPU", process.name, process.pid),
            evidence: vec![
                process.path.clone().unwrap_or_default(),
                format!("sample %CPU: {percent:.1}"),
            ],
            suggested_action: match severity {
                ProcessSeverity::Action => "Investigate or kill if unexpected; sustained high CPU drains battery".into(),
                _ => "Watch this process; high CPU may indicate a stuck task or background work".into(),
            },
        });
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(pid: u32, name: &str, ws: u64) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: None,
            name: name.into(),
            path: Some(format!(r"C:\app\{name}")),
            working_set_bytes: ws,
            cpu_seconds: 0.0,
            start_time_unix_ms: None,
            company: None,
        }
    }

    #[test]
    fn flags_single_process_above_one_gib() {
        let processes = vec![snapshot(1, "hog.exe", 2 * 1024 * 1024 * 1024)];
        let cpu = BTreeMap::new();
        let mut report = ProcessReport::default();
        classify(&processes, &cpu, &mut report);
        assert!(report.findings.iter().any(|finding| {
            matches!(finding.category, ProcessCategory::ResourceHog)
                && finding.title.contains("hog.exe")
        }));
    }

    #[test]
    fn flags_aggregated_duplicates_above_two_gib() {
        let processes = (0..4)
            .map(|i| snapshot(100 + i, "chrome.exe", 700 * 1024 * 1024))
            .collect::<Vec<_>>();
        let cpu = BTreeMap::new();
        let mut report = ProcessReport::default();
        classify(&processes, &cpu, &mut report);
        assert!(report.findings.iter().any(|finding| {
            matches!(finding.category, ProcessCategory::DuplicateInstance)
                && finding.title.contains("chrome.exe")
        }));
    }

    #[test]
    fn cpu_action_severity_at_eighty_percent() {
        let processes = vec![snapshot(1, "spin.exe", 0)];
        let mut cpu = BTreeMap::new();
        cpu.insert(1, 92.0);
        let mut report = ProcessReport::default();
        classify(&processes, &cpu, &mut report);
        assert!(report.findings.iter().any(|finding| {
            matches!(finding.severity, ProcessSeverity::Action)
                && matches!(finding.category, ProcessCategory::ResourceHog)
        }));
    }
}

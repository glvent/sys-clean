use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct HostsSummary {
    pub entries: usize,
    pub malformed: Vec<String>,
    pub duplicates: Vec<String>,
}

pub(crate) fn parse(text: &str) -> HostsSummary {
    let mut summary = HostsSummary::default();
    let mut hostname_seen: BTreeMap<String, usize> = BTreeMap::new();

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let address = tokens.next();
        let names: Vec<&str> = tokens.collect();
        match (address, names.is_empty()) {
            (Some(_), false) => {
                summary.entries += 1;
                for name in names {
                    let key = name.to_ascii_lowercase();
                    let count = hostname_seen.entry(key.clone()).or_insert(0);
                    *count += 1;
                    if *count == 2 {
                        summary.duplicates.push(key);
                    }
                }
            }
            _ => summary.malformed.push(raw.trim().to_string()),
        }
    }

    summary
}

#[cfg(windows)]
fn default_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

#[cfg(not(windows))]
fn default_path() -> PathBuf {
    PathBuf::from("/etc/hosts")
}

pub(crate) fn collect(report: &mut NetworkReport) {
    let path = default_path();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            report.errors.push(NetworkScanError {
                source: "hosts".into(),
                message: format!("read {}: {error}", path.display()),
            });
            return;
        }
    };

    let summary = parse(&text);
    if summary.entries >= 500 {
        report.findings.push(NetworkFinding {
            category: NetworkCategory::HostsFile,
            severity: NetworkSeverity::Info,
            title: format!("hosts file has {} entries", summary.entries),
            evidence: vec![path.display().to_string()],
            suggested_action:
                "Large hosts files (often ad-block lists) can slow name resolution; review if unintended"
                    .into(),
        });
    }
    if !summary.malformed.is_empty() {
        report.findings.push(NetworkFinding {
            category: NetworkCategory::HostsFile,
            severity: NetworkSeverity::Warning,
            title: format!(
                "{} malformed line(s) in hosts file",
                summary.malformed.len()
            ),
            evidence: summary.malformed.iter().take(5).cloned().collect(),
            suggested_action: "Remove or correct malformed lines so resolution is predictable"
                .into(),
        });
    }
    if !summary.duplicates.is_empty() {
        report.findings.push(NetworkFinding {
            category: NetworkCategory::HostsFile,
            severity: NetworkSeverity::Warning,
            title: format!(
                "{} duplicate hostname(s) in hosts file",
                summary.duplicates.len()
            ),
            evidence: summary.duplicates.iter().take(5).cloned().collect(),
            suggested_action: "Resolve conflicting entries; only the first match wins".into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
# Standard loopback\n\
127.0.0.1 localhost\n\
::1       localhost\n\
\n\
10.0.0.5  router internal-router\n\
10.0.0.5  router # duplicate hostname on purpose\n\
oops-no-address\n\
";

    #[test]
    fn parse_counts_entries_and_flags_duplicates_and_malformed() {
        let summary = parse(FIXTURE);
        assert_eq!(summary.entries, 4);
        assert_eq!(
            summary.duplicates,
            vec!["localhost".to_string(), "router".to_string()],
        );
        assert_eq!(summary.malformed, vec!["oops-no-address".to_string()]);
    }

    #[test]
    fn empty_and_comment_only_text_returns_zero() {
        let summary = parse("# only comments\n\n");
        assert_eq!(summary, HostsSummary::default());
    }
}

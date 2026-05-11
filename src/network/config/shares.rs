use std::time::Duration;

use crate::network::cmd;
use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct MappedDrive {
    pub status: String,
    pub local: String,
    pub remote: String,
}

pub(crate) fn parse(text: &str) -> Vec<MappedDrive> {
    let mut drives = Vec::new();
    let mut in_table = false;
    for raw in text.lines() {
        if raw.starts_with("---") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if raw.trim().is_empty()
            || raw.starts_with("The command completed")
            || raw.starts_with("New connections")
        {
            continue;
        }
        let mut tokens = raw.split_whitespace();
        let status = match tokens.next() {
            Some(value) => value.to_string(),
            None => continue,
        };
        let local = tokens.next().unwrap_or("").to_string();
        let remote = tokens.next().unwrap_or("").to_string();
        drives.push(MappedDrive {
            status,
            local,
            remote,
        });
    }
    drives
}

pub(crate) fn collect(report: &mut NetworkReport) {
    let output = match cmd::run_with_timeout("net", ["use"], Duration::from_secs(5)) {
        Ok(output) => output,
        Err(error) => {
            report.errors.push(NetworkScanError {
                source: "shares".into(),
                message: error.to_string(),
            });
            return;
        }
    };
    for drive in parse(&output.stdout) {
        let lower = drive.status.to_ascii_lowercase();
        if lower.contains("disconnected") || lower.contains("unavailable") {
            report.findings.push(NetworkFinding {
                category: NetworkCategory::MappedDrive,
                severity: NetworkSeverity::Action,
                title: format!("disconnected mapped drive: {}", drive.local),
                evidence: vec![format!("remote: {}", drive.remote)],
                suggested_action: format!("Remove with `net use {} /delete`", drive.local),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
New connections will be remembered.\r\n\
\r\n\
\r\n\
Status       Local     Remote                    Network\r\n\
-------------------------------------------------------------------------------\r\n\
OK           Z:        \\\\fileserver\\share         Microsoft Windows Network\r\n\
Disconnected Y:        \\\\old-nas\\backup           Microsoft Windows Network\r\n\
Unavailable  X:        \\\\offline\\archive          Microsoft Windows Network\r\n\
The command completed successfully.\r\n\
";

    #[test]
    fn parse_extracts_three_rows() {
        let drives = parse(FIXTURE);
        assert_eq!(drives.len(), 3);
        assert_eq!(drives[1].status, "Disconnected");
        assert_eq!(drives[2].local, "X:");
    }
}

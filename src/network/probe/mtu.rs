use std::time::Duration;

use crate::network::cmd;
use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

const STANDARD_MTU: u32 = 1500;
const MIN_PROBE: u32 = 1300;

pub(crate) fn collect(report: &mut NetworkReport) {
    let target = match read_gateway() {
        Ok(Some(addr)) => addr,
        Ok(None) => return,
        Err(error) => {
            report.errors.push(NetworkScanError {
                source: "mtu".into(),
                message: error.to_string(),
            });
            return;
        }
    };

    if probe_payload(&target, STANDARD_MTU - 28).unwrap_or(false) {
        report.findings.push(NetworkFinding {
            category: NetworkCategory::Mtu,
            severity: NetworkSeverity::Info,
            title: "MTU 1500 reaches gateway without fragmentation".into(),
            evidence: vec![format!("target: {target}")],
            suggested_action: "Standard MTU is healthy".into(),
        });
        return;
    }

    let effective = bisect_payload(&target);
    let mtu = effective + 28;
    if mtu < STANDARD_MTU {
        report.findings.push(NetworkFinding {
            category: NetworkCategory::Mtu,
            severity: NetworkSeverity::Action,
            title: format!("effective MTU is {mtu} bytes (below standard 1500)"),
            evidence: vec![
                format!("target: {target}"),
                format!("largest payload: {effective}"),
            ],
            suggested_action:
                "Reduce TCP MSS or set adapter MTU to match the path; common with PPPoE/VPN links"
                    .into(),
        });
    }
}

fn bisect_payload(target: &str) -> u32 {
    let mut low = MIN_PROBE - 28;
    let mut high = STANDARD_MTU - 28;
    let mut best = low;
    while low <= high {
        let mid = low + (high - low) / 2;
        match probe_payload(target, mid) {
            Ok(true) => {
                best = mid;
                low = mid + 1;
            }
            Ok(false) => {
                if mid == 0 {
                    break;
                }
                high = mid - 1;
            }
            Err(_) => break,
        }
    }
    best
}

fn probe_payload(target: &str, payload: u32) -> std::io::Result<bool> {
    let payload_str = payload.to_string();
    let output = cmd::run_with_timeout(
        "ping",
        ["-n", "1", "-f", "-l", &payload_str, "-w", "1000", target],
        Duration::from_secs(5),
    )?;
    let lower = output.stdout.to_ascii_lowercase();
    Ok(lower.contains("reply from") && !lower.contains("packet needs to be fragmented"))
}

fn read_gateway() -> std::io::Result<Option<String>> {
    let output = cmd::run_with_timeout(
        "powershell.exe",
        [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object -Property RouteMetric | Select-Object -First 1).NextHop",
        ],
        Duration::from_secs(5),
    )?;
    let trimmed = output.stdout.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

use std::time::Duration;

use crate::network::cmd;
use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PingStats {
    pub min_ms: u32,
    pub avg_ms: u32,
    pub max_ms: u32,
    pub loss_percent: u32,
}

pub(crate) fn parse(text: &str) -> Option<PingStats> {
    let mut stats = PingStats::default();
    let mut found = false;

    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Minimum =") {
            for chunk in rest.split(',') {
                let chunk = chunk.trim();
                let parts: Vec<&str> = chunk.split('=').collect();
                if parts.len() != 2 {
                    continue;
                }
                let key = parts[0].trim();
                let value = parts[1].trim().trim_end_matches("ms");
                let parsed: u32 = match value.trim().parse() {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                match key {
                    "Maximum" => stats.max_ms = parsed,
                    "Average" => stats.avg_ms = parsed,
                    _ => {}
                }
                found = true;
            }
            if let Some(min_part) = rest.split(',').next()
                && let Some(value) = min_part
                    .trim()
                    .trim_end_matches("ms")
                    .split('=')
                    .next_back()
                && let Ok(parsed) = value.trim().parse()
            {
                stats.min_ms = parsed;
                found = true;
            }
        } else if line.contains("% loss") {
            for token in line.split([' ', '(', ')', ',']) {
                if let Some(percent) = token.strip_suffix('%')
                    && let Ok(value) = percent.parse()
                {
                    stats.loss_percent = value;
                    found = true;
                    break;
                }
            }
        }
    }

    if found { Some(stats) } else { None }
}

pub(crate) fn collect(report: &mut NetworkReport) {
    let gateway = match read_gateway() {
        Ok(Some(value)) => Some(value),
        Ok(None) => None,
        Err(error) => {
            report.errors.push(NetworkScanError {
                source: "ping".into(),
                message: error.to_string(),
            });
            None
        }
    };

    let mut targets: Vec<(String, &'static str)> = Vec::new();
    if let Some(addr) = gateway {
        targets.push((addr, "gateway"));
    }
    targets.push(("1.1.1.1".into(), "1.1.1.1"));
    targets.push(("8.8.8.8".into(), "8.8.8.8"));

    for (address, label) in targets {
        match ping_once(&address) {
            Ok(stats) => emit_finding(report, label, &address, stats),
            Err(error) => report.errors.push(NetworkScanError {
                source: format!("ping/{label}"),
                message: error.to_string(),
            }),
        }
    }
}

fn ping_once(target: &str) -> std::io::Result<PingStats> {
    let output = cmd::run_with_timeout(
        "ping",
        ["-n", "4", "-w", "1000", target],
        Duration::from_secs(8),
    )?;
    parse(&output.stdout).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "could not parse ping output",
        )
    })
}

fn emit_finding(report: &mut NetworkReport, label: &str, address: &str, stats: PingStats) {
    let severity = if stats.loss_percent >= 25 || (label == "gateway" && stats.avg_ms > 50) {
        NetworkSeverity::Action
    } else if stats.loss_percent > 0 || (label == "gateway" && stats.avg_ms > 5) {
        NetworkSeverity::Warning
    } else {
        NetworkSeverity::Info
    };
    report.findings.push(NetworkFinding {
        category: NetworkCategory::Latency,
        severity,
        title: format!(
            "{label} latency avg {} ms ({}% loss)",
            stats.avg_ms, stats.loss_percent,
        ),
        evidence: vec![
            format!("target: {address}"),
            format!(
                "min/avg/max: {}/{}/{} ms",
                stats.min_ms, stats.avg_ms, stats.max_ms,
            ),
        ],
        suggested_action: match severity {
            NetworkSeverity::Action => {
                "Investigate the LAN link, switch port, or driver issues".into()
            }
            NetworkSeverity::Warning => {
                "Latency or loss is higher than expected; investigate if persistent".into()
            }
            NetworkSeverity::Info => "Latency is within healthy bounds".into(),
        },
    });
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

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
Pinging 1.1.1.1 with 32 bytes of data:\r\n\
Reply from 1.1.1.1: bytes=32 time=12ms TTL=58\r\n\
Reply from 1.1.1.1: bytes=32 time=11ms TTL=58\r\n\
Reply from 1.1.1.1: bytes=32 time=13ms TTL=58\r\n\
Reply from 1.1.1.1: bytes=32 time=14ms TTL=58\r\n\
\r\n\
Ping statistics for 1.1.1.1:\r\n\
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\r\n\
Approximate round trip times in milli-seconds:\r\n\
    Minimum = 11ms, Maximum = 14ms, Average = 12ms\r\n\
";

    #[test]
    fn parse_extracts_min_avg_max_loss() {
        let stats = parse(FIXTURE).expect("stats");
        assert_eq!(stats.min_ms, 11);
        assert_eq!(stats.avg_ms, 12);
        assert_eq!(stats.max_ms, 14);
        assert_eq!(stats.loss_percent, 0);
    }

    #[test]
    fn parse_returns_none_on_unparsable_text() {
        assert!(parse("nothing useful here").is_none());
    }
}

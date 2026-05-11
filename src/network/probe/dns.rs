use std::net::ToSocketAddrs;
use std::time::Instant;

use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

const HOSTS: &[&str] = &["cloudflare.com", "google.com", "microsoft.com"];
const WARN_MS: u128 = 200;

pub(crate) fn collect(report: &mut NetworkReport) {
    for host in HOSTS {
        match measure_lookup(host) {
            Ok(elapsed_ms) => {
                let severity = if elapsed_ms > WARN_MS {
                    NetworkSeverity::Warning
                } else {
                    NetworkSeverity::Info
                };
                report.findings.push(NetworkFinding {
                    category: NetworkCategory::DnsLookup,
                    severity,
                    title: format!("DNS lookup {host}: {elapsed_ms} ms"),
                    evidence: vec![format!("resolver elapsed: {elapsed_ms} ms")],
                    suggested_action: if matches!(severity, NetworkSeverity::Warning) {
                        "Consider switching to a faster resolver (1.1.1.1, 9.9.9.9) or flushing the DNS cache"
                            .into()
                    } else {
                        "DNS lookup is responsive".into()
                    },
                });
            }
            Err(error) => report.errors.push(NetworkScanError {
                source: format!("dns/{host}"),
                message: error.to_string(),
            }),
        }
    }
}

fn measure_lookup(host: &str) -> std::io::Result<u128> {
    let started = Instant::now();
    let target = format!("{host}:443");
    let _ = target.to_socket_addrs()?.next();
    Ok(started.elapsed().as_millis())
}

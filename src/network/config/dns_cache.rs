use std::time::Duration;

use crate::network::cmd;
use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DnsCacheSummary {
    pub entries: usize,
    pub max_ttl_seconds: u64,
}

pub(crate) fn parse(text: &str) -> DnsCacheSummary {
    let mut summary = DnsCacheSummary::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Record Name") {
            summary.entries += 1;
        }
        if let Some(rest) = trimmed.strip_prefix("Time To Live")
            && let Some(value) = rest.split(':').nth(1)
            && let Ok(ttl) = value.trim().parse::<u64>()
            && ttl > summary.max_ttl_seconds
        {
            summary.max_ttl_seconds = ttl;
        }
    }
    summary
}

pub(crate) fn collect(report: &mut NetworkReport) {
    let output = match cmd::run_with_timeout("ipconfig", ["/displaydns"], Duration::from_secs(5)) {
        Ok(output) => output,
        Err(error) => {
            report.errors.push(NetworkScanError {
                source: "dns_cache".into(),
                message: error.to_string(),
            });
            return;
        }
    };
    let summary = parse(&output.stdout);
    if summary.entries == 0 {
        return;
    }
    let mut evidence = vec![format!("entries: {}", summary.entries)];
    if summary.max_ttl_seconds > 0 {
        evidence.push(format!("max TTL: {}s", summary.max_ttl_seconds));
    }
    report.findings.push(NetworkFinding {
        category: NetworkCategory::DnsCache,
        severity: NetworkSeverity::Info,
        title: format!("DNS cache holds {} record(s)", summary.entries),
        evidence,
        suggested_action:
            "Run `ipconfig /flushdns` if you suspect stale lookups; otherwise informational".into(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
Windows IP Configuration\r\n\
\r\n\
    cloudflare.com\r\n\
    ----------------------------------------\r\n\
    Record Name . . . . . : cloudflare.com\r\n\
    Record Type . . . . . : 1\r\n\
    Time To Live  . . . . : 240\r\n\
    Data Length . . . . . : 4\r\n\
    Section . . . . . . . : Answer\r\n\
    A (Host) Record . . . : 104.16.132.229\r\n\
\r\n\
    google.com\r\n\
    ----------------------------------------\r\n\
    Record Name . . . . . : google.com\r\n\
    Time To Live  . . . . : 3600\r\n\
    A (Host) Record . . . : 142.250.72.46\r\n\
";

    #[test]
    fn parse_counts_records_and_max_ttl() {
        let summary = parse(FIXTURE);
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.max_ttl_seconds, 3600);
    }

    #[test]
    fn empty_text_returns_default() {
        assert_eq!(parse(""), DnsCacheSummary::default());
    }
}

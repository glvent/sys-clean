use std::time::Duration;

use crate::network::cmd;
use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct AdapterRecord {
    pub name: String,
    pub status: String,
    pub link_speed: String,
    pub interface_description: String,
}

pub(crate) fn parse(text: &str) -> Vec<AdapterRecord> {
    let mut records = Vec::new();
    let mut current = AdapterRecord::default();
    let mut started = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if started && !current.name.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            started = false;
            continue;
        }
        let mut parts = line.splitn(2, ':');
        let key = parts.next().unwrap_or("").trim();
        let value = parts.next().unwrap_or("").trim().to_string();
        started = true;
        match key {
            "Name" => current.name = value,
            "Status" => current.status = value,
            "LinkSpeed" => current.link_speed = value,
            "InterfaceDescription" => current.interface_description = value,
            _ => {}
        }
    }
    if started && !current.name.is_empty() {
        records.push(current);
    }
    records
}

const VIRTUAL_DRIVER_HINTS: &[&str] = &[
    "tap-windows",
    "openvpn",
    "wireguard",
    "tailscale",
    "tunnel",
    "loopback",
];

pub(crate) fn collect(report: &mut NetworkReport) {
    let output = match cmd::run_with_timeout(
        "powershell.exe",
        [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetAdapter -IncludeHidden | Format-List Name, Status, LinkSpeed, InterfaceDescription",
        ],
        Duration::from_secs(8),
    ) {
        Ok(output) => output,
        Err(error) => {
            report.errors.push(NetworkScanError {
                source: "adapters".into(),
                message: error.to_string(),
            });
            return;
        }
    };
    for adapter in parse(&output.stdout) {
        let lower_status = adapter.status.to_ascii_lowercase();
        let lower_desc = adapter.interface_description.to_ascii_lowercase();
        if lower_status == "disabled" {
            report.findings.push(NetworkFinding {
                category: NetworkCategory::Adapter,
                severity: NetworkSeverity::Info,
                title: format!("disabled adapter: {}", adapter.name),
                evidence: vec![adapter.interface_description.clone()],
                suggested_action: "Remove unused adapters via Device Manager if no longer needed"
                    .into(),
            });
        }
        if lower_status == "not present" {
            report.findings.push(NetworkFinding {
                category: NetworkCategory::Adapter,
                severity: NetworkSeverity::Warning,
                title: format!("orphaned adapter: {}", adapter.name),
                evidence: vec![adapter.interface_description.clone()],
                suggested_action:
                    "Adapter is registered but not present; uninstall to reduce clutter".into(),
            });
        }
        if VIRTUAL_DRIVER_HINTS
            .iter()
            .any(|hint| lower_desc.contains(hint))
            && lower_status != "up"
        {
            report.findings.push(NetworkFinding {
                category: NetworkCategory::Adapter,
                severity: NetworkSeverity::Info,
                title: format!("idle virtual adapter: {}", adapter.name),
                evidence: vec![
                    adapter.interface_description.clone(),
                    format!("status: {}", adapter.status),
                ],
                suggested_action:
                    "Leftover VPN/tunnel adapters can clutter routing; remove with the owning app"
                        .into(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
\r\n\
Name                  : Ethernet\r\n\
InterfaceDescription  : Realtek Gaming 2.5GbE Family Controller\r\n\
Status                : Up\r\n\
LinkSpeed             : 1 Gbps\r\n\
\r\n\
Name                  : Wi-Fi\r\n\
InterfaceDescription  : Intel(R) Wi-Fi 6 AX201\r\n\
Status                : Disabled\r\n\
LinkSpeed             : 0 bps\r\n\
\r\n\
Name                  : OpenVPN TAP\r\n\
InterfaceDescription  : TAP-Windows Adapter V9\r\n\
Status                : Disconnected\r\n\
LinkSpeed             : 100 Mbps\r\n\
";

    #[test]
    fn parse_extracts_three_adapters() {
        let records = parse(FIXTURE);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].name, "Ethernet");
        assert_eq!(records[1].status, "Disabled");
        assert!(records[2].interface_description.contains("TAP-Windows"));
    }

    #[test]
    fn parse_handles_blank_input() {
        assert!(parse("").is_empty());
    }
}

use std::time::Duration;

use crate::network::cmd;
use crate::network::types::{
    NetworkCategory, NetworkFinding, NetworkReport, NetworkScanError, NetworkSeverity,
};

pub(crate) fn parse_profiles(text: &str) -> Vec<String> {
    let mut profiles = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("All User Profile")
            && let Some(name) = rest.split(':').nth(1)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                profiles.push(trimmed.to_string());
            }
        }
    }
    profiles
}

pub(crate) fn collect(report: &mut NetworkReport) {
    let output = match cmd::run_with_timeout(
        "netsh",
        ["wlan", "show", "profiles"],
        Duration::from_secs(5),
    ) {
        Ok(output) => output,
        Err(error) => {
            if !is_wlan_unavailable(&error) {
                report.errors.push(NetworkScanError {
                    source: "wifi".into(),
                    message: error.to_string(),
                });
            }
            return;
        }
    };
    let profiles = parse_profiles(&output.stdout);
    if profiles.len() > 30 {
        report.findings.push(NetworkFinding {
            category: NetworkCategory::WifiProfile,
            severity: NetworkSeverity::Info,
            title: format!("{} saved Wi-Fi profile(s)", profiles.len()),
            evidence: profiles.iter().take(8).cloned().collect(),
            suggested_action: "Trim with `netsh wlan delete profile name=\"<SSID>\"` for networks you no longer use"
                .into(),
        });
    }
}

fn is_wlan_unavailable(error: &std::io::Error) -> bool {
    let lower = error.to_string().to_ascii_lowercase();
    lower.contains("wireless service") || lower.contains("not running")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\r\n\
Profiles on interface Wi-Fi:\r\n\
\r\n\
Group policy profiles (read only)\r\n\
---------------------------------\r\n\
    <None>\r\n\
\r\n\
User profiles\r\n\
-------------\r\n\
    All User Profile     : HomeWifi\r\n\
    All User Profile     : CoffeeShop\r\n\
    All User Profile     : AirportFree\r\n\
";

    #[test]
    fn parse_extracts_profile_names() {
        let names = parse_profiles(FIXTURE);
        assert_eq!(names, vec!["HomeWifi", "CoffeeShop", "AirportFree"]);
    }

    #[test]
    fn parse_handles_localized_or_empty_text() {
        assert!(parse_profiles("").is_empty());
        assert!(parse_profiles("Profils sur l'interface Wi-Fi").is_empty());
    }
}

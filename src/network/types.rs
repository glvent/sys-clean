use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize)]
pub struct NetworkReport {
    pub probed_active: bool,
    pub findings: Vec<NetworkFinding>,
    pub errors: Vec<NetworkScanError>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NetworkFinding {
    pub category: NetworkCategory,
    pub severity: NetworkSeverity,
    pub title: String,
    pub evidence: Vec<String>,
    pub suggested_action: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NetworkScanError {
    pub source: String,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkCategory {
    WifiProfile,
    Adapter,
    HostsFile,
    DnsCache,
    MappedDrive,
    Latency,
    DnsLookup,
    Mtu,
    LinkSpeed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSeverity {
    Info,
    Warning,
    Action,
}

#[derive(Clone, Debug, Default)]
pub struct NetworkOptions {
    pub active: bool,
}

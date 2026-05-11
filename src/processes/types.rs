use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize)]
pub struct ProcessReport {
    pub deep: bool,
    pub running_count: u32,
    pub startup_count: u32,
    pub findings: Vec<ProcessFinding>,
    pub errors: Vec<ProcessScanError>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessFinding {
    pub category: ProcessCategory,
    pub severity: ProcessSeverity,
    pub title: String,
    pub evidence: Vec<String>,
    pub suggested_action: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessScanError {
    pub source: String,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessCategory {
    ResourceHog,
    DuplicateInstance,
    StartupRunKey,
    StartupFolder,
    ScheduledTask,
    AutoService,
    UnsignedImage,
    SuspiciousLocation,
    OrphanRegistration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSeverity {
    Info,
    Warning,
    Action,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessOptions {
    pub deep: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub path: Option<String>,
    pub working_set_bytes: u64,
    pub cpu_seconds: f64,
    pub start_time_unix_ms: Option<i64>,
    pub company: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct StartupEntry {
    pub source: StartupSource,
    pub name: String,
    pub command: String,
    pub image_path: Option<String>,
    pub principal: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StartupSource {
    HkcuRun,
    HkcuRunOnce,
    HklmRun,
    HklmRunOnce,
    UserStartupFolder,
    AllUsersStartupFolder,
    ScheduledTask,
    AutoService,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SignatureStatus {
    Valid,
    NotSigned,
    HashMismatch,
    Unknown,
}

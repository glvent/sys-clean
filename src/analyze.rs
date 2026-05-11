use std::ffi::OsStr;
use std::path::Path;
use std::time::SystemTime;

use crate::model::exclusions::normalize_path_text;
use crate::model::types::{CandidateCategory, CleanupCandidate, RiskTier};
use crate::util::system_time_to_utc;

pub fn analyze_path(
    path: impl AsRef<str>,
    size_bytes: u64,
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
) -> Option<CleanupCandidate> {
    let path = path.as_ref();
    let normalized = normalize_path_text(path);
    let extension = Path::new(path)
        .extension()
        .and_then(OsStr::to_str)
        .map(|value| value.to_ascii_lowercase());
    let age_days = modified
        .and_then(|time| SystemTime::now().duration_since(time).ok())
        .map(|duration| duration.as_secs() / 86_400);
    let size_mb = size_bytes / (1024 * 1024);

    let mut reasons = Vec::new();
    let (category, risk_tier, confidence, suggested_action) =
        if is_temp_or_cache_path(&normalized, &extension) {
            reasons
                .push("Path is in a Temp, cache, or disposable application data location".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::TempOrCache,
                RiskTier::LowRiskCleanup,
                90,
                "Remove after closing related applications or using the app's cleanup control"
                    .into(),
            )
        } else if is_log_or_dump_path(&normalized, &extension) {
            reasons
                .push("Path or extension indicates logs, crash dumps, or diagnostic output".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::LogOrDump,
                RiskTier::LowRiskCleanup,
                85,
                "Remove if no longer needed for troubleshooting".into(),
            )
        } else if is_installer(&extension) {
            reasons.push("File extension indicates an installer package".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::Installer,
                RiskTier::ReviewRecommended,
                78,
                "Review whether the installer can be downloaded again before removing".into(),
            )
        } else if is_archive(&extension) {
            reasons.push("File extension indicates an archive".into());
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::Archive,
                RiskTier::ReviewRecommended,
                70,
                "Review archive contents and backups before removing".into(),
            )
        } else if size_mb >= 512 {
            reasons.push(format!("Large file: {size_mb} MB"));
            if let Some(days) = age_days {
                reasons.push(format!("Last modified about {days} days ago"));
            }
            (
                CandidateCategory::LargeFile,
                RiskTier::Informational,
                55,
                "Review manually; size alone is not evidence that this is removable".into(),
            )
        } else {
            return None;
        };

    Some(CleanupCandidate {
        path: path.to_string(),
        size_bytes,
        created_at: created.map(system_time_to_utc),
        modified_at: modified.map(system_time_to_utc),
        extension,
        attributes: Vec::new(),
        category,
        risk_tier,
        confidence,
        reasons,
        suggested_action,
    })
}

fn is_temp_or_cache_path(normalized: &str, extension: &Option<String>) -> bool {
    normalized.contains("/temp/")
        || normalized.ends_with("/temp")
        || normalized.contains("/tmp/")
        || normalized.contains("/cache/")
        || normalized.contains("/caches/")
        || normalized.contains("/temporary internet files/")
        || matches!(
            extension.as_deref(),
            Some("tmp") | Some("temp") | Some("cache")
        )
}

fn is_log_or_dump_path(normalized: &str, extension: &Option<String>) -> bool {
    normalized.contains("/crashdumps/")
        || normalized.contains("/logs/")
        || normalized.contains("/log/")
        || matches!(
            extension.as_deref(),
            Some("log") | Some("dmp") | Some("etl")
        )
}

fn is_installer(extension: &Option<String>) -> bool {
    matches!(
        extension.as_deref(),
        Some("exe") | Some("msi") | Some("msix") | Some("msixbundle") | Some("appx")
    )
}

fn is_archive(extension: &Option<String>) -> bool {
    matches!(
        extension.as_deref(),
        Some("zip") | Some("7z") | Some("rar") | Some("tar") | Some("gz") | Some("iso")
    )
}

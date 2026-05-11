use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};

pub(crate) fn path_to_report_string(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub(crate) fn system_time_to_utc(time: SystemTime) -> DateTime<Utc> {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    DateTime::<Utc>::from(UNIX_EPOCH + duration)
}

pub(crate) fn is_hidden(path: &Path, entry: &walkdir::DirEntry) -> bool {
    if entry
        .file_name()
        .to_str()
        .is_some_and(|name| name.starts_with('.'))
    {
        return true;
    }
    is_windows_hidden(path)
}

pub(crate) fn metadata_attributes(path: &Path, metadata: &fs::Metadata) -> Vec<String> {
    let mut attributes = Vec::new();
    if metadata.permissions().readonly() {
        attributes.push("readonly".into());
    }
    if is_windows_hidden(path) {
        attributes.push("hidden".into());
    }
    attributes
}

#[cfg(windows)]
fn is_windows_hidden(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    fs::metadata(path)
        .map(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_windows_hidden(_path: &Path) -> bool {
    false
}

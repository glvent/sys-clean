use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::processes::types::{ProcessReport, ProcessScanError, StartupEntry, StartupSource};

#[cfg(windows)]
fn user_startup_folder() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    Some(
        PathBuf::from(appdata)
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
    )
}

#[cfg(not(windows))]
fn user_startup_folder() -> Option<PathBuf> {
    None
}

#[cfg(windows)]
fn all_users_startup_folder() -> Option<PathBuf> {
    let program_data = std::env::var_os("ProgramData")?;
    Some(
        PathBuf::from(program_data)
            .join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
    )
}

#[cfg(not(windows))]
fn all_users_startup_folder() -> Option<PathBuf> {
    None
}

pub(crate) fn enumerate(folder: &Path, source: StartupSource) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let read_dir = match fs::read_dir(folder) {
        Ok(iter) => iter,
        Err(_) => return entries,
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or("")
            .to_string();
        let command = path.to_string_lossy().to_string();
        entries.push(StartupEntry {
            source,
            name,
            command,
            image_path: None,
            principal: None,
        });
    }
    entries
}

pub(crate) fn collect(report: &mut ProcessReport) -> Vec<StartupEntry> {
    let mut all = Vec::new();
    if let Some(folder) = user_startup_folder() {
        if folder.exists() {
            all.extend(enumerate(&folder, StartupSource::UserStartupFolder));
        }
    } else {
        report.errors.push(ProcessScanError {
            source: "startup_folder".into(),
            message: "APPDATA not set; user startup folder unavailable".into(),
        });
    }
    if let Some(folder) = all_users_startup_folder() {
        if folder.exists() {
            all.extend(enumerate(&folder, StartupSource::AllUsersStartupFolder));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerate_lists_lnk_and_exe_entries() {
        let temp = tempfile::tempdir().expect("tempdir");
        let folder = temp.path();
        fs::write(folder.join("Spotify.lnk"), b"shortcut").expect("write lnk");
        fs::write(folder.join("OneDrive.lnk"), b"shortcut").expect("write lnk");
        fs::create_dir(folder.join("nested")).expect("nested dir");

        let mut entries = enumerate(folder, StartupSource::UserStartupFolder);
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "OneDrive");
        assert_eq!(entries[1].name, "Spotify");
        assert!(entries[0].command.ends_with("OneDrive.lnk"));
    }

    #[test]
    fn enumerate_returns_empty_for_missing_folder() {
        let entries = enumerate(Path::new("Z:/nonexistent-zzz"), StartupSource::UserStartupFolder);
        assert!(entries.is_empty());
    }
}

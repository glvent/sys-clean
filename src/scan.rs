mod duplicates;

use std::cell::Cell;
use std::ffi::OsStr;
use std::path::Path;
use std::time::SystemTime;

use anyhow::Result;
use walkdir::WalkDir;

use crate::analyze::analyze_path;
use crate::model::exclusions::{Exclusions, default_exclusions};
use crate::model::types::{
    CleanupReport, NullProgress, ProgressEvent, ProgressSink, ScanError, ScanOptions,
    progress_stats,
};
use crate::report::build_report_with_skipped;
use crate::util::{is_hidden, metadata_attributes, path_to_report_string};

#[derive(Clone, Debug)]
pub(crate) struct FileRecord {
    pub(crate) path: String,
    pub(crate) size_bytes: u64,
    pub(crate) file_name: String,
    pub(crate) extension: Option<String>,
    pub(crate) created: Option<SystemTime>,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) hash: Option<String>,
}

pub fn scan_root(root: impl AsRef<Path>, options: &ScanOptions) -> Result<CleanupReport> {
    let mut progress = NullProgress;
    scan_root_with_progress(root, options, &mut progress)
}

pub fn scan_root_with_progress(
    root: impl AsRef<Path>,
    options: &ScanOptions,
    progress: &mut impl ProgressSink,
) -> Result<CleanupReport> {
    let root = root.as_ref();
    let mut exclusions = if options.no_default_excludes {
        Exclusions::new(Vec::new())
    } else {
        default_exclusions()
    };
    exclusions.extend(options.extra_excludes.clone());

    let mut candidates = Vec::new();
    let mut file_records = Vec::new();
    let mut errors = Vec::new();
    let mut total_files_scanned = 0;
    let mut bytes_scanned = 0;
    let skipped_paths = Cell::new(0);
    let min_size_bytes = options.min_size_mb.saturating_mul(1024 * 1024);
    let root_string = path_to_report_string(root);
    progress.on_event(ProgressEvent::Started {
        root: root_string.clone(),
    });

    let mut walker = WalkDir::new(root).follow_links(false);
    if let Some(max_depth) = options.max_depth {
        walker = walker.max_depth(max_depth);
    }

    let filter_exclusions = exclusions.clone();
    let include_hidden = options.include_hidden;
    for entry in walker.into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let path_text = path_to_report_string(entry.path());
        if filter_exclusions.is_excluded(&path_text) {
            skipped_paths.set(skipped_paths.get() + 1);
            return false;
        }
        if !include_hidden && is_hidden(entry.path(), entry) {
            skipped_paths.set(skipped_paths.get() + 1);
            return false;
        }
        true
    }) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let path = error
                    .path()
                    .map(path_to_report_string)
                    .unwrap_or_else(|| "<unknown>".into());
                if error.to_string().to_ascii_lowercase().contains("denied") {
                    errors.push(ScanError {
                        path,
                        message: "access denied".into(),
                    });
                } else {
                    errors.push(ScanError {
                        path,
                        message: error.to_string(),
                    });
                }
                progress.on_event(ProgressEvent::Scanning {
                    path: "<error>".into(),
                    stats: progress_stats(
                        total_files_scanned,
                        bytes_scanned,
                        candidates.len(),
                        skipped_paths.get(),
                        errors.len(),
                    ),
                });
                continue;
            }
        };

        let path_text = path_to_report_string(entry.path());
        if !entry.file_type().is_file() {
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(ScanError {
                    path: path_text.clone(),
                    message: error.to_string(),
                });
                progress.on_event(ProgressEvent::Scanning {
                    path: path_text,
                    stats: progress_stats(
                        total_files_scanned,
                        bytes_scanned,
                        candidates.len(),
                        skipped_paths.get(),
                        errors.len(),
                    ),
                });
                continue;
            }
        };

        let size = metadata.len();
        total_files_scanned += 1;
        bytes_scanned += size;

        if size < min_size_bytes {
            continue;
        }

        let extension = entry
            .path()
            .extension()
            .and_then(OsStr::to_str)
            .map(|value| value.to_ascii_lowercase());
        let created = metadata.created().ok();
        let modified = metadata.modified().ok();
        let hash = if options.hash_duplicates {
            progress.on_event(ProgressEvent::Hashing {
                path: path_text.clone(),
                stats: progress_stats(
                    total_files_scanned,
                    bytes_scanned,
                    candidates.len(),
                    skipped_paths.get(),
                    errors.len(),
                ),
            });
            duplicates::hash_file(entry.path()).ok()
        } else {
            None
        };
        file_records.push(FileRecord {
            path: path_text.clone(),
            size_bytes: size,
            file_name: entry.file_name().to_string_lossy().to_ascii_lowercase(),
            extension,
            created,
            modified,
            hash,
        });

        if let Some(mut candidate) = analyze_path(&path_text, size, created, modified) {
            candidate.attributes = metadata_attributes(entry.path(), &metadata);
            candidates.push(candidate);
        }
        progress.on_event(ProgressEvent::Scanning {
            path: path_text,
            stats: progress_stats(
                total_files_scanned,
                bytes_scanned,
                candidates.len(),
                skipped_paths.get(),
                errors.len(),
            ),
        });
    }

    candidates.extend(duplicates::duplicate_candidates(
        &file_records,
        options.hash_duplicates,
    ));
    let stats = progress_stats(
        total_files_scanned,
        bytes_scanned,
        candidates.len(),
        skipped_paths.get(),
        errors.len(),
    );
    progress.on_event(ProgressEvent::Ranking {
        stats: stats.clone(),
    });
    progress.on_event(ProgressEvent::ScanComplete {
        stats: stats.clone(),
    });

    Ok(build_report_with_skipped(
        vec![root_string],
        exclusions,
        candidates,
        errors,
        total_files_scanned,
        bytes_scanned,
        skipped_paths.get(),
    ))
}

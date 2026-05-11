use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::model::types::{CandidateCategory, CleanupCandidate, RiskTier};
use crate::util::system_time_to_utc;

use super::FileRecord;

pub(super) fn duplicate_candidates(
    records: &[FileRecord],
    use_hash: bool,
) -> Vec<CleanupCandidate> {
    let mut groups: BTreeMap<String, Vec<&FileRecord>> = BTreeMap::new();
    for record in records {
        let key = if use_hash {
            record
                .hash
                .as_ref()
                .map(|hash| format!("hash:{}:{}", record.size_bytes, hash))
                .unwrap_or_else(|| format!("metadata:{}:{}", record.file_name, record.size_bytes))
        } else {
            format!("metadata:{}:{}", record.file_name, record.size_bytes)
        };
        groups.entry(key).or_default().push(record);
    }

    let mut candidates = Vec::new();
    for group in groups.values().filter(|group| group.len() > 1) {
        for record in group {
            let evidence = if use_hash && record.hash.is_some() {
                "Another scanned file has the same SHA-256 hash and size"
            } else {
                "Another scanned file has the same file name and size"
            };
            candidates.push(CleanupCandidate {
                path: record.path.clone(),
                size_bytes: record.size_bytes,
                created_at: record.created.map(system_time_to_utc),
                modified_at: record.modified.map(system_time_to_utc),
                extension: record.extension.clone(),
                attributes: Vec::new(),
                category: CandidateCategory::DuplicateCandidate,
                risk_tier: RiskTier::ReviewRecommended,
                confidence: if use_hash && record.hash.is_some() {
                    92
                } else {
                    65
                },
                reasons: vec![evidence.into()],
                suggested_action:
                    "Compare locations and keep the authoritative copy before removing duplicates"
                        .into(),
            });
        }
    }
    candidates
}

pub(super) fn hash_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("hash {}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

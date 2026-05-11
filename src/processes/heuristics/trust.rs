use std::collections::BTreeMap;

use crate::processes::inspect::image::{ImageFacts, is_user_writable_location};
use crate::processes::inspect::signature::SignatureRecord;
use crate::processes::types::{
    ProcessCategory, ProcessFinding, ProcessReport, ProcessScanError, ProcessSeverity,
    ProcessSnapshot, SignatureStatus, StartupEntry,
};

pub(crate) fn classify(
    processes: &[ProcessSnapshot],
    startup_entries: &[StartupEntry],
    image_facts: &BTreeMap<String, ImageFacts>,
    signatures: &BTreeMap<String, SignatureRecord>,
    image_hashes: &BTreeMap<String, String>,
    report: &mut ProcessReport,
    inspection_errors: &[ProcessScanError],
) {
    let mut suspicious_seen: Vec<String> = Vec::new();

    for process in processes {
        let path = match process.path.as_deref() {
            Some(path) if !path.is_empty() => path,
            _ => continue,
        };
        let signature = signatures.get(path);
        let writable = is_user_writable_location(path);

        match signature.map(|record| record.status) {
            Some(SignatureStatus::NotSigned) | Some(SignatureStatus::HashMismatch) if writable => {
                let mut evidence = vec![format!("pid: {}", process.pid), format!("path: {path}")];
                if let Some(record) = signature {
                    evidence.push(format!("status: {:?}", record.status));
                }
                if let Some(hash) = image_hashes.get(path) {
                    evidence.push(format!("sha256: {hash}"));
                }
                report.findings.push(ProcessFinding {
                    category: ProcessCategory::UnsignedImage,
                    severity: ProcessSeverity::Action,
                    title: format!(
                        "unsigned binary running from user-writable path: {}",
                        process.name
                    ),
                    evidence,
                    suggested_action:
                        "Verify provenance; remove if you don't recognize the publisher".into(),
                });
                suspicious_seen.push(path.to_string());
            }
            _ => {
                if writable && !suspicious_seen.iter().any(|seen| seen == path) {
                    report.findings.push(ProcessFinding {
                        category: ProcessCategory::SuspiciousLocation,
                        severity: ProcessSeverity::Warning,
                        title: format!(
                            "{} runs from a user-writable location",
                            process.name,
                        ),
                        evidence: vec![format!("pid: {}", process.pid), format!("path: {path}")],
                        suggested_action:
                            "Many legitimate apps use AppData, but verify the publisher if it looks unfamiliar".into(),
                    });
                    suspicious_seen.push(path.to_string());
                }
            }
        }
    }

    for entry in startup_entries {
        let Some(path) = entry.image_path.as_deref() else {
            continue;
        };
        let facts = image_facts.get(path);
        let exists = facts.map(|facts| facts.exists).unwrap_or(true);
        if !exists {
            report.findings.push(ProcessFinding {
                category: ProcessCategory::OrphanRegistration,
                severity: ProcessSeverity::Warning,
                title: format!("startup entry points to a missing image: {}", entry.name),
                evidence: vec![
                    format!("source: {:?}", entry.source),
                    format!("command: {}", entry.command),
                    format!("missing path: {path}"),
                ],
                suggested_action: "Remove the orphan registration; the app was likely uninstalled"
                    .into(),
            });
        }
    }

    if !inspection_errors.is_empty() {
        report.errors.extend(inspection_errors.iter().cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::processes::inspect::image::ImageFacts;
    use crate::processes::types::StartupSource;

    fn snapshot(pid: u32, name: &str, path: &str) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: None,
            name: name.into(),
            path: Some(path.into()),
            working_set_bytes: 0,
            cpu_seconds: 0.0,
            start_time_unix_ms: None,
            company: None,
        }
    }

    fn signed(record: SignatureStatus) -> SignatureRecord {
        SignatureRecord {
            status: record,
            signer: None,
        }
    }

    #[test]
    fn unsigned_binary_in_user_writable_path_is_action() {
        let processes = vec![snapshot(
            1,
            "agent.exe",
            r"C:\Users\Gvent\AppData\Local\Temp\agent.exe",
        )];
        let mut signatures = BTreeMap::new();
        signatures.insert(
            r"C:\Users\Gvent\AppData\Local\Temp\agent.exe".into(),
            signed(SignatureStatus::NotSigned),
        );
        let mut hashes = BTreeMap::new();
        hashes.insert(
            r"C:\Users\Gvent\AppData\Local\Temp\agent.exe".into(),
            "deadbeef".into(),
        );
        let mut report = ProcessReport::default();
        classify(
            &processes,
            &[],
            &BTreeMap::new(),
            &signatures,
            &hashes,
            &mut report,
            &[],
        );
        assert!(report.findings.iter().any(|finding| {
            matches!(finding.category, ProcessCategory::UnsignedImage)
                && matches!(finding.severity, ProcessSeverity::Action)
                && finding.evidence.iter().any(|line| line.contains("sha256"))
        }));
    }

    #[test]
    fn missing_startup_image_is_orphan_registration() {
        let entries = vec![StartupEntry {
            source: StartupSource::HkcuRun,
            name: "Ghost".into(),
            command: r"C:\Tools\ghost.exe".into(),
            image_path: Some(r"C:\Tools\ghost.exe".into()),
            principal: None,
        }];
        let mut facts = BTreeMap::new();
        facts.insert(
            r"C:\Tools\ghost.exe".into(),
            ImageFacts {
                exists: false,
                user_writable_location: false,
            },
        );
        let mut report = ProcessReport::default();
        classify(
            &[],
            &entries,
            &facts,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &mut report,
            &[],
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| matches!(finding.category, ProcessCategory::OrphanRegistration))
        );
    }
}

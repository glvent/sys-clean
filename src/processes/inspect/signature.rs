use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::processes::types::SignatureStatus;
use crate::sys_cmd::run_with_timeout;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SignatureRecord {
    pub status: SignatureStatus,
    pub signer: Option<String>,
}

impl Default for SignatureStatus {
    fn default() -> Self {
        SignatureStatus::Unknown
    }
}

pub(crate) fn parse(json: &str) -> BTreeMap<String, SignatureRecord> {
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return BTreeMap::new(),
    };
    let rows: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => return BTreeMap::new(),
    };
    let mut out = BTreeMap::new();
    for row in rows {
        let path = row
            .get("Path")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let status_text = row
            .get("Status")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        let signer = row
            .get("Signer")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
        if let Some(path) = path {
            out.insert(
                path,
                SignatureRecord {
                    status: classify(status_text),
                    signer,
                },
            );
        }
    }
    out
}

fn classify(status: &str) -> SignatureStatus {
    match status {
        "Valid" => SignatureStatus::Valid,
        "NotSigned" => SignatureStatus::NotSigned,
        "HashMismatch" => SignatureStatus::HashMismatch,
        _ => SignatureStatus::Unknown,
    }
}

pub(crate) fn lookup(paths: &[String]) -> std::io::Result<BTreeMap<String, SignatureRecord>> {
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut script = String::from("@(");
    for (idx, path) in paths.iter().enumerate() {
        if idx > 0 {
            script.push(',');
        }
        script.push('\'');
        script.push_str(&path.replace('\'', "''"));
        script.push('\'');
    }
    script.push_str(") | ForEach-Object { Get-AuthenticodeSignature -FilePath $_ -ErrorAction SilentlyContinue } | Where-Object { $_ } | Select-Object Path, Status, @{ Name = 'Signer'; Expression = { $_.SignerCertificate.Subject } } | ConvertTo-Json -Compress -Depth 3");

    let output = run_with_timeout(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", script.as_str()],
        Duration::from_secs(20),
    )?;
    Ok(parse(&output.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
        {"Path":"C:\\Windows\\System32\\svchost.exe","Status":"Valid","Signer":"CN=Microsoft Windows, O=Microsoft Corporation"},
        {"Path":"C:\\Tools\\unsigned.exe","Status":"NotSigned","Signer":""},
        {"Path":"C:\\Tools\\tampered.exe","Status":"HashMismatch","Signer":null}
    ]"#;

    #[test]
    fn parse_classifies_three_known_statuses() {
        let map = parse(FIXTURE);
        assert_eq!(map.len(), 3);
        assert_eq!(
            map[r"C:\Windows\System32\svchost.exe"].status,
            SignatureStatus::Valid,
        );
        assert_eq!(
            map[r"C:\Tools\unsigned.exe"].status,
            SignatureStatus::NotSigned,
        );
        assert_eq!(
            map[r"C:\Tools\tampered.exe"].status,
            SignatureStatus::HashMismatch,
        );
        assert!(map[r"C:\Windows\System32\svchost.exe"]
            .signer
            .as_deref()
            .unwrap()
            .contains("Microsoft"));
    }

    #[test]
    fn parse_handles_single_object() {
        let map = parse(r#"{"Path":"C:\\app.exe","Status":"Valid","Signer":"CN=ACME"}"#);
        assert_eq!(map.len(), 1);
        assert_eq!(map[r"C:\app.exe"].status, SignatureStatus::Valid);
    }

    #[test]
    fn parse_handles_garbage() {
        assert!(parse("").is_empty());
        assert!(parse("not json").is_empty());
    }
}

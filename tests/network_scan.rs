#![cfg(target_os = "windows")]

use std::time::{Duration, Instant};

use sys_clean::NullProgress;
use sys_clean::network::{NetworkOptions, scan};

#[test]
fn passive_scan_returns_within_budget_and_has_stable_shape() {
    let mut sink = NullProgress;
    let started = Instant::now();
    let report = scan(&NetworkOptions { active: false }, &mut sink);
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(20),
        "passive scan took too long: {elapsed:?}",
    );
    assert!(!report.probed_active);
    let json = serde_json::to_value(&report).expect("serialize network report");
    assert!(json.get("findings").is_some());
    assert!(json.get("errors").is_some());
    assert!(json["findings"].is_array());
    assert!(json["errors"].is_array());
}

#[test]
#[ignore = "active probes; run with `cargo test -- --ignored` after setting RUN_NETWORK_ACTIVE_TESTS=1"]
fn active_scan_runs_without_panicking() {
    if std::env::var("RUN_NETWORK_ACTIVE_TESTS").is_err() {
        return;
    }
    let mut sink = NullProgress;
    let report = scan(&NetworkOptions { active: true }, &mut sink);
    assert!(report.probed_active);
}

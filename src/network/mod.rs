pub mod types;

pub(crate) mod cmd;
pub(crate) mod config;
pub(crate) mod probe;

use crate::model::types::{ProgressEvent, ProgressSink};

pub use types::{
    NetworkCategory, NetworkFinding, NetworkOptions, NetworkReport, NetworkScanError,
    NetworkSeverity,
};

pub fn scan(options: &NetworkOptions, progress: &mut impl ProgressSink) -> NetworkReport {
    let mut report = NetworkReport {
        probed_active: options.active,
        ..Default::default()
    };

    progress.on_event(ProgressEvent::NetworkProbing { kind: "wifi" });
    config::wifi::collect(&mut report);
    progress.on_event(ProgressEvent::NetworkProbing { kind: "adapters" });
    config::adapters::collect(&mut report);
    progress.on_event(ProgressEvent::NetworkProbing { kind: "hosts" });
    config::hosts::collect(&mut report);
    progress.on_event(ProgressEvent::NetworkProbing { kind: "dns_cache" });
    config::dns_cache::collect(&mut report);
    progress.on_event(ProgressEvent::NetworkProbing { kind: "shares" });
    config::shares::collect(&mut report);

    if options.active {
        progress.on_event(ProgressEvent::NetworkProbing { kind: "ping" });
        probe::ping::collect(&mut report);
        progress.on_event(ProgressEvent::NetworkProbing { kind: "dns" });
        probe::dns::collect(&mut report);
        progress.on_event(ProgressEvent::NetworkProbing { kind: "mtu" });
        probe::mtu::collect(&mut report);
    }

    for finding in &report.findings {
        progress.on_event(ProgressEvent::NetworkFinding {
            category: finding.category,
            severity: finding.severity,
        });
    }

    report
}

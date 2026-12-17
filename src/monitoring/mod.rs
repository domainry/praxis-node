mod collector;
mod contract;
mod openmetrics;
mod runtime_samples;
pub(crate) use runtime_samples::runtime_samples;

#[cfg(test)]
mod tests;

pub use collector::{DependencyKind, NodeMonitoring, SloOperation};
pub use contract::{ObservationEnvelope, ProtocolDescriptor};
pub use openmetrics::write_openmetrics;

use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const DESCRIPTOR_PATH: &str = "/internal/monitoring/v2/descriptor";
pub const SNAPSHOT_PATH: &str = "/internal/monitoring/v2/snapshot";
pub const METRICS_PATH: &str = "/metrics";

const CONTRACT_VERSION: &str = "domainry-monitoring-observation-v2";
const PROTOCOL_VERSION: &str = "domainry-monitoring-protocol-v2";
const OWNER: &str = "node";
const MODULE: &str = "praxis_node";
const OBSERVATION_WINDOW_MILLIS: i64 = 5 * 60 * 1_000;
const OBSERVATION_WINDOW_SECONDS: i64 = OBSERVATION_WINDOW_MILLIS / 1_000;
const DEPENDENCY_FRESHNESS_MILLIS: i64 = 60 * 1_000;
const MAX_OPERATION_EVENTS: usize = 4_096;

const CAPACITY_KEYS: [&str; 5] = [
    "node.cpu_reservation",
    "node.disk",
    "node.memory_reservation",
    "node.runtime_slots",
    "node.volume_reservation",
];
const DEPENDENCY_KEYS: [&str; 4] = [
    "node.control",
    "node.docker",
    "node.host_firewall",
    "node.relay",
];
const SLO_KEYS: [&str; 5] = [
    "node.artifact_upload",
    "node.ensure_runtime",
    "node.image_pull",
    "node.security_template_validation",
    "node.snapshot",
];

fn now_millis() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}

fn timestamp(millis: i64) -> String {
    match OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000) {
        Ok(value) => value
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned()),
        Err(_) => "1970-01-01T00:00:00Z".to_owned(),
    }
}

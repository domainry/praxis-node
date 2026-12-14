use super::collector::{DependencyKind, NodeMonitoring, SloOperation};
use super::contract::{CapacityObservation, OwnerDescriptor, QueueObservation};
use super::write_openmetrics;
use crate::state::PostgresNodeStateRepository;
use std::path::PathBuf;
use std::time::Instant;

#[test]
fn descriptor_hash_is_stable_and_lowercase() {
    let descriptor = OwnerDescriptor::for_node();
    assert_eq!(
        descriptor.schema_hash(),
        "8ea87e35a687b9cb953e13134375731946421e3f9bcc1d25367296bb5a93cab4"
    );
    assert_eq!(descriptor.schema_hash().len(), 64);
    assert!(
        descriptor
            .schema_hash()
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
}

#[test]
fn capacity_growth_and_exhaustion_eta_never_fabricate_unknown_or_unlimited_values() {
    let growing = CapacityObservation::with_limit(
        "node.runtime_slots",
        "runtime_slot",
        "runtimes",
        4.0,
        10.0,
        1_800_000_000_000,
        "node_runtime_slots",
    )
    .with_observed_growth(Some(0.5));
    assert_eq!(growing.net_growth_rate(), Some(0.5));
    assert_eq!(growing.exhaustion_eta_seconds(), Some(12.0));
    let encoded = serde_json::to_value(&growing).unwrap();
    assert_eq!(encoded["net_growth_rate"], 0.5);
    assert_eq!(encoded["exhaustion_eta_seconds"], 12.0);

    let flat = CapacityObservation::with_limit(
        "node.runtime_slots",
        "runtime_slot",
        "runtimes",
        4.0,
        10.0,
        1_800_000_000_000,
        "node_runtime_slots",
    )
    .with_observed_growth(Some(0.0));
    assert_eq!(flat.net_growth_rate(), Some(0.0));
    assert_eq!(flat.exhaustion_eta_seconds(), None);

    let unlimited = CapacityObservation::without_limit(
        "node.volume_reservation",
        "volume_reservation",
        "bytes",
        1024.0,
        1_800_000_000_000,
        "node_volume_reservation",
    )
    .with_observed_growth(Some(10.0));
    assert_eq!(unlimited.configured_limit(), None);
    assert_eq!(unlimited.headroom(), None);
    assert_eq!(unlimited.net_growth_rate(), Some(10.0));
    assert_eq!(unlimited.exhaustion_eta_seconds(), None);

    let unknown = CapacityObservation::with_limit(
        "node.disk",
        "disk",
        "bytes",
        0.0,
        0.0,
        1_800_000_000_000,
        "node_disk_capacity",
    )
    .with_observed_growth(Some(10.0));
    assert_eq!(unknown.net_growth_rate(), None);
    assert_eq!(unknown.exhaustion_eta_seconds(), None);
    let unknown_json = serde_json::to_value(&unknown).unwrap();
    assert!(unknown_json.get("net_growth_rate").is_none());
    assert!(unknown_json.get("exhaustion_eta_seconds").is_none());
}

#[test]
fn queue_observation_preserves_unknown_not_configured_and_typed_drain_fields() {
    let not_configured = QueueObservation::not_configured("node.work_queue", "node_local", "jobs");
    let encoded = serde_json::to_value(&not_configured).unwrap();
    assert_eq!(encoded["meta"]["availability"], "not_configured");
    assert_eq!(encoded["state"], "unknown");
    for absent in [
        "depth",
        "oldest_age_seconds",
        "arrival_rate",
        "completion_rate",
        "drain_eta_seconds",
        "worker_capacity",
        "retry_count",
        "dead_letter_count",
        "capacity_key",
    ] {
        assert!(encoded.get(absent).is_none(), "unexpected {absent}");
    }

    let unknown = QueueObservation::unknown(
        "node.work_queue",
        "node_local",
        "jobs",
        "queue_not_observed",
    );
    let unknown_json = serde_json::to_value(&unknown).unwrap();
    assert_eq!(unknown_json["meta"]["availability"], "unknown");
    assert!(unknown_json.get("drain_eta_seconds").is_none());

    let converging = QueueObservation::observed(
        "node.work_queue",
        "node_local",
        "jobs",
        1_800_000_000_000,
        300,
        10.0,
        Some(45.0),
        Some(1.0),
        Some(3.0),
        Some(4.0),
        Some(2),
        Some(1),
        Some("node.runtime_slots"),
    );
    let converging_json = serde_json::to_value(&converging).unwrap();
    assert_eq!(converging_json["state"], "converging");
    assert_eq!(converging_json["drain_eta_seconds"], 5.0);
    assert_eq!(converging_json["oldest_age_seconds"], 45.0);
    assert_eq!(converging_json["worker_capacity"], 4.0);
    assert_eq!(converging_json["retry_count"], 2);
    assert_eq!(converging_json["dead_letter_count"], 1);
    assert_eq!(converging_json["capacity_key"], "node.runtime_slots");

    let growing = QueueObservation::observed(
        "node.work_queue",
        "node_local",
        "jobs",
        1_800_000_000_000,
        300,
        10.0,
        None,
        Some(4.0),
        Some(1.0),
        None,
        None,
        None,
        None,
    );
    let growing_json = serde_json::to_value(&growing).unwrap();
    assert_eq!(growing_json["state"], "growing");
    assert!(growing_json.get("drain_eta_seconds").is_none());
}

#[test]
fn recorder_keeps_only_bounded_non_identifying_facts() {
    let monitoring = NodeMonitoring::new(true);
    monitoring.record_dependency(DependencyKind::Control, true, Instant::now());
    monitoring.record_operation(SloOperation::EnsureRuntime, false);
    let encoded = serde_json::to_string(&monitoring.descriptor()).unwrap();
    assert!(!encoded.contains("tenant"));
    assert!(!encoded.contains("runtime_id"));
    assert!(!encoded.contains("token"));
}

#[tokio::test]
async fn snapshot_contains_only_aggregate_low_sensitivity_facts() {
    let Some(pool) = crate::database::test_pool().await else {
        return;
    };
    let directory = test_directory("aggregate-snapshot");
    let store = PostgresNodeStateRepository::open(&directory, pool.clone())
        .await
        .unwrap();
    let monitoring = NodeMonitoring::new(false);
    let snapshot = monitoring
        .snapshot_at(&store, &directory, None, false, 1_800_000_000_000)
        .await
        .unwrap();
    let encoded = serde_json::to_string(&snapshot).unwrap();
    assert!(!encoded.contains("net_growth_rate"));
    assert!(!encoded.contains("exhaustion_eta_seconds"));

    let second = monitoring
        .snapshot_at(&store, &directory, None, false, 1_800_000_010_000)
        .await
        .unwrap();
    let metrics = write_openmetrics(&second);
    assert!(metrics.contains("domainry_owner_capacity_net_growth_rate"));

    assert!(encoded.contains("\"runtime_id\":\"praxis_node_local\""));
    for forbidden in [
        "tenant_id",
        "user_id",
        "runtime_owner_key",
        "node_id",
        "container_name",
        "environment",
        "authorization",
        "access_token",
        "secret",
        directory.to_string_lossy().as_ref(),
    ] {
        assert!(!encoded.contains(forbidden), "snapshot leaked {forbidden}");
    }
    assert!(encoded.len() < 64 * 1024);

    drop(store);
    crate::database::close_test_pool(pool).await;
    let _ = std::fs::remove_dir_all(directory);
}

fn test_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "praxis-node-monitoring-{label}-{}",
        uuid::Uuid::now_v7()
    ))
}

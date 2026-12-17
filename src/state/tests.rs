use super::cipher::RuntimeStateCipher;
use super::{
    NodeOperationRecord, NodeStateRepository, OperationOutcome, SqliteNodeStateRepository,
    StoredLaunchReceipt, StoredRuntime, StoredSnapshot,
};
use praxis_protocol::{
    CommandId, LeaseId, NodeId, OciImage, Runtime, RuntimeDriverKind, RuntimeId,
    RuntimeLaunchReceipt, RuntimeLease, RuntimeOwnerKey, RuntimeResources, RuntimeSpec,
    RuntimeStatus, SafeCheckpoint, Snapshot, SnapshotId, SnapshotStatus, UnixMillis,
};
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::test]
async fn state_round_trips_and_rejects_stale_or_conflicting_leases() {
    let directory = test_directory("round-trip");
    let pool = crate::database::open(&directory).await.unwrap();
    let store = SqliteNodeStateRepository::open(&directory, pool.clone())
        .await
        .unwrap();
    let repo: Arc<dyn NodeStateRepository> = Arc::new(store);
    let first_node_id = repo.node_id().await.unwrap();
    assert_eq!(repo.node_id().await.unwrap(), first_node_id);

    let current_lease = lease("owner-a", "runtime-a", 2);
    repo.claim_lease(&current_lease).await.unwrap();
    assert!(
        repo.claim_lease(&lease("owner-a", "runtime-a", 1))
            .await
            .unwrap_err()
            .to_string()
            .contains("stale Runtime fencing token")
    );

    let runtime = stored_runtime(current_lease.clone());
    repo.reserve_runtime(&runtime, &test_capacity())
        .await
        .unwrap();
    assert_eq!(
        repo.runtime(&runtime.runtime.runtime_id)
            .await
            .unwrap()
            .unwrap()
            .runtime,
        runtime.runtime
    );
    assert_eq!(repo.list_runtimes().await.unwrap().len(), 1);
    let reservations = repo.list_reservations().await.unwrap();
    assert_eq!(reservations.len(), 1);
    assert_eq!(reservations[0].cpu_millis, 1_000);
    assert_eq!(reservations[0].memory_bytes, 1_073_741_824);
    assert_eq!(reservations[0].volume_bytes, 10_737_418_240);
    assert_eq!(reservations[0].pids_limit, 256);

    assert!(
        repo.claim_lease(&lease("owner-a", "runtime-b", 3))
            .await
            .unwrap_err()
            .to_string()
            .contains("Runtime owner already has a different Runtime")
    );

    let receipt = StoredLaunchReceipt {
        runtime_owner_key: RuntimeOwnerKey("owner-a".into()),
        receipt: RuntimeLaunchReceipt {
            runtime_id: RuntimeId("runtime-a".into()),
            node_id: first_node_id.clone(),
            driver: RuntimeDriverKind::Docker,
            image_digest: "sha256:digest".into(),
            security_profile_revision: "runtime-security-v1".into(),
            network_policy_revision: "runtime-network-v1".into(),
            fencing_token: 2,
            workload_id: "0123456789abcdef".into(),
            volume_id: "runtime-a-data".into(),
            network_id: "fedcba9876543210".into(),
            launched_at: UnixMillis(20),
        },
        recorded_at: UnixMillis(21),
    };
    repo.save_launch_receipt(&receipt).await.unwrap();
    assert_eq!(
        repo.launch_receipt(&RuntimeId("runtime-a".into()))
            .await
            .unwrap(),
        Some(receipt.clone())
    );
    let foreign_receipt = StoredLaunchReceipt {
        runtime_owner_key: RuntimeOwnerKey("owner-b".into()),
        ..receipt.clone()
    };
    assert!(
        repo.save_launch_receipt(&foreign_receipt)
            .await
            .unwrap_err()
            .to_string()
            .contains("Launch receipt owner does not match")
    );

    let command_id = CommandId("command-a".into());
    assert!(!repo.command_processed(&command_id).await.unwrap());
    repo.mark_command_processed(&command_id).await.unwrap();
    assert!(repo.command_processed(&command_id).await.unwrap());

    let operation = NodeOperationRecord {
        operation_id: "op-1".into(),
        command_id: Some(command_id.clone()),
        runtime_id: Some(RuntimeId("runtime-a".into())),
        runtime_owner_key: Some(RuntimeOwnerKey("owner-a".into())),
        operation_kind: "runtime.create".into(),
        outcome: OperationOutcome::Succeeded,
        recorded_at: UnixMillis(30),
    };
    repo.record_operation(&operation).await.unwrap();
    assert_eq!(
        repo.list_recent_operations(10).await.unwrap(),
        vec![operation.clone()]
    );

    let snapshot = StoredSnapshot {
        snapshot: Snapshot {
            snapshot_id: SnapshotId("snapshot-a".into()),
            runtime_owner_key: RuntimeOwnerKey("owner-a".into()),
            runtime_id: RuntimeId("runtime-a".into()),
            source_node_id: NodeId("node-a".into()),
            fencing_token: 1,
            checkpoint: checkpoint(),
            status: SnapshotStatus::Ready,
            artifact_upload_id: Some("upload-a".into()),
            content_digest: Some("sha256:digest".into()),
            size_bytes: Some(123),
            created_at: UnixMillis(10),
        },
        archive_path: PathBuf::from("/private/snapshot-a.tar.zst"),
    };
    repo.save_snapshot(&snapshot).await.unwrap();
    assert_eq!(
        repo.snapshot(&snapshot.snapshot.snapshot_id)
            .await
            .unwrap()
            .unwrap()
            .snapshot,
        snapshot.snapshot
    );
    assert_eq!(repo.list_snapshots().await.unwrap().len(), 1);

    let foreign_snapshot = StoredSnapshot {
        snapshot: Snapshot {
            runtime_owner_key: RuntimeOwnerKey("owner-b".into()),
            ..snapshot.snapshot.clone()
        },
        archive_path: snapshot.archive_path.clone(),
    };
    assert!(repo.save_snapshot(&foreign_snapshot).await.is_err());

    let encrypted: Vec<u8> =
        sqlx::query_scalar("SELECT secret_ciphertext FROM runtime_instances WHERE runtime_id = ?1")
            .bind(&runtime.runtime.runtime_id.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !encrypted
            .windows(runtime.secret_key.expose().len())
            .any(|window| window == runtime.secret_key.expose().as_bytes())
    );

    drop(repo);
    pool.close().await;
    let pool = crate::database::open(&directory).await.unwrap();
    let restarted = SqliteNodeStateRepository::open(&directory, pool.clone())
        .await
        .unwrap();
    assert!(
        restarted
            .decrypt_runtime_secret("another-runtime", "owner-a", &encrypted)
            .is_err()
    );
    assert_eq!(restarted.node_id().await.unwrap(), first_node_id);
    assert!(restarted.command_processed(&command_id).await.unwrap());
    assert!(
        restarted
            .claim_lease(&lease("owner-a", "runtime-a", 1))
            .await
            .is_err()
    );
    assert_eq!(
        restarted
            .cpu_set(&runtime.runtime.runtime_id)
            .await
            .unwrap(),
        [2]
    );
    assert_eq!(restarted.list_snapshots().await.unwrap().len(), 1);
    assert_eq!(
        restarted
            .runtime(&runtime.runtime.runtime_id)
            .await
            .unwrap()
            .unwrap()
            .secret_key
            .expose(),
        runtime.secret_key.expose()
    );
    assert_eq!(restarted.list_reservations().await.unwrap().len(), 1);
    assert_eq!(
        restarted
            .launch_receipt(&RuntimeId("runtime-a".into()))
            .await
            .unwrap(),
        Some(receipt)
    );
    assert_eq!(
        restarted.list_recent_operations(10).await.unwrap(),
        vec![operation]
    );

    let mut deleting = runtime.clone();
    deleting.runtime.status = RuntimeStatus::Deleting;
    restarted.save_runtime(&deleting).await.unwrap();
    restarted.cleanup_deleted_runtimes().await.unwrap();
    assert!(restarted.list_runtimes().await.unwrap().is_empty());
    assert!(restarted.list_reservations().await.unwrap().is_empty());
    assert!(
        restarted
            .launch_receipt(&RuntimeId("runtime-a".into()))
            .await
            .unwrap()
            .is_none()
    );

    drop(restarted);
    pool.close().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn concurrent_node_state_writes_preserve_isolation_and_consistency() {
    let directory = test_directory("concurrent");
    let pool = crate::database::open(&directory).await.unwrap();
    let store: Arc<dyn NodeStateRepository> = Arc::new(
        SqliteNodeStateRepository::open(&directory, pool.clone())
            .await
            .unwrap(),
    );

    let lease_a = lease("owner-a", "runtime-a", 1);
    let lease_b = lease("owner-b", "runtime-b", 1);
    let runtime_a = stored_runtime(lease_a.clone());
    let mut runtime_b = stored_runtime(lease_b.clone());
    runtime_b.container_name = "runtime-b".into();
    runtime_b.volume_name = "runtime-b-data".into();

    let (claim_a, claim_b) = tokio::join!(store.claim_lease(&lease_a), store.claim_lease(&lease_b));
    claim_a.unwrap();
    claim_b.unwrap();

    let shared_command = CommandId("cmd-shared".into());
    let cap = test_capacity();
    let (save_a, save_b, cmd_a, cmd_b) = tokio::join!(
        store.reserve_runtime(&runtime_a, &cap),
        store.reserve_runtime(&runtime_b, &cap),
        store.mark_command_processed(&shared_command),
        store.mark_command_processed(&shared_command),
    );
    save_a.unwrap();
    save_b.unwrap();
    let a = store.cpu_set(&runtime_a.runtime.runtime_id).await.unwrap();
    let b = store.cpu_set(&runtime_b.runtime.runtime_id).await.unwrap();
    assert_ne!(a, b);
    assert!(a == [2] || a == [7]);
    assert!(b == [2] || b == [7]);
    store.reserve_runtime(&runtime_a, &cap).await.unwrap();
    assert_eq!(
        store.cpu_set(&runtime_a.runtime.runtime_id).await.unwrap(),
        a
    );
    let mut third = stored_runtime(lease("owner-c", "runtime-c", 1));
    third.container_name = "runtime-c".into();
    assert!(
        store
            .reserve_runtime(&third, &cap)
            .await
            .unwrap_err()
            .to_string()
            .contains("insufficient dedicated CPUs")
    );
    assert!(
        store
            .runtime(&third.runtime.runtime_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.save_runtime(&third).await.is_err());
    cmd_a.unwrap();
    cmd_b.unwrap();

    let mut foreign_overwrite = runtime_a.clone();
    foreign_overwrite.runtime.runtime_owner_key = RuntimeOwnerKey("owner-b".into());
    assert!(store.save_runtime(&foreign_overwrite).await.is_err());

    assert_eq!(store.list_runtimes().await.unwrap().len(), 2);
    assert_eq!(store.list_reservations().await.unwrap().len(), 2);
    assert!(
        store
            .command_processed(&CommandId("cmd-shared".into()))
            .await
            .unwrap()
    );

    drop(store);
    pool.close().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn encryption_key_is_private_and_rejects_unsafe_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = test_directory("permissions");
    crate::secure_file::prepare_private_directory(&directory, "test").unwrap();
    let path = directory.join("node-state-encryption-key");
    RuntimeStateCipher::load(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
        0
    );
    let alias = directory.join("alias");
    symlink(&path, &alias).unwrap();
    assert!(RuntimeStateCipher::load(&alias).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(RuntimeStateCipher::load(&path).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}

fn lease(runtime_owner_key: &str, runtime_id: &str, fencing_token: u64) -> RuntimeLease {
    RuntimeLease {
        lease_id: LeaseId(format!("lease-{fencing_token}")),
        runtime_owner_key: RuntimeOwnerKey(runtime_owner_key.into()),
        runtime_id: RuntimeId(runtime_id.into()),
        node_id: NodeId("node-a".into()),
        fencing_token,
        issued_at: UnixMillis(1),
        expires_at: UnixMillis(100),
    }
}

fn stored_runtime(lease: RuntimeLease) -> StoredRuntime {
    StoredRuntime {
        runtime: Runtime {
            runtime_id: lease.runtime_id.clone(),
            runtime_owner_key: lease.runtime_owner_key.clone(),
            node_id: lease.node_id.clone(),
            spec: RuntimeSpec {
                driver: RuntimeDriverKind::Docker,
                image: OciImage {
                    reference: "registry.example/runtime".into(),
                    digest: "sha256:digest".into(),
                },
                resources: RuntimeResources {
                    cpu_millis: 1_000,
                    memory_bytes: 1_073_741_824,
                    volume_bytes: 10_737_418_240,
                    pids_limit: 256,
                },
                security_profile_revision: "runtime-security-v1".into(),
                network_policy_revision: "runtime-network-v1".into(),
            },
            status: RuntimeStatus::Ready,
            lease,
            created_at: UnixMillis(1),
            updated_at: UnixMillis(2),
        },
        container_name: "runtime-a".into(),
        volume_name: "runtime-a-data".into(),
        secret_key: crate::access::RuntimeAccessSecret::generate().unwrap(),
        endpoint: Some("http://127.0.0.1:32000".into()),
        last_checkpoint: Some(checkpoint()),
    }
}

fn checkpoint() -> SafeCheckpoint {
    SafeCheckpoint {
        checkpoint_id: "checkpoint-a".into(),
        created_at: UnixMillis(2),
    }
}

fn test_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "praxis-node-state-{label}-{}",
        uuid::Uuid::now_v7()
    ))
}

fn test_capacity() -> super::Capacity {
    super::Capacity {
        cpus: [0, 2, 7].into_iter().collect(),
        resources: praxis_protocol::NodeResources {
            cpu_total_millis: 3000,
            cpu_available_millis: 3000,
            memory_total_bytes: 4 << 30,
            memory_available_bytes: 3 << 30,
            disk_total_bytes: 32 << 30,
            disk_available_bytes: 25 << 30,
        },
    }
}

#[test]
fn capacity_rejects_fractional_cpu_memory_disk_and_overflow() {
    let cap = test_capacity();
    let mut r = stored_runtime(lease("owner", "runtime", 1))
        .runtime
        .spec
        .resources;
    assert!(cap.check(&r, (0, 0, 0), 0).is_ok());
    assert!(cap.check(&r, (0, 3 << 30, 0), 0).is_err());
    assert!(cap.check(&r, (0, 0, 18 << 30), 0).is_err());
    assert!(cap.check(&r, (0, i64::MAX, 0), 0).is_err());
    r.cpu_millis = 500;
    assert!(cap.check(&r, (0, 0, 0), 0).is_err());
}

#[tokio::test]
async fn upgrade_reservation_allocates_incrementally_and_rolls_back_on_shortage() {
    let dir = test_directory("upgrade");
    let pool = crate::database::open(&dir).await.unwrap();
    let repo = SqliteNodeStateRepository::open(&dir, pool).await.unwrap();
    let cap = test_capacity(); // cpus {0, 2, 7} -> 0 reserved for host, {2, 7} allocatable (2 CPUs)
    let mut rt = stored_runtime(lease("owner-up", "runtime-up", 1));
    repo.reserve_runtime(&rt, &cap).await.unwrap();
    assert_eq!(repo.cpu_set(&rt.runtime.runtime_id).await.unwrap(), vec![2]);

    // Upgrade from 1 vCPU / 1 GiB -> 2 vCPU / 2 GiB succeeds incrementally.
    rt.runtime.spec.resources.cpu_millis = 2_000;
    rt.runtime.spec.resources.memory_bytes = 2 << 30;
    repo.reserve_runtime(&rt, &cap).await.unwrap();
    assert_eq!(repo.cpu_set(&rt.runtime.runtime_id).await.unwrap(), vec![2, 7]);

    // Upgrade to 3 vCPU exceeds allocatable CPUs (2) and rolls back cleanly.
    rt.runtime.spec.resources.cpu_millis = 3_000;
    assert!(repo.reserve_runtime(&rt, &cap).await.is_err());
    assert_eq!(repo.cpu_set(&rt.runtime.runtime_id).await.unwrap(), vec![2, 7]);

    // Downgrade back to 1 vCPU releases CPU 7.
    rt.runtime.spec.resources.cpu_millis = 1_000;
    rt.runtime.spec.resources.memory_bytes = 1 << 30;
    repo.reserve_runtime(&rt, &cap).await.unwrap();
    assert_eq!(repo.cpu_set(&rt.runtime.runtime_id).await.unwrap(), vec![2]);

    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn space_pressure_locks_at_100_and_unlocks_with_hysteresis() {
    let dir = test_directory("space-pressure");
    let pool = crate::database::open(&dir).await.unwrap();
    let repo = SqliteNodeStateRepository::open(&dir, pool).await.unwrap();
    let rt = stored_runtime(lease("owner-sp", "runtime-sp", 1));
    let space = |free_mb: u64, inodes_free: u64| {
        super::VolumeSpace::parse(
            &format!("1048576 2000 {free_mb} 10000 {inodes_free}"),
            2000 << 20,
        )
        .unwrap()
    };

    assert_eq!(repo.volume_pressure_level(&rt.volume_name, "owner-sp").await.unwrap(), 0);
    assert_eq!(repo.record_space(&rt, space(400, 10000)).await.unwrap(), 80);
    assert_eq!(repo.record_space(&rt, space(200, 10000)).await.unwrap(), 90);
    assert_eq!(repo.record_space(&rt, space(0, 10000)).await.unwrap(), 100);
    assert_eq!(repo.volume_pressure_level(&rt.volume_name, "owner-sp").await.unwrap(), 100);
    // Still locked at 95% used (100 MiB free out of 2000 MiB).
    assert_eq!(repo.record_space(&rt, space(100, 10000)).await.unwrap(), 100);
    // Unlocks once <95% used, >=64 MiB free, >=128 inodes free.
    assert_eq!(repo.record_space(&rt, space(101, 501)).await.unwrap(), 90);
    assert_eq!(repo.volume_pressure_level(&rt.volume_name, "owner-sp").await.unwrap(), 90);
    // Ownership mismatch rejected.
    assert!(repo.volume_pressure_level(&rt.volume_name, "other-owner").await.is_err());

    // Q03: Events are stored outside the personal volume, deduplicated, and track transitions.
    let events = repo.pending_volume_pressure_events().await.unwrap();
    let levels: Vec<(i64, i64)> = events.iter().map(|e| (e.previous_level, e.level)).collect();
    assert_eq!(levels, vec![(0, 80), (80, 90), (90, 100), (100, 90)]);
    // Repeated probe at 90% emits no duplicate event.
    assert_eq!(repo.record_space(&rt, space(150, 10000)).await.unwrap(), 90);
    assert_eq!(repo.pending_volume_pressure_events().await.unwrap().len(), 4);
    // Mark all delivered, recover to 0%, then jump straight 0 -> 100 (emits single 100 event).
    for ev in &events {
        repo.mark_volume_pressure_event_delivered(&ev.event_id).await.unwrap();
    }
    assert_eq!(repo.record_space(&rt, space(1000, 10000)).await.unwrap(), 0);
    assert_eq!(repo.record_space(&rt, space(0, 10000)).await.unwrap(), 100);
    let after_jump: Vec<(i64, i64)> = repo
        .pending_volume_pressure_events()
        .await
        .unwrap()
        .iter()
        .map(|e| (e.previous_level, e.level))
        .collect();
    assert_eq!(after_jump, vec![(90, 0), (0, 100)]);

    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn owner_volume_tracking_distinguishes_first_create_from_missing_volume() {
    let dir = test_directory("owner-volume");
    let pool = crate::database::open(&dir).await.unwrap();
    let repo = SqliteNodeStateRepository::open(&dir, pool).await.unwrap();

    assert!(!repo.is_known_owner_volume("vol-alice", "owner-alice").await.unwrap());
    repo.record_owner_volume("vol-alice", "owner-alice").await.unwrap();
    assert!(repo.is_known_owner_volume("vol-alice", "owner-alice").await.unwrap());
    // Idempotent re-record for same owner succeeds.
    repo.record_owner_volume("vol-alice", "owner-alice").await.unwrap();
    // Different owner attempting to claim same volume is rejected.
    assert!(repo.record_owner_volume("vol-alice", "owner-bob").await.is_err());
    assert!(repo.is_known_owner_volume("vol-alice", "owner-bob").await.is_err());

    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[path = "member_gate_tests.rs"]
mod member_gate_tests;

#[tokio::test]
async fn only_newer_owner_fence_retires_unacknowledged_limit_events() -> anyhow::Result<()> {
    let dir = test_directory("limit-generations");
    let pool = crate::database::open(&dir).await?;
    let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    let a = stored_runtime(lease("owner-a", "runtime-a", 1));
    let b = stored_runtime(lease("owner-b", "runtime-b", 1));
    for record in [&a, &b] {
        repo.claim_lease(&record.runtime.lease).await?;
        repo.record_limit_check(record, true).await?;
    }
    let initial = repo.pending_limit_events().await?;
    assert_eq!(initial.len(), 2);
    repo.claim_lease(&a.runtime.lease).await?;
    assert_eq!(repo.pending_limit_events().await?, initial);

    let next = stored_runtime(lease("owner-a", "runtime-a", 2));
    repo.claim_lease(&next.runtime.lease).await?;
    assert!(repo.claim_lease(&a.runtime.lease).await.is_err());
    repo.record_limit_check(&a, false).await?; // a late sample of the old assignment
    repo.record_limit_check(&next, true).await?;
    let reopened = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    let pending = reopened.pending_limit_events().await?;
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0], initial[1]);
    assert_eq!(pending[1].runtime_owner_key, "owner-a");
    assert_eq!(pending[1].fencing_revision, 2);
    let undelivered: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM member_limit_events WHERE delivered=0 AND runtime_owner_key='owner-a' AND fencing_revision=1",
    ).fetch_one(&pool).await?;
    assert_eq!(undelivered, 2);
    pool.close().await;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

async fn force_limit_full(
    pool: &sqlx::SqlitePool,
    dir: &std::path::Path,
    full_disk: bool,
) -> anyhow::Result<()> {
    // Force SQLite itself to report SQLITE_FULL without filling the host disk.
    sqlx::query("CREATE TABLE pressure_probe (data BLOB)")
        .execute(pool)
        .await?;
    sqlx::query(
        "CREATE TRIGGER unavailable BEFORE INSERT ON member_limit_events
         WHEN NEW.runtime_id != 'runtime-b' BEGIN INSERT INTO pressure_probe VALUES(zeroblob(1048576)); END",
    ).execute(pool).await?;
    if full_disk {
        use crate::cleanup::{FilesystemRole, probe_one_filesystem};
        use std::io::Write;
        let probe = || probe_one_filesystem(FilesystemRole::NodeState, dir);
        assert_eq!(probe()?.bytes_total, 16 * 1024 * 1024);
        assert!(dir.join("limit-retry.reserve.0").is_file());
        let mut filler = std::fs::File::create_new(dir.join("filler"))?;
        let error = filler.write_all(&vec![0; 16 * 1024 * 1024]).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(probe()?.bytes_available, 0);
        return Ok(());
    }
    let mut connections = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        let mut conn = pool.acquire().await?;
        sqlx::query("PRAGMA max_page_count=1")
            .execute(&mut *conn)
            .await?;
        connections.push(conn);
    }
    drop(connections);
    Ok(())
}

#[tokio::test]
async fn limit_reporter_retries_stopped_members_after_sqlite_write_failure() -> anyhow::Result<()> {
    let dir = test_directory("limit-retry");
    let pool = crate::database::open(&dir).await?;
    let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    let a = stored_runtime(lease("owner-a", "runtime-a", 1));
    let b = stored_runtime(lease("owner-b", "runtime-b", 1));
    let c = stored_runtime(lease("owner-c", "runtime-c", 1));
    for record in [&a, &b, &c] {
        repo.claim_lease(&record.runtime.lease).await?;
    }
    force_limit_full(&pool, &dir, false).await?;
    for _ in 0..3 {
        let err = repo.record_limit_check(&a, true).await.unwrap_err();
        let db = err
            .downcast_ref::<sqlx::Error>()
            .and_then(sqlx::Error::as_database_error);
        assert_eq!(db.and_then(|e| e.code()).as_deref(), Some("13"), "{err}");
        assert!(repo.record_limit_check(&c, true).await.is_err());
    }
    // A has stopped and will never sample again. C recovered before the disk did.
    assert!(repo.record_limit_check(&c, false).await.is_err());
    repo.record_limit_check(&b, true).await?;
    let pending = repo.pending_limit_events().await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].runtime_id, "runtime-b");
    repo.ack_limit_event(&pending[0].event_id).await?;
    sqlx::query("DROP TRIGGER unavailable")
        .execute(&pool)
        .await?;
    let (first, second) = tokio::join!(repo.pending_limit_events(), repo.pending_limit_events());
    first?;
    second?;
    let pending = repo.pending_limit_events().await?;
    assert_eq!(pending.len(), 3);
    assert!(
        pending
            .iter()
            .any(|e| e.runtime_id == "runtime-a" && e.active)
    );
    let states: Vec<_> = pending
        .iter()
        .filter(|e| e.runtime_id == "runtime-c")
        .map(|e| e.active)
        .collect();
    assert_eq!(states, [true, false]);
    let reopened = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    assert_eq!(reopened.pending_limit_events().await?, pending);
    pool.close().await;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn limit_journal_survives_process_exit_and_commit_before_unlink() -> anyhow::Result<()> {
    use std::fs;
    use std::process::Command;
    const CHILD: &str = "PRAXIS_TEST_LIMIT_CRASH_DIR";
    let a = stored_runtime(lease("owner-a", "runtime-a", 1));
    let c = stored_runtime(lease("owner-c", "runtime-c", 1));
    let full_disk = std::env::var("PRAXIS_TEST_LIMIT_TMPFS").as_deref() == Ok("yes");
    if let Some(path) = std::env::var_os(CHILD) {
        let dir = PathBuf::from(path);
        let pool = crate::database::open(&dir).await?;
        let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
        for member in [&a, &c] {
            repo.claim_lease(&member.runtime.lease).await?;
        }
        force_limit_full(&pool, &dir, full_disk).await?;
        for (member, failed) in [(&a, true), (&c, true), (&c, false)] {
            let e = repo.record_limit_check(member, failed).await.unwrap_err();
            let db = e
                .downcast_ref::<sqlx::Error>()
                .and_then(sqlx::Error::as_database_error);
            assert_eq!(db.and_then(|e| e.code()).as_deref(), Some("13"), "{e}");
        }
        // No drop handlers, no graceful shutdown, no reporter flush.
        std::process::exit(73);
    }
    let dir = test_directory("limit-crash");
    let child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "state::tests::limit_journal_survives_process_exit_and_commit_before_unlink",
        ])
        .env(CHILD, &dir)
        .output()?;
    assert_eq!(child.status.code(), Some(73), "{child:?}");
    if full_disk {
        assert!(!dir.join("limit-retry.reserve.0").exists());
        fs::remove_file(dir.join("filler"))?;
    }
    let journal = dir.join("limit-retry");
    let mut files = Vec::new();
    for entry in fs::read_dir(&journal)? {
        let path = entry?.path();
        let data = fs::read(&path)?;
        files.push((path, data));
    }
    assert_eq!(files.len(), 2);
    let pool = crate::database::open(&dir).await?;
    sqlx::query("DROP TRIGGER unavailable")
        .execute(&pool)
        .await?;
    let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    let pending = repo.pending_limit_events().await?;
    if full_disk {
        assert!(dir.join("limit-retry.reserve.0").is_file());
    }
    assert_eq!(pending.len(), 3);
    assert!(
        pending
            .iter()
            .any(|e| e.runtime_id == "runtime-a" && e.active)
    );
    assert_eq!(
        pending
            .iter()
            .filter(|e| e.runtime_id == "runtime-c")
            .map(|e| e.active)
            .collect::<Vec<_>>(),
        [true, false]
    );
    assert_eq!(fs::read_dir(&journal)?.count(), 0);
    drop(repo);
    // Recreate the precise on-disk overlap after commit and before unlink.
    for (path, data) in files {
        crate::secure_file::write_private_new(&path, "test journal", &data, 8192)?;
    }
    let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    assert_eq!(repo.pending_limit_events().await?, pending);
    assert_eq!(fs::read_dir(&journal)?.count(), 0);
    pool.close().await;
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn recovered_limit_journal_preserves_fence_and_rejects_swapped_path() -> anyhow::Result<()> {
    let dir = test_directory("limit-fence");
    let pool = crate::database::open(&dir).await?;
    let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    let old = stored_runtime(lease("owner-a", "runtime-a", 1));
    repo.claim_lease(&old.runtime.lease).await?;
    force_limit_full(&pool, &dir, false).await?;
    assert!(repo.record_limit_check(&old, true).await.is_err());
    drop(repo);
    sqlx::query("DROP TRIGGER unavailable")
        .execute(&pool)
        .await?;
    let path = std::fs::read_dir(dir.join("limit-retry"))?
        .next()
        .unwrap()?
        .path();
    let swapped = path.with_file_name("wrong.json");
    std::fs::rename(&path, &swapped)?;
    assert!(
        SqliteNodeStateRepository::open(&dir, pool.clone())
            .await
            .is_err()
    );
    std::fs::rename(&swapped, &path)?;
    let repo = SqliteNodeStateRepository::open(&dir, pool.clone()).await?;
    let new = stored_runtime(lease("owner-a", "runtime-a", 2));
    repo.claim_lease(&new.runtime.lease).await?;
    repo.record_limit_check(&new, true).await?;
    let pending = repo.pending_limit_events().await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].fencing_revision, 2);
    assert!(!path.exists());
    let old_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM member_limit_events WHERE fencing_revision=1 AND delivered=0",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(old_count, 1);
    pool.close().await;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

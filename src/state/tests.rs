use super::cipher::RuntimeStateCipher;
use super::{
    NodeOperationRecord, NodeStateRepository, OperationOutcome, PostgresNodeStateRepository,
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
    let Some(pool) = crate::database::test_pool().await else {
        return;
    };
    let directory = test_directory("round-trip");
    let store = PostgresNodeStateRepository::open(&directory, pool.clone())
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
    repo.save_runtime(&runtime).await.unwrap();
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
        sqlx::query_scalar("SELECT secret_ciphertext FROM runtime_instances WHERE runtime_id = $1")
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
    let restarted = PostgresNodeStateRepository::open(&directory, pool.clone())
        .await
        .unwrap();
    assert!(
        restarted
            .decrypt_runtime_secret("another-runtime", "owner-a", &encrypted)
            .is_err()
    );
    assert_eq!(restarted.node_id().await.unwrap(), first_node_id);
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
    crate::database::close_test_pool(pool).await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn concurrent_node_state_writes_preserve_isolation_and_consistency() {
    let Some(pool) = crate::database::test_pool().await else {
        return;
    };
    let directory = test_directory("concurrent");
    let store: Arc<dyn NodeStateRepository> = Arc::new(
        PostgresNodeStateRepository::open(&directory, pool.clone())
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
    let (save_a, save_b, cmd_a, cmd_b) = tokio::join!(
        store.save_runtime(&runtime_a),
        store.save_runtime(&runtime_b),
        store.mark_command_processed(&shared_command),
        store.mark_command_processed(&shared_command),
    );
    save_a.unwrap();
    save_b.unwrap();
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
    crate::database::close_test_pool(pool).await;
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

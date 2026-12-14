#[cfg(test)]
use super::OperationOutcome;
use super::cipher::RuntimeStateCipher;
use super::{
    NodeOperationRecord, NodeStateRepository, RuntimeReservation, StoredLaunchReceipt,
    StoredRuntime, StoredSnapshot,
};
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
#[cfg(test)]
use praxis_protocol::RuntimeLaunchReceipt;
use praxis_protocol::{
    CommandId, NodeId, Runtime, RuntimeId, RuntimeLease, RuntimeOwnerKey, SnapshotId, UnixMillis,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::path::Path;

pub struct PostgresNodeStateRepository {
    pool: PgPool,
    state_cipher: RuntimeStateCipher,
}

const BASELINE: &str = r#"
CREATE TABLE IF NOT EXISTS node_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    node_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_owner_fences (
    runtime_owner_key TEXT PRIMARY KEY,
    fencing_token BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_instances (
    runtime_id TEXT PRIMARY KEY,
    runtime_owner_key TEXT NOT NULL UNIQUE,
    runtime_json TEXT NOT NULL,
    container_name TEXT NOT NULL UNIQUE,
    volume_name TEXT NOT NULL,
    secret_ciphertext BYTEA NOT NULL,
    endpoint TEXT,
    checkpoint_json TEXT
);
CREATE TABLE IF NOT EXISTS runtime_reservations (
    runtime_id TEXT PRIMARY KEY,
    runtime_owner_key TEXT NOT NULL UNIQUE,
    cpu_millis BIGINT NOT NULL CHECK (cpu_millis >= 0),
    memory_bytes BIGINT NOT NULL CHECK (memory_bytes >= 0),
    volume_bytes BIGINT NOT NULL CHECK (volume_bytes >= 0),
    pids_limit BIGINT NOT NULL CHECK (pids_limit >= 0),
    updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_launch_receipts (
    runtime_id TEXT PRIMARY KEY,
    runtime_owner_key TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    recorded_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS processed_commands (
    command_id TEXT PRIMARY KEY,
    processed_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS node_operation_journal (
    operation_id TEXT PRIMARY KEY,
    command_id TEXT,
    runtime_id TEXT,
    runtime_owner_key TEXT,
    operation_kind TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    recorded_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_node_operation_journal_time
    ON node_operation_journal (recorded_at DESC, operation_id DESC);
CREATE TABLE IF NOT EXISTS runtime_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    runtime_owner_key TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    snapshot_json TEXT NOT NULL,
    archive_path TEXT NOT NULL
);
"#;

const RUNTIME_PROJECTION: &str =
    "runtime_id, runtime_owner_key, runtime_json, container_name, volume_name,
     secret_ciphertext, endpoint, checkpoint_json";

const MAX_JOURNAL_ENTRIES: i64 = 10_000;

impl PostgresNodeStateRepository {
    pub async fn open(data_dir: &Path, pool: PgPool) -> Result<Self> {
        crate::secure_file::prepare_private_directory(data_dir, "Node data directory")?;
        let state_cipher = RuntimeStateCipher::load(&data_dir.join("node-state-encryption-key"))?;
        let mut transaction = pool.begin().await.map_err(database_error)?;
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(5256567635532213251)")
            .execute(&mut *transaction)
            .await
            .map_err(database_error)?;
        sqlx::raw_sql(BASELINE)
            .execute(&mut *transaction)
            .await
            .map_err(database_error)?;
        transaction.commit().await.map_err(database_error)?;
        Ok(Self { pool, state_cipher })
    }

    async fn begin_runtime_write(&self) -> Result<Transaction<'_, Postgres>> {
        let mut transaction = self.pool.begin().await.map_err(database_error)?;
        sqlx::query("LOCK TABLE runtime_owner_fences IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(database_error)?;
        Ok(transaction)
    }

    fn decode_runtime_row(&self, row: PgRow) -> Result<StoredRuntime> {
        let runtime_id: &str = row.try_get("runtime_id").map_err(database_error)?;
        let owner_key: &str = row.try_get("runtime_owner_key").map_err(database_error)?;
        let runtime: Runtime =
            serde_json::from_str(row.try_get("runtime_json").map_err(database_error)?)?;
        ensure!(
            runtime.runtime_id.0 == runtime_id && runtime.runtime_owner_key.0 == owner_key,
            "stored Runtime identifiers do not match"
        );
        let secret_key = self.state_cipher.decrypt_runtime_secret(
            runtime_id,
            owner_key,
            row.try_get("secret_ciphertext").map_err(database_error)?,
        )?;
        Ok(StoredRuntime {
            runtime,
            secret_key,
            container_name: row.try_get("container_name").map_err(database_error)?,
            volume_name: row.try_get("volume_name").map_err(database_error)?,
            endpoint: row.try_get("endpoint").map_err(database_error)?,
            last_checkpoint: row
                .try_get::<Option<&str>, _>("checkpoint_json")
                .map_err(database_error)?
                .map(serde_json::from_str)
                .transpose()?,
        })
    }

    #[cfg(test)]
    pub(super) fn decrypt_runtime_secret(
        &self,
        runtime_id: &str,
        owner: &str,
        envelope: &[u8],
    ) -> Result<crate::access::RuntimeAccessSecret> {
        self.state_cipher
            .decrypt_runtime_secret(runtime_id, owner, envelope)
    }
}

#[async_trait]
impl NodeStateRepository for PostgresNodeStateRepository {
    async fn node_id(&self) -> Result<NodeId> {
        self.resolve_node_id(None).await
    }

    async fn resolve_node_id(&self, configured: Option<String>) -> Result<NodeId> {
        let configured = configured
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if let Some(value) = configured.as_deref() {
            ensure!(
                value.len() <= 128
                    && value.bytes().all(|byte| byte.is_ascii_alphanumeric()
                        || matches!(byte, b'-' | b'_' | b'.' | b':')),
                "configured Node ID is invalid"
            );
        }
        let mut transaction = self.pool.begin().await.map_err(database_error)?;
        let generated = configured
            .clone()
            .unwrap_or_else(|| format!("node_{}", uuid::Uuid::now_v7()));
        sqlx::query(
            "INSERT INTO node_identity (singleton, node_id) VALUES (1, $1)
             ON CONFLICT (singleton) DO NOTHING",
        )
        .bind(generated)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        let node_id: String =
            sqlx::query_scalar("SELECT node_id FROM node_identity WHERE singleton = 1")
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_error)?;
        ensure!(
            configured
                .as_deref()
                .is_none_or(|expected| expected == node_id),
            "configured Node ID does not match persisted Node identity"
        );
        transaction.commit().await.map_err(database_error)?;
        Ok(NodeId(node_id))
    }

    async fn claim_lease(&self, lease: &RuntimeLease) -> Result<()> {
        let token = i64::try_from(lease.fencing_token).context("fencing token overflow")?;
        let mut transaction = self.begin_runtime_write().await?;
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT fencing_token FROM runtime_owner_fences WHERE runtime_owner_key = $1",
        )
        .bind(&lease.runtime_owner_key.0)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(database_error)?;
        ensure!(
            current.is_none_or(|current| token >= current),
            "stale Runtime fencing token"
        );
        let conflict: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM runtime_instances WHERE runtime_owner_key = $1 AND runtime_id <> $2)",
        )
        .bind(&lease.runtime_owner_key.0)
        .bind(&lease.runtime_id.0)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database_error)?;
        ensure!(!conflict, "Runtime owner already has a different Runtime");
        sqlx::query(
            "INSERT INTO runtime_owner_fences (runtime_owner_key, fencing_token) VALUES ($1, $2)
             ON CONFLICT (runtime_owner_key) DO UPDATE SET fencing_token = excluded.fencing_token",
        )
        .bind(&lease.runtime_owner_key.0)
        .bind(token)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        transaction.commit().await.map_err(database_error)?;
        Ok(())
    }

    async fn save_runtime(&self, stored: &StoredRuntime) -> Result<()> {
        let runtime_id = &stored.runtime.runtime_id.0;
        let owner_key = &stored.runtime.runtime_owner_key.0;
        let checkpoint_json = stored
            .last_checkpoint
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let secret_ciphertext =
            self.state_cipher
                .encrypt_runtime_secret(runtime_id, owner_key, &stored.secret_key)?;
        let resources = &stored.runtime.spec.resources;
        let cpu_millis = i64::from(resources.cpu_millis);
        let memory_bytes =
            i64::try_from(resources.memory_bytes).context("Runtime memory reservation overflow")?;
        let volume_bytes =
            i64::try_from(resources.volume_bytes).context("Runtime volume reservation overflow")?;
        let pids_limit = i64::from(resources.pids_limit);

        let mut transaction = self.begin_runtime_write().await?;
        let result = sqlx::query(
            r#"
            INSERT INTO runtime_instances (
                runtime_id, runtime_owner_key, runtime_json, container_name,
                volume_name, secret_ciphertext, endpoint, checkpoint_json
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (runtime_id) DO UPDATE SET
                runtime_json = excluded.runtime_json,
                container_name = excluded.container_name,
                volume_name = excluded.volume_name,
                secret_ciphertext = excluded.secret_ciphertext,
                endpoint = excluded.endpoint,
                checkpoint_json = excluded.checkpoint_json
            WHERE runtime_instances.runtime_owner_key = excluded.runtime_owner_key
            "#,
        )
        .bind(runtime_id)
        .bind(owner_key)
        .bind(serde_json::to_string(&stored.runtime)?)
        .bind(&stored.container_name)
        .bind(&stored.volume_name)
        .bind(secret_ciphertext)
        .bind(&stored.endpoint)
        .bind(checkpoint_json)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        ensure!(result.rows_affected() == 1, "Runtime owner does not match");

        let reservation = sqlx::query(
            r#"
            INSERT INTO runtime_reservations (
                runtime_id, runtime_owner_key, cpu_millis, memory_bytes,
                volume_bytes, pids_limit, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (runtime_id) DO UPDATE SET
                cpu_millis = excluded.cpu_millis,
                memory_bytes = excluded.memory_bytes,
                volume_bytes = excluded.volume_bytes,
                pids_limit = excluded.pids_limit,
                updated_at = excluded.updated_at
            WHERE runtime_reservations.runtime_owner_key = excluded.runtime_owner_key
            "#,
        )
        .bind(runtime_id)
        .bind(owner_key)
        .bind(cpu_millis)
        .bind(memory_bytes)
        .bind(volume_bytes)
        .bind(pids_limit)
        .bind(stored.runtime.updated_at.0)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        ensure!(
            reservation.rows_affected() == 1,
            "Runtime reservation owner does not match"
        );
        transaction.commit().await.map_err(database_error)?;
        Ok(())
    }

    async fn runtime(&self, runtime_id: &RuntimeId) -> Result<Option<StoredRuntime>> {
        let query = sqlx::AssertSqlSafe(format!(
            "SELECT {RUNTIME_PROJECTION} FROM runtime_instances WHERE runtime_id = $1"
        ));
        let row = sqlx::query(query)
            .bind(&runtime_id.0)
            .fetch_optional(&self.pool)
            .await
            .map_err(database_error)?;
        row.map(|row| self.decode_runtime_row(row)).transpose()
    }

    async fn cleanup_deleted_runtimes(&self) -> Result<()> {
        let mut transaction = self.begin_runtime_write().await?;
        let deleting = serde_json::to_value(praxis_protocol::RuntimeStatus::Deleting)?
            .as_str()
            .context("Runtime status must be a string")?
            .to_owned();
        let deleted_ids: Vec<String> = sqlx::query_scalar(
            "DELETE FROM runtime_instances
             WHERE runtime_json::jsonb ->> 'status' = $1
             RETURNING runtime_id",
        )
        .bind(deleting)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database_error)?;
        if !deleted_ids.is_empty() {
            sqlx::query("DELETE FROM runtime_reservations WHERE runtime_id = ANY($1)")
                .bind(&deleted_ids)
                .execute(&mut *transaction)
                .await
                .map_err(database_error)?;
            sqlx::query("DELETE FROM runtime_launch_receipts WHERE runtime_id = ANY($1)")
                .bind(&deleted_ids)
                .execute(&mut *transaction)
                .await
                .map_err(database_error)?;
        }
        transaction.commit().await.map_err(database_error)?;
        Ok(())
    }

    async fn list_runtimes(&self) -> Result<Vec<StoredRuntime>> {
        let query = sqlx::AssertSqlSafe(format!(
            "SELECT {RUNTIME_PROJECTION} FROM runtime_instances ORDER BY runtime_id"
        ));
        let rows = sqlx::query(query)
            .fetch_all(&self.pool)
            .await
            .map_err(database_error)?;
        rows.into_iter()
            .map(|row| self.decode_runtime_row(row))
            .collect()
    }

    async fn list_reservations(&self) -> Result<Vec<RuntimeReservation>> {
        let rows = sqlx::query(
            "SELECT runtime_id, runtime_owner_key, cpu_millis, memory_bytes,
                    volume_bytes, pids_limit, updated_at
             FROM runtime_reservations
             ORDER BY runtime_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;
        rows.into_iter().map(decode_reservation_row).collect()
    }

    async fn save_launch_receipt(&self, stored: &StoredLaunchReceipt) -> Result<()> {
        let result = sqlx::query(
            r#"
            INSERT INTO runtime_launch_receipts (
                runtime_id, runtime_owner_key, receipt_json, recorded_at
            ) VALUES ($1, $2, $3, $4)
            ON CONFLICT (runtime_id) DO UPDATE SET
                receipt_json = excluded.receipt_json,
                recorded_at = excluded.recorded_at
            WHERE runtime_launch_receipts.runtime_owner_key = excluded.runtime_owner_key
            "#,
        )
        .bind(&stored.receipt.runtime_id.0)
        .bind(&stored.runtime_owner_key.0)
        .bind(serde_json::to_string(&stored.receipt)?)
        .bind(stored.recorded_at.0)
        .execute(&self.pool)
        .await
        .map_err(database_error)?;
        ensure!(
            result.rows_affected() == 1,
            "Launch receipt owner does not match"
        );
        Ok(())
    }

    #[cfg(test)]
    async fn launch_receipt(&self, runtime_id: &RuntimeId) -> Result<Option<StoredLaunchReceipt>> {
        let row = sqlx::query(
            "SELECT runtime_owner_key, receipt_json, recorded_at
             FROM runtime_launch_receipts
             WHERE runtime_id = $1",
        )
        .bind(&runtime_id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(database_error)?;
        row.map(decode_launch_receipt_row).transpose()
    }

    async fn save_snapshot(&self, stored: &StoredSnapshot) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO runtime_snapshots (
                snapshot_id, runtime_owner_key, runtime_id, snapshot_json, archive_path
            ) VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (snapshot_id) DO UPDATE SET
                snapshot_json = excluded.snapshot_json,
                archive_path = excluded.archive_path
            WHERE runtime_snapshots.runtime_owner_key = excluded.runtime_owner_key
              AND runtime_snapshots.runtime_id = excluded.runtime_id
            "#,
        )
        .bind(&stored.snapshot.snapshot_id.0)
        .bind(&stored.snapshot.runtime_owner_key.0)
        .bind(&stored.snapshot.runtime_id.0)
        .bind(serde_json::to_string(&stored.snapshot)?)
        .bind(stored.archive_path.to_string_lossy().as_ref())
        .execute(&self.pool)
        .await
        .map_err(database_error)
        .and_then(|result| {
            ensure!(
                result.rows_affected() == 1,
                "Snapshot owner or Runtime does not match"
            );
            Ok(())
        })
    }

    async fn snapshot(&self, snapshot_id: &SnapshotId) -> Result<Option<StoredSnapshot>> {
        let row = sqlx::query(
            "SELECT snapshot_json, archive_path FROM runtime_snapshots WHERE snapshot_id = $1",
        )
        .bind(&snapshot_id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(database_error)?;
        row.map(decode_snapshot_row).transpose()
    }

    async fn list_snapshots(&self) -> Result<Vec<StoredSnapshot>> {
        let rows = sqlx::query(
            "SELECT snapshot_json, archive_path FROM runtime_snapshots ORDER BY snapshot_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;
        rows.into_iter().map(decode_snapshot_row).collect()
    }

    async fn command_processed(&self, command_id: &CommandId) -> Result<bool> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM processed_commands WHERE command_id = $1)")
            .bind(&command_id.0)
            .fetch_one(&self.pool)
            .await
            .map_err(database_error)
    }

    async fn mark_command_processed(&self, command_id: &CommandId) -> Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        sqlx::query(
            "INSERT INTO processed_commands (command_id, processed_at) VALUES ($1, $2)
             ON CONFLICT (command_id) DO NOTHING",
        )
        .bind(&command_id.0)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(database_error)?;
        Ok(())
    }

    async fn record_operation(&self, record: &NodeOperationRecord) -> Result<()> {
        ensure!(
            !record.operation_id.trim().is_empty() && !record.operation_kind.trim().is_empty(),
            "Node operation journal record is invalid"
        );
        let mut transaction = self.pool.begin().await.map_err(database_error)?;
        sqlx::query(
            r#"
            INSERT INTO node_operation_journal (
                operation_id, command_id, runtime_id, runtime_owner_key,
                operation_kind, outcome, recorded_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (operation_id) DO NOTHING
            "#,
        )
        .bind(&record.operation_id)
        .bind(record.command_id.as_ref().map(|id| id.0.as_str()))
        .bind(record.runtime_id.as_ref().map(|id| id.0.as_str()))
        .bind(record.runtime_owner_key.as_ref().map(|key| key.0.as_str()))
        .bind(&record.operation_kind)
        .bind(record.outcome.as_str())
        .bind(record.recorded_at.0)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        sqlx::query(
            "DELETE FROM node_operation_journal WHERE operation_id IN (
                SELECT operation_id FROM node_operation_journal
                ORDER BY recorded_at DESC, operation_id DESC OFFSET $1
             )",
        )
        .bind(MAX_JOURNAL_ENTRIES)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        transaction.commit().await.map_err(database_error)?;
        Ok(())
    }

    #[cfg(test)]
    async fn list_recent_operations(&self, limit: usize) -> Result<Vec<NodeOperationRecord>> {
        let limit = i64::try_from(limit.min(500)).context("operation journal limit overflow")?;
        let rows = sqlx::query(
            "SELECT operation_id, command_id, runtime_id, runtime_owner_key,
                    operation_kind, outcome, recorded_at
             FROM node_operation_journal
             ORDER BY recorded_at DESC, operation_id DESC
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;
        rows.into_iter().map(decode_operation_row).collect()
    }
}

fn decode_snapshot_row(row: PgRow) -> Result<StoredSnapshot> {
    Ok(StoredSnapshot {
        snapshot: serde_json::from_str(row.try_get("snapshot_json").map_err(database_error)?)?,
        archive_path: row
            .try_get::<String, _>("archive_path")
            .map_err(database_error)?
            .into(),
    })
}

fn decode_reservation_row(row: PgRow) -> Result<RuntimeReservation> {
    let cpu_millis: i64 = row.try_get("cpu_millis").map_err(database_error)?;
    let memory_bytes: i64 = row.try_get("memory_bytes").map_err(database_error)?;
    let volume_bytes: i64 = row.try_get("volume_bytes").map_err(database_error)?;
    let pids_limit: i64 = row.try_get("pids_limit").map_err(database_error)?;
    Ok(RuntimeReservation {
        runtime_id: RuntimeId(row.try_get("runtime_id").map_err(database_error)?),
        runtime_owner_key: RuntimeOwnerKey(
            row.try_get("runtime_owner_key").map_err(database_error)?,
        ),
        cpu_millis: u32::try_from(cpu_millis)?,
        memory_bytes: u64::try_from(memory_bytes)?,
        volume_bytes: u64::try_from(volume_bytes)?,
        pids_limit: u32::try_from(pids_limit)?,
        updated_at: UnixMillis(row.try_get("updated_at").map_err(database_error)?),
    })
}

#[cfg(test)]
fn decode_launch_receipt_row(row: PgRow) -> Result<StoredLaunchReceipt> {
    let receipt: RuntimeLaunchReceipt =
        serde_json::from_str(row.try_get("receipt_json").map_err(database_error)?)?;
    Ok(StoredLaunchReceipt {
        runtime_owner_key: RuntimeOwnerKey(
            row.try_get("runtime_owner_key").map_err(database_error)?,
        ),
        receipt,
        recorded_at: UnixMillis(row.try_get("recorded_at").map_err(database_error)?),
    })
}

#[cfg(test)]
fn decode_operation_row(row: PgRow) -> Result<NodeOperationRecord> {
    let outcome: &str = row.try_get("outcome").map_err(database_error)?;
    Ok(NodeOperationRecord {
        operation_id: row.try_get("operation_id").map_err(database_error)?,
        command_id: row
            .try_get::<Option<String>, _>("command_id")
            .map_err(database_error)?
            .map(CommandId),
        runtime_id: row
            .try_get::<Option<String>, _>("runtime_id")
            .map_err(database_error)?
            .map(RuntimeId),
        runtime_owner_key: row
            .try_get::<Option<String>, _>("runtime_owner_key")
            .map_err(database_error)?
            .map(RuntimeOwnerKey),
        operation_kind: row.try_get("operation_kind").map_err(database_error)?,
        outcome: OperationOutcome::parse(outcome)?,
        recorded_at: UnixMillis(row.try_get("recorded_at").map_err(database_error)?),
    })
}

fn database_error(_: sqlx::Error) -> anyhow::Error {
    anyhow!("Node PostgreSQL state operation failed")
}

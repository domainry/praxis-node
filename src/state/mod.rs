mod cipher;
mod postgres;
#[cfg(test)]
mod tests;

pub use postgres::PostgresNodeStateRepository;

use anyhow::Result;
use async_trait::async_trait;
use praxis_protocol::{
    CommandId, NodeId, Runtime, RuntimeId, RuntimeLaunchReceipt, RuntimeLease, RuntimeOwnerKey,
    SafeCheckpoint, Snapshot, SnapshotId, UnixMillis,
};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct StoredRuntime {
    pub runtime: Runtime,
    pub container_name: String,
    pub volume_name: String,
    pub secret_key: crate::access::RuntimeAccessSecret,
    pub endpoint: Option<String>,
    pub last_checkpoint: Option<SafeCheckpoint>,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub snapshot: Snapshot,
    pub archive_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLaunchReceipt {
    pub runtime_owner_key: RuntimeOwnerKey,
    pub receipt: RuntimeLaunchReceipt,
    pub recorded_at: UnixMillis,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeReservation {
    pub runtime_id: RuntimeId,
    pub runtime_owner_key: RuntimeOwnerKey,
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub volume_bytes: u64,
    pub pids_limit: u32,
    pub updated_at: UnixMillis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationOutcome {
    Succeeded,
    Failed,
}

impl OperationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    #[cfg(test)]
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            _ => anyhow::bail!("stored Node operation outcome is invalid"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeOperationRecord {
    pub operation_id: String,
    pub command_id: Option<CommandId>,
    pub runtime_id: Option<RuntimeId>,
    pub runtime_owner_key: Option<RuntimeOwnerKey>,
    pub operation_kind: String,
    pub outcome: OperationOutcome,
    pub recorded_at: UnixMillis,
}

#[async_trait]
pub trait NodeStateRepository: Send + Sync {
    async fn node_id(&self) -> Result<NodeId>;
    async fn resolve_node_id(&self, configured: Option<String>) -> Result<NodeId>;
    async fn claim_lease(&self, lease: &RuntimeLease) -> Result<()>;
    async fn save_runtime(&self, stored: &StoredRuntime) -> Result<()>;
    async fn runtime(&self, runtime_id: &RuntimeId) -> Result<Option<StoredRuntime>>;
    async fn cleanup_deleted_runtimes(&self) -> Result<()>;
    async fn list_runtimes(&self) -> Result<Vec<StoredRuntime>>;
    async fn list_reservations(&self) -> Result<Vec<RuntimeReservation>>;
    async fn save_launch_receipt(&self, stored: &StoredLaunchReceipt) -> Result<()>;
    #[cfg(test)]
    async fn launch_receipt(&self, runtime_id: &RuntimeId) -> Result<Option<StoredLaunchReceipt>>;
    async fn save_snapshot(&self, stored: &StoredSnapshot) -> Result<()>;
    async fn snapshot(&self, snapshot_id: &SnapshotId) -> Result<Option<StoredSnapshot>>;
    async fn list_snapshots(&self) -> Result<Vec<StoredSnapshot>>;
    async fn command_processed(&self, command_id: &CommandId) -> Result<bool>;
    async fn mark_command_processed(&self, command_id: &CommandId) -> Result<()>;
    async fn record_operation(&self, record: &NodeOperationRecord) -> Result<()>;
    #[cfg(test)]
    async fn list_recent_operations(&self, limit: usize) -> Result<Vec<NodeOperationRecord>>;
}

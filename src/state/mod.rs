#[cfg(target_os = "linux")]
pub(crate) mod member_audit;
mod space;
pub use space::VolumeSpace;
mod capacity;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod cgroup;
#[cfg_attr(not(test), allow(dead_code))]
pub mod member_accounts;
pub use capacity::{Capacity, parse_cpus};
mod cipher;
mod sqlite;
#[cfg(test)]
mod tests;

pub use sqlite::SqliteNodeStateRepository;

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

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitEvent {
    pub sequence: i64,
    pub runtime_id: String,
    pub fencing_revision: i64,
    pub event_id: String,
    pub runtime_owner_key: String,
    pub active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumePressureEvent {
    pub sequence: i64,
    pub runtime_id: String,
    pub fencing_revision: i64,
    pub event_id: String,
    pub volume_name: String,
    pub runtime_owner_key: String,
    pub previous_level: i64,
    pub level: i64,
    pub bytes_free: u64,
    pub inodes_free: u64,
    pub created_at: i64,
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
    async fn reserve_runtime(&self, stored: &StoredRuntime, capacity: &Capacity) -> Result<()>;
    async fn record_space(&self, stored: &StoredRuntime, space: VolumeSpace) -> Result<i64>;
    async fn volume_pressure_level(&self, volume_name: &str, owner_key: &str) -> Result<i64>;
    async fn record_limit_check(&self, stored: &StoredRuntime, failed: bool) -> Result<()>;
    async fn pending_limit_events(&self) -> Result<Vec<LimitEvent>>;
    async fn ack_limit_event(&self, id: &str) -> Result<()>;
    async fn pending_volume_pressure_events(&self) -> Result<Vec<VolumePressureEvent>>;
    async fn mark_volume_pressure_event_delivered(&self, event_id: &str) -> Result<()>;
    async fn record_owner_volume(&self, volume_name: &str, owner_key: &str) -> Result<()>;
    async fn is_known_owner_volume(&self, volume_name: &str, owner_key: &str) -> Result<bool>;
    async fn cpu_set(&self, id: &RuntimeId) -> Result<Vec<i64>>;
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

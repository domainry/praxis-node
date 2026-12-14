use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

const MAX_SECURITY_EVENTS: i64 = 50_000;
const NODE_IDENTITY_DOMAIN: &[u8] = b"praxis-node-egress-node-identity-v1\0";
const RUNTIME_IDENTITY_DOMAIN: &[u8] = b"praxis-node-egress-runtime-identity-v1\0";
const DESTINATION_DOMAIN: &[u8] = b"praxis-node-egress-destination-v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDenialReason {
    BrokerCapacityExceeded,
    PolicyUnavailable,
    ConnectHeadersExceeded,
    ConnectReadFailed,
    ConnectTruncated,
    ConnectTimedOut,
    ConnectEncodingInvalid,
    ConnectRequestInvalid,
    ConnectHeadersInvalid,
    ProxyAuthenticationForbidden,
    HostHeaderDuplicated,
    HostTargetMismatch,
    DestinationIpLiteralForbidden,
    DestinationTargetInvalid,
    DestinationHostnameInvalid,
    DestinationPortInvalid,
    DestinationPortForbidden,
    RuntimeIdentityUnknown,
    CapabilityNotYetValid,
    CapabilityExpired,
    DestinationNotAllowed,
    RuntimeLimitUnavailable,
    RuntimeConnectionLimitReached,
    TunnelByteLimitExceeded,
    DestinationDnsTimedOut,
    DestinationDnsFailed,
    DestinationNetworkForbidden,
    DestinationConnectionFailed,
    DestinationWriteFailed,
    ClientResponseFailed,
    HostAccessDenied,
    CrossBridgeAccessDenied,
}

impl EgressDenialReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::BrokerCapacityExceeded => "broker_capacity_exceeded",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::ConnectHeadersExceeded => "connect_headers_exceeded",
            Self::ConnectReadFailed => "connect_read_failed",
            Self::ConnectTruncated => "connect_truncated",
            Self::ConnectTimedOut => "connect_timed_out",
            Self::ConnectEncodingInvalid => "connect_encoding_invalid",
            Self::ConnectRequestInvalid => "connect_request_invalid",
            Self::ConnectHeadersInvalid => "connect_headers_invalid",
            Self::ProxyAuthenticationForbidden => "proxy_authentication_forbidden",
            Self::HostHeaderDuplicated => "host_header_duplicated",
            Self::HostTargetMismatch => "host_target_mismatch",
            Self::DestinationIpLiteralForbidden => "destination_ip_literal_forbidden",
            Self::DestinationTargetInvalid => "destination_target_invalid",
            Self::DestinationHostnameInvalid => "destination_hostname_invalid",
            Self::DestinationPortInvalid => "destination_port_invalid",
            Self::DestinationPortForbidden => "destination_port_forbidden",
            Self::RuntimeIdentityUnknown => "runtime_identity_unknown",
            Self::CapabilityNotYetValid => "capability_not_yet_valid",
            Self::CapabilityExpired => "capability_expired",
            Self::DestinationNotAllowed => "destination_not_allowed",
            Self::RuntimeLimitUnavailable => "runtime_limit_unavailable",
            Self::RuntimeConnectionLimitReached => "runtime_connection_limit_reached",
            Self::TunnelByteLimitExceeded => "tunnel_byte_limit_exceeded",
            Self::DestinationDnsTimedOut => "destination_dns_timed_out",
            Self::DestinationDnsFailed => "destination_dns_failed",
            Self::DestinationNetworkForbidden => "destination_network_forbidden",
            Self::DestinationConnectionFailed => "destination_connection_failed",
            Self::DestinationWriteFailed => "destination_write_failed",
            Self::ClientResponseFailed => "client_response_failed",
            Self::HostAccessDenied => "host_access_denied",
            Self::CrossBridgeAccessDenied => "cross_bridge_access_denied",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EgressSecurityEventType {
    BrokerRejection,
    HostFirewallRejection,
}

impl EgressSecurityEventType {
    const fn code(self) -> &'static str {
        match self {
            Self::BrokerRejection => "runtime_egress_rejected",
            Self::HostFirewallRejection => "runtime_network_rejected",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EgressSecurityEvent {
    event_type: EgressSecurityEventType,
    reason: EgressDenialReason,
    denied_attempt_count: u64,
    runtime_identity_digest: Option<String>,
    destination_digest: Option<String>,
}

impl EgressSecurityEvent {
    pub const fn denied(reason: EgressDenialReason) -> Self {
        Self {
            event_type: EgressSecurityEventType::BrokerRejection,
            reason,
            denied_attempt_count: 1,
            runtime_identity_digest: None,
            destination_digest: None,
        }
    }

    pub fn with_runtime(mut self, runtime_id: &str) -> Self {
        self.runtime_identity_digest = Some(digest(RUNTIME_IDENTITY_DOMAIN, runtime_id));
        self
    }

    pub fn with_destination(mut self, host: &str, port: u16) -> Self {
        self.destination_digest = Some(digest(DESTINATION_DOMAIN, &format!("{host}:{port}")));
        self
    }

    pub const fn reason(&self) -> EgressDenialReason {
        self.reason
    }

    fn firewall(reason: EgressDenialReason, denied_attempt_count: u64) -> Result<Self> {
        ensure!(
            matches!(
                reason,
                EgressDenialReason::HostAccessDenied | EgressDenialReason::CrossBridgeAccessDenied
            ) && denied_attempt_count > 0,
            "Host firewall security event is invalid"
        );
        Ok(Self {
            event_type: EgressSecurityEventType::HostFirewallRejection,
            reason,
            denied_attempt_count,
            runtime_identity_digest: None,
            destination_digest: None,
        })
    }
}

pub struct EgressSecurityLocation {
    directory: PathBuf,
    node_identity_digest: String,
}

impl EgressSecurityLocation {
    pub fn prepare(data_dir: &Path, node_id: &str) -> Result<Self> {
        ensure!(!node_id.is_empty(), "Node identity is required");
        let directory = data_dir.join("egress-security");
        crate::secure_file::prepare_private_directory(
            &directory,
            "Runtime egress security directory",
        )?;
        let directory = directory
            .canonicalize()
            .context("resolve Runtime egress security directory")?;
        Ok(Self {
            directory,
            node_identity_digest: digest(NODE_IDENTITY_DOMAIN, node_id),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn node_identity_digest(&self) -> &str {
        &self.node_identity_digest
    }
}

const MAX_PENDING_EVENTS: usize = 4096;
const MAX_EVENT_BYTES: usize = 512;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerEvent {
    reason: EgressDenialReason,
    runtime_identity_digest: Option<String>,
    destination_digest: Option<String>,
}

pub struct BrokerEventSpool {
    directory: PathBuf,
    write_lock: Mutex<()>,
}

impl BrokerEventSpool {
    pub fn open(directory: PathBuf) -> Result<Self> {
        crate::secure_file::prepare_private_directory(&directory, "Runtime egress spool")?;
        Ok(Self {
            directory,
            write_lock: Mutex::new(()),
        })
    }

    pub async fn record(&self, event: EgressSecurityEvent) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        ensure!(
            std::fs::read_dir(&self.directory)?
                .take(MAX_PENDING_EVENTS)
                .count()
                < MAX_PENDING_EVENTS,
            "Runtime egress spool is full"
        );
        let event_id = uuid::Uuid::now_v7().simple().to_string();
        let pending = self.directory.join(format!("{event_id}.tmp"));
        let ready = self.directory.join(format!("{event_id}.json"));
        let event = BrokerEvent {
            reason: event.reason,
            runtime_identity_digest: event.runtime_identity_digest,
            destination_digest: event.destination_digest,
        };
        let encoded = serde_json::to_vec(&event)?;
        crate::secure_file::write_private_new(
            &pending,
            "Runtime egress event",
            &encoded,
            MAX_EVENT_BYTES,
        )?;
        if let Err(error) = std::fs::rename(&pending, ready) {
            let _ = std::fs::remove_file(pending);
            return Err(error).context("publish Runtime egress event");
        }
        Ok(())
    }
}

pub struct EgressSecurityJournal {
    pool: PgPool,
    node_identity_digest: String,
}

impl EgressSecurityJournal {
    pub async fn open(pool: PgPool, node_identity_digest: String) -> Result<Self> {
        ensure!(
            valid_digest(&node_identity_digest),
            "Node identity digest is invalid"
        );
        let mut transaction = pool.begin().await.map_err(journal_error)?;
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(5256567635532213252)")
            .execute(&mut *transaction)
            .await
            .map_err(journal_error)?;
        sqlx::raw_sql(
            r#"
            CREATE TABLE IF NOT EXISTS egress_security_events (
                event_id TEXT PRIMARY KEY,
                observed_at_unix_millis BIGINT NOT NULL,
                node_identity_digest TEXT NOT NULL,
                event_type TEXT NOT NULL CHECK (
                    event_type IN ('runtime_egress_rejected', 'runtime_network_rejected')
                ),
                outcome TEXT NOT NULL CHECK (outcome = 'denied'),
                reason TEXT NOT NULL,
                denied_attempt_count BIGINT NOT NULL CHECK (denied_attempt_count > 0),
                runtime_identity_digest TEXT,
                destination_digest TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_egress_security_events_time
                ON egress_security_events(observed_at_unix_millis DESC, event_id DESC);
            CREATE TABLE IF NOT EXISTS egress_security_cursors (
                cursor_kind TEXT PRIMARY KEY CHECK (
                    cursor_kind IN ('host_input_denied_packets', 'cross_bridge_denied_packets')
                ),
                observed_total BIGINT NOT NULL CHECK (observed_total >= 0)
            );
        "#,
        )
        .execute(&mut *transaction)
        .await
        .map_err(journal_error)?;
        transaction.commit().await.map_err(journal_error)?;
        Ok(Self {
            pool,
            node_identity_digest,
        })
    }

    pub async fn import_broker_events(&self, directory: &Path) -> Result<()> {
        const BATCH_SIZE: usize = 256;
        let mut events = Vec::new();
        for entry in std::fs::read_dir(directory)?.take(MAX_PENDING_EVENTS) {
            let entry = entry?;
            let path = entry.path();
            let Some(event_id) = path.file_stem().and_then(|value| value.to_str()) else {
                continue;
            };
            if path.extension().and_then(|value| value.to_str()) != Some("json")
                || event_id.len() != 32
                || !event_id.bytes().all(|value| value.is_ascii_hexdigit())
            {
                continue;
            }
            let parsed = crate::secure_file::read_private_string(
                &path,
                "Runtime egress event",
                MAX_EVENT_BYTES,
            )
            .ok()
            .and_then(|encoded| serde_json::from_str::<BrokerEvent>(&encoded).ok());
            let Some(event) = parsed.filter(|event| {
                !matches!(
                    event.reason,
                    EgressDenialReason::HostAccessDenied
                        | EgressDenialReason::CrossBridgeAccessDenied
                ) && event
                    .runtime_identity_digest
                    .as_deref()
                    .is_none_or(valid_digest)
                    && event.destination_digest.as_deref().is_none_or(valid_digest)
            }) else {
                std::fs::remove_file(&path)?;
                continue;
            };
            let event_id = format!("broker-{event_id}");
            events.push((
                path,
                event_id,
                EgressSecurityEvent {
                    event_type: EgressSecurityEventType::BrokerRejection,
                    reason: event.reason,
                    denied_attempt_count: 1,
                    runtime_identity_digest: event.runtime_identity_digest,
                    destination_digest: event.destination_digest,
                },
            ));
            if events.len() == BATCH_SIZE {
                break;
            }
        }
        if events.is_empty() {
            return Ok(());
        }
        let mut transaction = self.begin_write().await?;
        for (_, id, event) in &events {
            self.insert(&mut transaction, id, event).await?;
        }
        self.prune(&mut transaction).await?;
        transaction.commit().await.map_err(journal_error)?;
        for (path, _, _) in events {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    pub async fn record_firewall_totals(
        &self,
        host_input_denied_packets: u64,
        cross_bridge_denied_packets: u64,
    ) -> Result<()> {
        let mut transaction = self.begin_write().await?;
        self.record_firewall_counter(
            &mut transaction,
            "host_input_denied_packets",
            host_input_denied_packets,
            EgressDenialReason::HostAccessDenied,
        )
        .await?;
        self.record_firewall_counter(
            &mut transaction,
            "cross_bridge_denied_packets",
            cross_bridge_denied_packets,
            EgressDenialReason::CrossBridgeAccessDenied,
        )
        .await?;
        self.prune(&mut transaction).await?;
        transaction.commit().await.map_err(journal_error)?;
        Ok(())
    }

    async fn begin_write(&self) -> Result<Transaction<'_, Postgres>> {
        let mut transaction = self.pool.begin().await.map_err(journal_error)?;
        sqlx::query("LOCK TABLE egress_security_events IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(journal_error)?;
        Ok(transaction)
    }

    async fn record_firewall_counter(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        kind: &str,
        observed_total: u64,
        reason: EgressDenialReason,
    ) -> Result<()> {
        let observed_total =
            i64::try_from(observed_total).context("Host firewall counter overflow")?;
        let previous: Option<i64> = sqlx::query_scalar(
            "SELECT observed_total FROM egress_security_cursors WHERE cursor_kind = $1",
        )
        .bind(kind)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(journal_error)?;
        let delta = observed_total - previous.unwrap_or(0);
        ensure!(delta >= 0, "Host firewall counter regressed");
        if delta == 0 {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO egress_security_cursors (cursor_kind, observed_total) VALUES ($1, $2)
             ON CONFLICT (cursor_kind) DO UPDATE SET observed_total = excluded.observed_total",
        )
        .bind(kind)
        .bind(observed_total)
        .execute(&mut **transaction)
        .await
        .map_err(journal_error)?;
        self.insert(
            transaction,
            &uuid::Uuid::now_v7().simple().to_string(),
            &EgressSecurityEvent::firewall(reason, delta as u64)?,
        )
        .await
    }

    async fn insert(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        id: &str,
        event: &EgressSecurityEvent,
    ) -> Result<()> {
        let denied_attempt_count = i64::try_from(event.denied_attempt_count)
            .context("Runtime egress denied attempt count overflow")?;
        sqlx::query(
            "INSERT INTO egress_security_events (
                event_id, observed_at_unix_millis, node_identity_digest, event_type, outcome,
                reason, denied_attempt_count, runtime_identity_digest, destination_digest
             ) VALUES ($1, $2, $3, $4, 'denied', $5, $6, $7, $8)
             ON CONFLICT (event_id) DO NOTHING",
        )
        .bind(id)
        .bind(now_unix_millis())
        .bind(&self.node_identity_digest)
        .bind(event.event_type.code())
        .bind(event.reason.code())
        .bind(denied_attempt_count)
        .bind(&event.runtime_identity_digest)
        .bind(&event.destination_digest)
        .execute(&mut **transaction)
        .await
        .map_err(journal_error)?;
        Ok(())
    }

    async fn prune(&self, transaction: &mut Transaction<'_, Postgres>) -> Result<()> {
        sqlx::query(
            "DELETE FROM egress_security_events WHERE event_id IN (
                SELECT event_id FROM egress_security_events
                ORDER BY observed_at_unix_millis DESC, event_id DESC OFFSET $1
             )",
        )
        .bind(MAX_SECURITY_EVENTS)
        .execute(&mut **transaction)
        .await
        .map_err(journal_error)?;
        Ok(())
    }
}

fn journal_error(_: sqlx::Error) -> anyhow::Error {
    anyhow::anyhow!("Node egress PostgreSQL operation failed")
}

fn digest(domain: &[u8], value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(value.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn now_unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_debug_and_storage_fields_never_contain_raw_scope() {
        let event = EgressSecurityEvent::denied(EgressDenialReason::DestinationNetworkForbidden)
            .with_runtime("runtime-secret-id")
            .with_destination("metadata.internal", 443);
        let debug = format!("{event:?}");
        assert!(!debug.contains("runtime-secret-id"));
        assert!(!debug.contains("metadata.internal"));
        assert!(debug.contains("DestinationNetworkForbidden"));
    }

    #[tokio::test]
    async fn journal_persists_only_node_runtime_and_destination_digests() {
        let Some(pool) = crate::database::test_pool().await else {
            return;
        };
        let directory =
            std::env::temp_dir().join(format!("praxis-node-egress-{}", uuid::Uuid::now_v7()));
        let spool = BrokerEventSpool::open(directory.clone()).unwrap();
        let node_digest = digest(NODE_IDENTITY_DOMAIN, "node-a");
        let journal = EgressSecurityJournal::open(pool.clone(), node_digest.clone())
            .await
            .unwrap();
        spool
            .record(
                EgressSecurityEvent::denied(EgressDenialReason::DestinationNetworkForbidden)
                    .with_runtime("runtime-a")
                    .with_destination("metadata.internal", 443),
            )
            .await
            .unwrap();
        journal.import_broker_events(&directory).await.unwrap();
        journal.import_broker_events(&directory).await.unwrap();
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT node_identity_digest, reason, runtime_identity_digest, destination_digest FROM egress_security_events",
        ).fetch_all(&pool).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, node_digest);
        assert_eq!(rows[0].1, "destination_network_forbidden");
        assert!(valid_digest(&rows[0].2));
        assert!(valid_digest(&rows[0].3));
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        std::fs::remove_dir_all(directory).unwrap();
        drop(journal);
        crate::database::close_test_pool(pool).await;
    }

    #[tokio::test]
    async fn firewall_totals_create_only_monotonic_aggregate_denial_events() {
        let Some(pool) = crate::database::test_pool().await else {
            return;
        };
        let journal =
            EgressSecurityJournal::open(pool.clone(), digest(NODE_IDENTITY_DOMAIN, "node-a"))
                .await
                .unwrap();
        journal.record_firewall_totals(3, 5).await.unwrap();
        journal.record_firewall_totals(3, 5).await.unwrap();
        journal.record_firewall_totals(7, 6).await.unwrap();
        assert!(journal.record_firewall_totals(6, 6).await.is_err());
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT event_type, reason, denied_attempt_count FROM egress_security_events",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| row.0 == "runtime_network_rejected"));
        let total = |reason: &str| -> i64 {
            rows.iter()
                .filter(|row| row.1 == reason)
                .map(|row| row.2)
                .sum()
        };
        assert_eq!(total("host_access_denied"), 7);
        assert_eq!(total("cross_bridge_access_denied"), 6);
        drop(journal);
        crate::database::close_test_pool(pool).await;
    }
}

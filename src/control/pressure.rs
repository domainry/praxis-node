use super::{NodeSigningIdentity, NodeStateRepository, now, post};
use crate::state::VolumePressureEvent;
use anyhow::{Result, ensure};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::Arc, time::Duration};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report<'a, T> {
    node_id: &'a str,
    event: &'a T,
    issued_at: i64,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Receipt {
    event_id: String,
    sequence: i64,
}

pub(super) async fn send(
    client: &Client,
    base: &str,
    node: &str,
    identity: &NodeSigningIdentity,
    event: &VolumePressureEvent,
) -> Result<()> {
    let issued_at = now().0;
    let message = format!(
        "praxis-volume-pressure-v1\n{node}\n{issued_at}\n{}",
        serde_json::to_string(event)?
    );
    let report = Report {
        node_id: node,
        event,
        issued_at,
        signature: identity.sign(message.as_bytes()),
    };
    let receipt: Receipt =
        post(client, &format!("{base}/v1/nodes/volume-pressure"), &report).await?;
    ensure!(
        receipt.event_id == event.event_id && receipt.sequence == event.sequence,
        "wrong volume pressure receipt"
    );
    Ok(())
}

pub(crate) async fn flush(
    client: &Client,
    base: &str,
    store: &dyn NodeStateRepository,
    identity: &NodeSigningIdentity,
) -> Result<()> {
    let pending = store.pending_volume_pressure_events().await?;
    if pending.is_empty() {
        return Ok(());
    }
    let id = store.node_id().await?;
    let mut failed = HashSet::new();
    for event in pending {
        if failed.contains(&event.volume_name) {
            continue;
        }
        if send(client, base, &id.0, identity, &event).await.is_err() {
            failed.insert(event.volume_name);
            continue;
        }
        store
            .mark_volume_pressure_event_delivered(&event.event_id)
            .await?;
    }
    ensure!(failed.is_empty(), "unacknowledged volume pressure reports");
    Ok(())
}

pub(super) async fn send_limit(
    client: &Client,
    base: &str,
    node: &str,
    identity: &NodeSigningIdentity,
    event: &crate::state::LimitEvent,
) -> Result<()> {
    let issued_at = now().0;
    let message = format!(
        "praxis-member-limit-v1\n{node}\n{issued_at}\n{}",
        serde_json::to_string(event)?
    );
    let report = Report {
        node_id: node,
        event,
        issued_at,
        signature: identity.sign(message.as_bytes()),
    };
    let receipt: Receipt = post(client, &format!("{base}/v1/nodes/member-limit"), &report).await?;
    ensure!(
        receipt.event_id == event.event_id && receipt.sequence == event.sequence,
        "wrong limit receipt"
    );
    Ok(())
}

pub(super) async fn flush_limits(
    client: &Client,
    base: &str,
    store: &dyn NodeStateRepository,
    identity: &NodeSigningIdentity,
) -> Result<()> {
    let pending = store.pending_limit_events().await?;
    if pending.is_empty() {
        return Ok(());
    }
    let node = store.node_id().await?;
    let mut failed = HashSet::new();
    for event in pending {
        let key = (event.runtime_id.clone(), event.fencing_revision);
        if failed.contains(&key) {
            continue;
        }
        if send_limit(client, base, &node.0, identity, &event)
            .await
            .is_err()
        {
            failed.insert(key);
        } else {
            store.ack_limit_event(&event.event_id).await?;
        }
    }
    ensure!(failed.is_empty(), "unacknowledged member limit reports");
    Ok(())
}

pub(super) struct Reporter(tokio::task::JoinHandle<()>);
impl Drop for Reporter {
    fn drop(&mut self) {
        self.0.abort()
    }
}
pub(super) fn start(
    client: Client,
    base: String,
    store: Arc<dyn NodeStateRepository>,
    identity: Arc<NodeSigningIdentity>,
) -> Reporter {
    Reporter(tokio::spawn(async move {
        loop {
            let (disk, limits) = tokio::join!(
                flush(&client, &base, store.as_ref(), &identity),
                flush_limits(&client, &base, store.as_ref(), &identity)
            );
            if limits.is_err() {
                tracing::warn!("Member limit reports pending retry");
            }
            if disk.is_err() {
                tracing::warn!("Volume pressure reports pending retry");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }))
}

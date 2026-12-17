#[cfg(all(test,target_os="linux"))]
mod approved_member_test;
pub(crate) mod pressure;
mod member_exchange;
use crate::capabilities;
use crate::control_commands::ControlCommandVerifier;
use crate::docker::{RuntimeDriver, RuntimeVolumeConfig};
use crate::identity::{NodeEnrollmentIdentity, NodeSigningIdentity};
use crate::monitoring::{DependencyKind, NodeMonitoring};
use crate::network_policy;
use crate::relay::RelayManager;
use crate::state::{
    NodeOperationRecord, NodeStateRepository, OperationOutcome, StoredLaunchReceipt,
};
use praxis_protocol::{
    MigrationCommand, NodeAuthentication, NodeCommand, NodeEnrollmentAuthentication,
    NodeHeartbeatRequest,
    NodeHeartbeatResponse, NodePlacement, NodeStatus, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    PROTOCOL_PATCH, ProtocolVersion, RegisterNodeRequest, RegisterNodeResponse,
    RenewRuntimeLeaseCommand, RuntimeLease, RuntimeLifecycleCommand, RuntimeObservation,
    RuntimeStatus, StopRuntimeCommand, UnixMillis, node_heartbeat_signing_payload,
    register_node_enrollment_payload, register_node_signing_payload,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    control_url: String,
    store: Arc<dyn NodeStateRepository>,
    driver: Arc<dyn RuntimeDriver>,
    data_dir: PathBuf,
    placement: NodePlacement,
    identity: Arc<NodeSigningIdentity>,
    enrollment: Arc<NodeEnrollmentIdentity>,
    command_verifier: Arc<ControlCommandVerifier>,
    relay: Arc<RelayManager>,
    runtime_volume: Option<RuntimeVolumeConfig>,
    signed_message_admission: bool,
    root_certificates: Vec<reqwest::Certificate>,
    monitoring: Arc<NodeMonitoring>,
) {
    let client_started_at = Instant::now();
    let endpoint = match reqwest::Url::parse(&control_url) {
        Ok(endpoint) => endpoint,
        Err(_error) => {
            monitoring.record_dependency(DependencyKind::Control, false, client_started_at);
            tracing::error!("Failed to initialize Control HTTP client");
            return;
        }
    };
    let mut builder = match network_policy::service_client_builder(&endpoint) {
        Ok(builder) => builder,
        Err(_error) => {
            monitoring.record_dependency(DependencyKind::Control, false, client_started_at);
            tracing::error!("Failed to initialize Control HTTP client");
            return;
        }
    }
    .connect_timeout(Duration::from_secs(5))
    .timeout(Duration::from_secs(30))
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy()
    .https_only(control_url.starts_with("https://"));
    for certificate in root_certificates {
        builder = builder.add_root_certificate(certificate);
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(_error) => {
            monitoring.record_dependency(DependencyKind::Control, false, client_started_at);
            tracing::error!("Failed to initialize Control HTTP client");
            return;
        }
    };
    let base = control_url.trim_end_matches('/').to_string();
    loop {
        let started_at = Instant::now();
        let registration = register(
            &client,
            &base,
            store.as_ref(),
            &data_dir,
            placement.clone(),
            &identity,
            &enrollment,
            runtime_volume.as_ref(),
            signed_message_admission,
        )
        .await;
        monitoring.record_dependency(DependencyKind::Control, registration.is_ok(), started_at);
        match registration {
            Ok(response) => {
                heartbeat_loop(
                    &client,
                    &base,
                    &store,
                    &driver,
                    &data_dir,
                    response.heartbeat_interval_seconds,
                    &identity,
                    &command_verifier,
                    &relay,
                    runtime_volume.as_ref(),
                    signed_message_admission,
                    &monitoring,
                )
                .await;
            }
            Err(_error) => tracing::warn!("Node registration failed"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn register(
    client: &reqwest::Client,
    base: &str,
    store: &dyn NodeStateRepository,
    data_dir: &std::path::Path,
    placement: NodePlacement,
    identity: &NodeSigningIdentity,
    enrollment: &NodeEnrollmentIdentity,
    runtime_volume: Option<&RuntimeVolumeConfig>,
    signed_message_admission: bool,
) -> anyhow::Result<RegisterNodeResponse> {
    let node_id = store.node_id().await?;
    let mut request = RegisterNodeRequest {
        node_id: node_id.clone(),
        display_name: std::env::var("HOSTNAME").unwrap_or_else(|_| node_id.0.clone()),
        public_key: identity.public_key(),
        placement,
        capabilities: capabilities::collect(data_dir, runtime_volume, signed_message_admission),
        protocol_version: ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            patch: PROTOCOL_PATCH,
        },
        authentication: None,
        enrollment: None,
    };
    let issued_at = now();
    request.enrollment = Some(NodeEnrollmentAuthentication {
        issued_at,
        mac: enrollment.authenticate(&register_node_enrollment_payload(&request, issued_at)?),
    });
    request.authentication = Some(NodeAuthentication {
        issued_at,
        signature: identity.sign(&register_node_signing_payload(&request, issued_at)?),
    });
    post(client, &format!("{base}/v1/nodes/register"), &request).await
}

#[allow(clippy::too_many_arguments)]
async fn heartbeat_loop(
    client: &reqwest::Client,
    base: &str,
    store: &Arc<dyn NodeStateRepository>,
    driver: &Arc<dyn RuntimeDriver>,
    data_dir: &std::path::Path,
    interval_seconds: u32,
    identity: &Arc<NodeSigningIdentity>,
    command_verifier: &Arc<ControlCommandVerifier>,
    relay: &Arc<RelayManager>,
    runtime_volume: Option<&RuntimeVolumeConfig>,
    signed_message_admission: bool,
    monitoring: &Arc<NodeMonitoring>,
) {
    // Independent retry loop so a storage outage cannot stall heartbeat renewal.
    let _reports = matches!(runtime_volume,Some(RuntimeVolumeConfig::MemberXfs)).then(||
        pressure::start(client.clone(),base.to_owned(),store.clone(),identity.clone()));
    // Dropping the heartbeat loop cancels long polls and in-flight work.
    let mut exchanges = tokio::task::JoinSet::new();
    let mut sequence = 1_u64;
    loop {
        let next_heartbeat =
            tokio::time::Instant::now() + Duration::from_secs(interval_seconds.into());
        let mut runtimes = match store.list_runtimes().await {
            Ok(runtimes) => runtimes,
            Err(_error) => {
                tracing::warn!("Failed to read local Runtime state");
                tokio::time::sleep(Duration::from_secs(interval_seconds.into())).await;
                continue;
            }
        };
        let sent_at = now();
        // An expired lease cannot authenticate an observation. Control reissues it
        // only if this Node still owns the assignment.
        runtimes.retain(|stored| stored.runtime.lease.expires_at.0 > sent_at.0);
        let status = if runtimes
            .iter()
            .any(|runtime| runtime.runtime.status == praxis_protocol::RuntimeStatus::Ready)
        {
            NodeStatus::Busy
        } else {
            NodeStatus::Online
        };
        let mut observed_runtimes = Vec::with_capacity(runtimes.len());
        for stored in &runtimes {
            let ready = stored.runtime.status == RuntimeStatus::Ready && stored.endpoint.is_some();
            let access = if ready {
                crate::access::issue(&stored.secret_key, sent_at).ok()
            } else {
                None
            };
            let control_access = if ready {
                crate::access::issue_control(&stored.secret_key, sent_at).ok()
            } else {
                None
            };
            let snapshot = if ready {
                driver
                    .heartbeat_snapshot(&stored.runtime.runtime_id)
                    .await
                    .map_err(|_| tracing::warn!("Failed to inspect ready Runtime for heartbeat"))
                    .ok()
            } else {
                None
            };
            let (control_endpoint, launch_receipt, principal_access, active_runs) = match snapshot {
                Some(snapshot) => {
                    let _ = store
                        .save_launch_receipt(&StoredLaunchReceipt {
                            runtime_owner_key: stored.runtime.runtime_owner_key.clone(),
                            receipt: snapshot.launch_receipt.clone(),
                            recorded_at: sent_at,
                        })
                        .await;
                    (
                        Some(if stored.runtime.node_id.0.starts_with("pool-") {
                            member_exchange::URI.to_owned()
                        } else {
                            snapshot.control_endpoint
                        }),
                        Some(snapshot.launch_receipt),
                        Some(snapshot.principal_access),
                        snapshot.active_runs,
                    )
                }
                None => (None, None, None, None),
            };
            let all_ready_artifacts_present = ready
                && control_endpoint.is_some()
                && launch_receipt.is_some()
                && access.is_some()
                && control_access.is_some()
                && principal_access.is_some();
            if ready && !all_ready_artifacts_present {
                let mut downgraded = stored.clone();
                let member = stored.runtime.node_id.0.starts_with("pool-");
                downgraded.runtime.status = if member { RuntimeStatus::Starting } else { RuntimeStatus::Stopped };
                downgraded.runtime.updated_at = sent_at;
                downgraded.endpoint = None;
                // A missing response does not prove the member stopped. Do not
                // overwrite a concurrent quota stop with a stale heartbeat.
                if !member {
                    let _ = store.save_runtime(&downgraded).await;
                }
                observed_runtimes.push(RuntimeObservation {
                    runtime: downgraded.runtime,
                    launch_receipt: None,
                    endpoint: None,
                    control_endpoint: None,
                    access: None,
                    control_access: None,
                    principal_access: None,
                    active_runs: None,
                    safe_checkpoint: downgraded.last_checkpoint,
                });
            } else {
                observed_runtimes.push(RuntimeObservation {
                    runtime: stored.runtime.clone(),
                    launch_receipt,
                    endpoint: if stored.runtime.node_id.0.starts_with("pool-") {
                        None
                    } else { stored.endpoint.clone() },
                    control_endpoint,
                    access,
                    control_access,
                    principal_access,
                    active_runs,
                    safe_checkpoint: stored.last_checkpoint.clone(),
                });
            }
        }
        let observed_snapshots = match store.list_snapshots().await {
            Ok(snapshots) => snapshots
                .into_iter()
                .filter(|stored| {
                    matches!(
                        stored.snapshot.status,
                        praxis_protocol::SnapshotStatus::Ready
                            | praxis_protocol::SnapshotStatus::Failed
                    )
                })
                .map(|stored| stored.snapshot)
                .collect(),
            Err(_error) => {
                tracing::warn!("Failed to read local Snapshot state");
                tokio::time::sleep(Duration::from_secs(interval_seconds.into())).await;
                continue;
            }
        };
        let mut request = NodeHeartbeatRequest {
            node_id: match store.node_id().await {
                Ok(node_id) => node_id,
                Err(_error) => {
                    tracing::warn!("Failed to load Node identity");
                    break;
                }
            },
            sequence,
            status,
            capabilities: capabilities::collect(data_dir, runtime_volume, signed_message_admission),
            active_leases: runtimes
                .iter()
                .map(|runtime| runtime.runtime.lease.clone())
                .collect(),
            observed_runtimes,
            observed_snapshots,
            sent_at,
            authentication: None,
        };
        request.authentication = match node_heartbeat_signing_payload(&request, sent_at) {
            Ok(payload) => Some(NodeAuthentication {
                issued_at: sent_at,
                signature: identity.sign(&payload),
            }),
            Err(_error) => {
                tracing::error!("Failed to sign Node heartbeat");
                return;
            }
        };
        let heartbeat_started_at = Instant::now();
        let heartbeat = post::<_, NodeHeartbeatResponse>(
            client,
            &format!("{base}/v1/nodes/heartbeat"),
            &request,
        )
        .await;
        monitoring.record_dependency(
            DependencyKind::Control,
            heartbeat.is_ok(),
            heartbeat_started_at,
        );
        match heartbeat {
            Ok(response) => {
                let node_id = request.node_id.clone();
                if command_verifier
                    .verify(&node_id, sequence, &response, now())
                    .is_err()
                {
                    tracing::error!(sequence, "Control command response verification failed");
                    return;
                }
                // Publish only grants from a heartbeat acknowledged by Control.
                relay.replace_access(&request.observed_runtimes).await;
                if node_id.0.starts_with("pool-") && base.starts_with("https://")
                    && matches!(runtime_volume, Some(RuntimeVolumeConfig::MemberXfs))
                    && request.observed_runtimes.iter().any(|o| o.runtime.status == RuntimeStatus::Ready)
                {
                    while exchanges.try_join_next().is_some() {}
                    while exchanges.len() < 2 {
                        exchanges.spawn(member_exchange::run(
                            client.clone(), base.to_owned(), node_id.0.clone(), identity.clone(),
                            command_verifier.clone(), store.clone(), driver.clone(),
                        ));
                    }
                } else {
                    exchanges.abort_all();
                }
                sequence = sequence.saturating_add(1);
                let mut report_immediately = false;
                let response=Arc::new(response);
                for (index,command) in response.commands.iter().cloned().enumerate() {
                    let is_lifecycle = matches!(
                        &command,
                        NodeCommand::Runtime(_)
                            | NodeCommand::RevokeLease(_)
                            | NodeCommand::Snapshot(_)
                    );
                    let execute = execute_command(store, driver, identity, relay, command);
                    #[cfg(unix)]
                    let execute = crate::member_gate::AUTHORIZATION.scope((response.clone(), index), execute);
                    if execute.await
                        && is_lifecycle
                    {
                        report_immediately = true;
                    }
                }
                if store.cleanup_deleted_runtimes().await.is_err() {
                    tracing::error!("Failed to clean deleted Runtime records");
                }
                if report_immediately {
                    continue;
                }
            }
            Err(_error) => {
                tracing::warn!(sequence, "Node heartbeat failed");
                return;
            }
        }
        tokio::time::sleep_until(next_heartbeat).await;
    }
}

fn fresh_assignment(current: &RuntimeLease, fresh: &RuntimeLease, at: UnixMillis) -> bool {
    current.runtime_id == fresh.runtime_id
        && current.runtime_owner_key == fresh.runtime_owner_key
        && current.node_id == fresh.node_id
        && current.fencing_token == fresh.fencing_token
        && fresh.issued_at.0 > current.issued_at.0
        && fresh.expires_at.0 > at.0
}

async fn execute_command(
    store: &Arc<dyn NodeStateRepository>,
    driver: &Arc<dyn RuntimeDriver>,
    identity: &Arc<NodeSigningIdentity>,
    relay: &Arc<RelayManager>,
    command: NodeCommand,
) -> bool {
    let command_id = command_id(&command).clone();
    let kind = node_command_kind(&command);
    let durable = !matches!(
        &command,
        NodeCommand::ConnectRelay(_) | NodeCommand::DisconnectRelay(_)
    );
    if durable && store.command_processed(&command_id).await.unwrap_or(false) {
        // A restart or suspension can outlast the lease before the first ready
        // heartbeat. A signed redelivery carries a fresh lease but the same id.
        let lease = match &command {
            NodeCommand::Runtime(RuntimeLifecycleCommand::Start(start)) => &start.lease,
            NodeCommand::Runtime(RuntimeLifecycleCommand::Create(create)) => &create.lease,
            _ => return true,
        };
        let stored = match store.runtime(&lease.runtime_id).await {
            Ok(Some(stored)) => stored,
            Ok(None) => return true,
            Err(_) => return false,
        };
        let at = now();
        if !fresh_assignment(&stored.runtime.lease, lease, at) {
            return true;
        }
        match stored.runtime.status {
            RuntimeStatus::Ready if stored.runtime.lease.expires_at.0 <= at.0 => {
                return driver
                    .execute(RuntimeLifecycleCommand::Renew(RenewRuntimeLeaseCommand {
                        command_id,
                        lease: lease.clone(),
                        traceparent: None,
                    }))
                    .await
                    .is_ok();
            }
            RuntimeStatus::Stopped
                if matches!(
                    command,
                    NodeCommand::Runtime(RuntimeLifecycleCommand::Start(_))
                ) && stored.last_checkpoint.is_none()
                    && stored.endpoint.is_none() =>
            {
                // A failed principal check downgrades the observation but leaves
                // the container running. Do not replay a start after a real stop.
                if !driver.is_idle_unpublished_runtime(&lease.runtime_id).await {
                    return false;
                }
            }
            _ => return true,
        }
    }
    let result = match command {
        NodeCommand::Runtime(command) => driver.execute(command).await.map(|_| ()),
        NodeCommand::RevokeLease(command) => driver
            .execute(RuntimeLifecycleCommand::Stop(StopRuntimeCommand {
                command_id: command.command_id,
                lease: command.lease,
                reason: command.reason,
                sleep: false,
                traceparent: None,
            }))
            .await
            .map(|_| ()),
        NodeCommand::Snapshot(command) => driver.execute_snapshot(command).await.map(|_| ()),
        NodeCommand::ConnectRelay(command) => {
            relay
                .connect(command, store.clone(), driver.clone(), identity.clone())
                .await
        }
        NodeCommand::DisconnectRelay(command) => relay.disconnect(command).await,
        NodeCommand::Migration(migration) => match migration {
            MigrationCommand::Prepare(cmd) => driver
                .execute(RuntimeLifecycleCommand::Stop(StopRuntimeCommand {
                    command_id: cmd.command_id,
                    lease: cmd.source_lease,
                    reason: format!("migration.prepare:{}", cmd.migration_id.0),
                    sleep: false,
                    traceparent: None,
                }))
                .await
                .map(|_| ()),
            MigrationCommand::Restore(cmd) => {
                if cmd.download.runtime_owner_key != cmd.target_lease.runtime_owner_key
                    || cmd.download.runtime_id != cmd.target_lease.runtime_id
                    || cmd.download.target_node_id != cmd.target_lease.node_id
                    || cmd.download.snapshot_id != cmd.snapshot_id
                    || cmd.download.content_digest.trim().is_empty()
                {
                    Err(anyhow::anyhow!(
                        "migration restore rejected: ownership, target node, or snapshot digest mismatch"
                    ))
                } else {
                    store.claim_lease(&cmd.target_lease).await
                }
            }
            MigrationCommand::Commit(_) => Ok(()),
            MigrationCommand::Abort(_) => Ok(()),
        },
    };
    let outcome = if result.is_ok() {
        OperationOutcome::Succeeded
    } else {
        OperationOutcome::Failed
    };
    let _ = store
        .record_operation(&NodeOperationRecord {
            operation_id: format!("op_{}", uuid::Uuid::now_v7().simple()),
            command_id: Some(command_id.clone()),
            runtime_id: None,
            runtime_owner_key: None,
            operation_kind: kind.to_owned(),
            outcome,
            recorded_at: now(),
        })
        .await;
    match result {
        Ok(()) if !durable => true,
        Ok(()) => match store.mark_command_processed(&command_id).await {
            Ok(()) => true,
            Err(_error) => {
                tracing::error!("Failed to persist command completion");
                false
            }
        },
        Err(_error) => {
            tracing::error!("Node command failed");
            false
        }
    }
}

fn node_command_kind(command: &NodeCommand) -> &'static str {
    match command {
        NodeCommand::Runtime(RuntimeLifecycleCommand::Create(_)) => "runtime.create",
        NodeCommand::Runtime(RuntimeLifecycleCommand::Start(_)) => "runtime.start",
        NodeCommand::Runtime(RuntimeLifecycleCommand::Renew(_)) => "runtime.renew",
        NodeCommand::Runtime(RuntimeLifecycleCommand::Stop(_)) => "runtime.stop",
        NodeCommand::Runtime(RuntimeLifecycleCommand::Delete(_)) => "runtime.delete",
        NodeCommand::Runtime(RuntimeLifecycleCommand::Inspect(_)) => "runtime.inspect",
        NodeCommand::RevokeLease(_) => "runtime.revoke_lease",
        NodeCommand::Snapshot(praxis_protocol::SnapshotCommand::Create(_)) => "snapshot.create",
        NodeCommand::Snapshot(praxis_protocol::SnapshotCommand::Delete(_)) => "snapshot.delete",
        NodeCommand::Snapshot(praxis_protocol::SnapshotCommand::Inspect(_)) => "snapshot.inspect",
        NodeCommand::ConnectRelay(_) => "relay.connect",
        NodeCommand::DisconnectRelay(_) => "relay.disconnect",
        NodeCommand::Migration(_) => "migration",
    }
}

fn command_id(command: &NodeCommand) -> &praxis_protocol::CommandId {
    match command {
        NodeCommand::Runtime(RuntimeLifecycleCommand::Create(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Start(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Renew(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Stop(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Delete(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Inspect(command)) => &command.command_id,
        NodeCommand::Snapshot(command) => match command {
            praxis_protocol::SnapshotCommand::Create(command) => &command.command_id,
            praxis_protocol::SnapshotCommand::Delete(command) => &command.command_id,
            praxis_protocol::SnapshotCommand::Inspect(command) => &command.command_id,
        },
        NodeCommand::ConnectRelay(command) => &command.command_id,
        NodeCommand::DisconnectRelay(command) => &command.command_id,
        NodeCommand::Migration(command) => match command {
            praxis_protocol::MigrationCommand::Prepare(command) => &command.command_id,
            praxis_protocol::MigrationCommand::Restore(command) => &command.command_id,
            praxis_protocol::MigrationCommand::Commit(command) => &command.command_id,
            praxis_protocol::MigrationCommand::Abort(command) => &command.command_id,
        },
        NodeCommand::RevokeLease(command) => &command.command_id,
    }
}

async fn post<T, R>(client: &reqwest::Client, url: &str, body: &T) -> anyhow::Result<R>
where
    T: serde::Serialize + ?Sized,
    R: serde::de::DeserializeOwned,
{
    let response = client.post(url).json(body).send().await?;
    if !response.status().is_success() {
        anyhow::bail!("Control Plane returned status {}", response.status());
    }
    Ok(response.json().await?)
}

pub(crate) fn now() -> UnixMillis {
    UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    )
}

#[cfg(test)]
mod redelivery_tests {
    use super::*;
    use praxis_protocol::{LeaseId, NodeId, RuntimeId, RuntimeOwnerKey};

    #[test]
    fn redelivery_requires_a_newer_valid_lease_for_the_same_assignment() {
        let old = RuntimeLease {
            lease_id: LeaseId("lease_cmd_start".into()),
            runtime_owner_key: RuntimeOwnerKey("owner".into()),
            runtime_id: RuntimeId("runtime".into()),
            node_id: NodeId("node".into()),
            fencing_token: 7,
            issued_at: UnixMillis(1),
            expires_at: UnixMillis(121),
        };
        let fresh = RuntimeLease {
            issued_at: UnixMillis(120),
            expires_at: UnixMillis(240),
            ..old.clone()
        };
        let allowed = |next: &RuntimeLease| fresh_assignment(&old, next, UnixMillis(121));
        assert!(allowed(&fresh));
        assert!(!fresh_assignment(&old, &fresh, UnixMillis(240)));
        assert!(!allowed(&old));
        assert!(!allowed(&RuntimeLease {
            fencing_token: 6,
            ..fresh.clone()
        }));
        assert!(!allowed(&RuntimeLease {
            fencing_token: 8,
            ..fresh.clone()
        }));
        assert!(!allowed(&RuntimeLease {
            node_id: NodeId("other".into()),
            ..fresh.clone()
        }));
        assert!(!allowed(&RuntimeLease {
            runtime_id: RuntimeId("other".into()),
            ..fresh.clone()
        }));
        assert!(!allowed(&RuntimeLease {
            runtime_owner_key: RuntimeOwnerKey("other".into()),
            ..fresh
        }));
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
#[ignore = "run from Control TestSQLitePoolNodeWire with a disposable identity"]
async fn pool_registration_smoke() -> anyhow::Result<()> {
    let base = std::env::var("PRAXIS_SMOKE_BASE")?;
    let port = base
        .strip_prefix("http://127.0.0.1:")
        .unwrap()
        .parse::<u16>()?;
    assert_eq!(base, format!("http://127.0.0.1:{port}"));
    let dir = PathBuf::from(std::env::var("PRAXIS_SMOKE_DIR")?);
    let database = crate::database::open(&dir).await?;
    let store = crate::state::SqliteNodeStateRepository::open(&dir, database.clone()).await?;
    let node_id = store
        .resolve_node_id(Some(std::env::var("PRAXIS_SMOKE_ID")?))
        .await?;
    let identity = NodeSigningIdentity::load(&dir)?;
    let enrollment = NodeEnrollmentIdentity::load(&dir.join("ticket"))?;
    let verifier = ControlCommandVerifier::load(&dir.join("trust.json"))?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let stage = std::env::var("PRAXIS_SMOKE_SEQUENCE")
        .unwrap_or_else(|_| "1".into())
        .parse::<u64>()?;
    if stage == 1 {
        let registration = register(
            &client,
            &base,
            &store,
            &dir,
            NodePlacement::Cloud {
                provider: "openstack".into(),
                region: "region-one".into(),
                availability_zone: Some("zone-a".into()),
            },
            &identity,
            &enrollment,
            Some(&RuntimeVolumeConfig::MemberXfs),
            true,
        )
        .await;
        if std::env::var("PRAXIS_SMOKE_RETIRED").as_deref() == Ok("1") {
            assert_eq!(
                registration.unwrap_err().to_string(),
                "Control Plane returned status 401 Unauthorized"
            );
            return Ok(());
        }
        assert_eq!(registration?.node_id, node_id);
    }
    let sent_at = now();
    let mut request = NodeHeartbeatRequest {
        node_id: node_id.clone(),
        sequence: stage,
        status: NodeStatus::Online,
        capabilities: capabilities::collect(&dir, matches!(stage, 1 | 3).then_some(&RuntimeVolumeConfig::MemberXfs), true),
        active_leases: vec![],
        observed_runtimes: vec![],
        observed_snapshots: vec![],
        sent_at,
        authentication: None,
    };
    let live = std::env::var("PRAXIS_DISPOSABLE_VM").as_deref() == Ok("yes");
    if live && matches!(stage, 2 | 4 | 6) {
        // Only simulate session support. Use actual CPU affinity, memory and XFS space.
        let sample = capabilities::collect(&dir, Some(&RuntimeVolumeConfig::MemberXfs), true);
        assert_eq!(sample.labels.get("io.praxis.runtime-volume-driver").map(String::as_str), Some("xfs-project"));
        let c = &mut request.capabilities;
        c.resources = sample.resources;
        c.labels.insert("io.praxis.runtime-volume-hard-quota".into(), "true".into());
        c.labels.insert("io.praxis.runtime-volume-driver".into(), "xfs-project".into());
        println!("Linux measured {} CPU millis, {} memory bytes and {} XFS bytes; session capability simulated",
            c.resources.cpu_total_millis, c.resources.memory_total_bytes, c.resources.disk_total_bytes);
    } else if stage >= 2 && stage != 3 {
        // Synthetic host capacity for the Control scheduler, never advertised in production.
        let c = &mut request.capabilities;
        c.resources = praxis_protocol::NodeResources {
            cpu_total_millis: 8000,
            cpu_available_millis: 8000,
            memory_total_bytes: 16 << 30,
            memory_available_bytes: 12 << 30,
            disk_total_bytes: 200 << 30,
            disk_available_bytes: 180 << 30,
        };
        c.max_active_runtimes = 8;
        c.supports_persistent_volumes = true;
        c.labels.remove("io.praxis.scheduling-paused");
        c.labels
            .insert("io.praxis.runtime-volume-hard-quota".into(), "true".into());
    }
    request.authentication = Some(NodeAuthentication {
        issued_at: sent_at,
        signature: identity.sign(&node_heartbeat_signing_payload(&request, sent_at)?),
    });
    let url = format!("{base}/v1/nodes/heartbeat");
    let response: NodeHeartbeatResponse = post(&client, &url, &request).await?;
    verifier.verify(&node_id, stage, &response, now())?;
    #[cfg(target_os = "linux")]
    if live && matches!(stage, 4 | 6) {
        let observed = approved_member_test::run(dir.clone(), store, node_id.clone(), identity, response, client.clone(), base.clone(), stage == 6).await?;
        let identity = NodeSigningIdentity::load(&dir)?;
        request.sequence += 1;
        request.capabilities = capabilities::collect(&dir, Some(&RuntimeVolumeConfig::MemberXfs), true);
        request.active_leases = vec![observed.runtime.lease.clone()];
        request.observed_runtimes = vec![observed];
        request.sent_at = now();
        request.authentication = None;
        request.authentication = Some(NodeAuthentication {
            issued_at: request.sent_at,
            signature: identity.sign(&node_heartbeat_signing_payload(&request, request.sent_at)?),
        });
        let ack: NodeHeartbeatResponse = post(&client, &url, &request).await?;
        verifier.verify(&node_id, request.sequence, &ack, now())?;
        println!("Control acknowledged signed stopped observation");
        return Ok(());
    }
    if stage == 4 {
        let [
            NodeCommand::Runtime(RuntimeLifecycleCommand::Create(create)),
            NodeCommand::Runtime(RuntimeLifecycleCommand::Start(start)),
        ] = response.commands.as_slice()
        else {
            anyhow::bail!("expected approved create and start")
        };
        assert_eq!(create.lease.node_id, node_id);
        assert_eq!(create.lease.runtime_id, start.lease.runtime_id);
        assert_eq!(
            create.lease.runtime_owner_key,
            start.lease.runtime_owner_key
        );
        assert_eq!(
            create.spec.resources,
            praxis_protocol::RuntimeResources {
                cpu_millis: 4000,
                memory_bytes: 8 << 30,
                volume_bytes: 100 << 30,
                pids_limit: 2048
            }
        );
        use sha2::{Sha256, Digest};
        let owner=&create.lease.runtime_owner_key;
        let stored = crate::state::StoredRuntime {
            runtime: praxis_protocol::Runtime {
                runtime_id:create.lease.runtime_id.clone(),runtime_owner_key:owner.clone(),
                node_id:node_id.clone(),spec:create.spec.clone(),status:RuntimeStatus::Stopped,
                lease:create.lease.clone(),created_at:sent_at,updated_at:sent_at,
            },
            container_name:"pressure-test".into(),
            volume_name:format!("praxis-owner-{:x}-data",Sha256::digest(owner.0.as_bytes())),
            secret_key:crate::access::RuntimeAccessSecret::generate()?,endpoint:None,last_checkpoint:None,
        };
        store.record_limit_check(&stored, true).await?;
        store.record_limit_check(&stored, true).await?;
        let pending = store.pending_limit_events().await?;
        assert_eq!(pending.len(), 1);
        let alarm = &pending[0];
        let mut wrong = alarm.clone();
        wrong.fencing_revision += 1;
        assert!(pressure::send_limit(&client, &base, &node_id.0, &identity, &wrong).await.is_err());
        assert!(pressure::flush_limits(&client, &base, &store, &identity).await.is_err());
        assert_eq!(store.pending_limit_events().await?, pending);
        pressure::flush_limits(&client, &base, &store, &identity).await?;
        assert!(store.pending_limit_events().await?.is_empty());
        std::fs::write(dir.join("limit.json"), serde_json::to_vec(alarm)?)?;
        // Leave recovery only in the private retry journal. The next Node
        // process must restore it and sign the report with the registered key.
        sqlx::query("CREATE TRIGGER fail_recovery BEFORE INSERT ON member_limit_events WHEN NEW.active=0 BEGIN SELECT RAISE(ABORT, 'injected write failure'); END")
            .execute(&database).await?;
        assert!(store.record_limit_check(&stored, false).await.is_err());
        assert_eq!(std::fs::read_dir(dir.join("limit-retry"))?.count(), 1);
        sqlx::query("DROP TRIGGER fail_recovery").execute(&database).await?;
        let size=stored.runtime.spec.resources.volume_bytes;
        let usage=crate::state::VolumeSpace{bytes_total:size,bytes_free:0,inodes_total:size/4096,inodes_free:1024};
        assert_eq!(store.record_space(&stored,usage).await?,100);
        let event=store.pending_volume_pressure_events().await?.remove(0);
        let mut wrong=event.clone();
        wrong.fencing_revision+=1;
        assert!(pressure::send(&client,&base,&node_id.0,&identity,&wrong).await.is_err());
        pressure::flush(&client,&base,&store,&identity).await?;
        assert!(store.pending_volume_pressure_events().await?.is_empty());
        pressure::send(&client,&base,&node_id.0,&identity,&event).await?;
        std::fs::write(dir.join("pressure.json"),serde_json::to_vec(&event)?)?;
        assert_eq!(store.record_space(&stored,crate::state::VolumeSpace{bytes_free:size,inodes_free:size/4096,..usage}).await?,0);
        let response = Arc::new(response.clone());
        for index in 0..2 {
            crate::member_gate::AUTHORIZATION
                .scope((response.clone(), index), async {
                    crate::member_gate::require_authorization(if index == 0 {
                        &create.lease
                    } else {
                        &start.lease
                    })
                })
                .await?;
        }
    } else {
        assert!(response.commands.is_empty());
    }
    if stage==5 {
        let alarm: crate::state::LimitEvent = serde_json::from_slice(&std::fs::read(dir.join("limit.json"))?)?;
        assert_eq!(std::fs::read_dir(dir.join("limit-retry"))?.count(), 1);
        let pending = store.pending_limit_events().await?;
        assert_eq!(pending.len(), 1);
        assert!(!pending[0].active);
        assert_eq!(std::fs::read_dir(dir.join("limit-retry"))?.count(), 0);
        pressure::flush_limits(&client, &base, &store, &identity).await?;
        assert!(store.pending_limit_events().await?.is_empty());
        assert!(pressure::send_limit(&client, &base, &node_id.0, &identity, &alarm).await.is_err());
        let previous:crate::state::VolumePressureEvent=serde_json::from_slice(&std::fs::read(dir.join("pressure.json"))?)?;
        let mut bad=store.pending_volume_pressure_events().await?.remove(0);
        bad.bytes_free=1;
        assert!(pressure::send(&client,&base,&node_id.0,&identity,&bad).await.is_err());
        pressure::flush(&client,&base,&store,&identity).await?;
        assert!(store.pending_volume_pressure_events().await?.is_empty());
        assert!(pressure::send(&client,&base,&node_id.0,&identity,&previous).await.is_err());
    }
    let replay = client.post(url).json(&request).send().await?;
    assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);
    Ok(())
}

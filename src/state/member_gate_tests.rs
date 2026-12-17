use super::*;
use crate::member_gate::{AUTHORIZATION, admit};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use praxis_protocol::{
    ControlCommandAuthentication, CreateRuntimeCommand, NodeCommand, NodeHeartbeatResponse,
    RuntimeIdentityBootstrap, RuntimeLifecycleCommand, StartRuntimeCommand,
    node_heartbeat_response_signing_payload,
};

#[tokio::test]
#[ignore = "only with a disposable Linux host running the member gate"]
async fn signed_allocation() -> anyhow::Result<()> {
    assert_eq!(std::env::var("PRAXIS_DISPOSABLE_VM")?, "yes");
    let directory = test_directory("gate");
    let pool = crate::database::open(&directory).await?;
    let repo = SqliteNodeStateRepository::open(&directory, pool).await?;
    let node = repo
        .resolve_node_id(Some(std::env::var("PRAXIS_NODE_ID")?))
        .await?;
    let key = SigningKey::from_bytes(&std::fs::read("gate-test.seed")?.try_into().unwrap());
    let at = crate::control::now();
    let mut claim = lease("gate-test-owner", "gate-test-runtime", 1);
    claim.node_id = node.clone();
    claim.issued_at = at;
    claim.expires_at = UnixMillis(at.0 + 120000);
    let mut stored = stored_runtime(claim.clone());
    stored.container_name = format!("praxis-runtime-{}", claim.runtime_id.0);
    use sha2::Digest;
    stored.volume_name = format!(
        "praxis-owner-{:x}-data",
        sha2::Sha256::digest(claim.runtime_owner_key.0.as_bytes())
    );
    stored.runtime.spec.image = OciImage {
        reference: "localhost/gate-test:latest".into(),
        digest: std::env::var("PRAXIS_GATE_IMAGE")?,
    };
    stored.runtime.spec.resources = RuntimeResources {
        cpu_millis: 1000,
        memory_bytes: 256 << 20,
        volume_bytes: 64 << 20,
        pids_limit: 128,
    };
    let mut capacity = test_capacity();
    capacity.cpus = [0, 3].into_iter().collect();
    repo.claim_lease(&claim).await?;
    repo.reserve_runtime(&stored, &capacity).await?;
    assert_eq!(repo.cpu_set(&claim.runtime_id).await?, vec![3]);
    let response = signed_commands(&key, &node, &stored)?;
    assert!(admit(&repo, &stored).await.is_err());
    let mut bad = response.clone();
    bad.acknowledged_sequence = 2;
    assert!(
        AUTHORIZATION
            .scope((Arc::new(bad), 0), admit(&repo, &stored))
            .await
            .is_err()
    );
    let response = Arc::new(response);
    use crate::docker::{DockerRuntimeDriver, RuntimeDriver, RuntimeEgressConfig};
    use praxis_protocol::{DeleteRuntimeCommand, InspectRuntimeCommand, StopRuntimeCommand};
    let repo = Arc::new(repo);
    let egress = RuntimeEgressConfig::from_args(
        &directory,
        &node,
        None,
        Some("identity.example.com".into()),
        vec!["example.com".into()],
    )?;
    let driver = DockerRuntimeDriver::new(
        repo.clone(),
        node.clone(),
        "127.0.0.1".parse()?,
        "localhost".into(),
        "localhost".into(),
        directory.join("snapshots"),
        Some(crate::docker::RuntimeVolumeConfig::MemberXfs),
        egress,
        crate::host_firewall::HostFirewallVerifier::new(
            Some("/run/praxis-runtime-firewall/attestation.json".into()),
            true,
        )?,
        None,
        None,
        None,
        None,
        Arc::new(crate::monitoring::NodeMonitoring::new(false)),
    );
    let driver = Arc::new(driver);
    driver.preflight().await?;
    assert!(
        crate::member_gate::probe(&NodeId("pool-another".into()))
            .await
            .is_err()
    );
    println!("Preflight XFS, member gate and host firewall passed. Wrong node rejected.");
    if std::env::var("PRAXIS_DUAL_MEMBER").as_deref() == Ok("yes") {
        // Two independent signed assignments on one Node and SQLite repository.
        // Fences are scoped to the owner. Keep the same first generation
        // as the Control approval fixture, with a distinct lease identity.
        let mut second = lease("approved-owner", "approved-runtime", 1);
        second.lease_id = LeaseId("lease-approved-owner".into());
        second.node_id = node.clone();
        second.issued_at = crate::control::now();
        second.expires_at = UnixMillis(second.issued_at.0 + 120000);
        let mut peer = stored_runtime(second.clone());
        peer.container_name = format!("praxis-runtime-{}", second.runtime_id.0);
        peer.volume_name = format!(
            "praxis-owner-{:x}-data",
            sha2::Sha256::digest(second.runtime_owner_key.0.as_bytes())
        );
        peer.runtime.spec = stored.runtime.spec.clone();
        peer.runtime.spec.resources.memory_bytes = 1 << 30;
        capacity.cpus.insert(4);
        repo.claim_lease(&second).await?;
        repo.reserve_runtime(&peer, &capacity).await?;
        assert_eq!(repo.cpu_set(&second.runtime_id).await?, vec![4]);
        assert_eq!(repo.list_reservations().await?.len(), 2);
        for record in [&stored, &peer] {
            let commands = Arc::new(signed_commands(&key, &node, record)?);
            for (i, command) in commands.commands.iter().enumerate() {
                let NodeCommand::Runtime(c) = command else {
                    unreachable!()
                };
                AUTHORIZATION
                    .scope((commands.clone(), i), driver.execute(c.clone()))
                    .await?;
            }
        }
        let watcher = tokio::spawn(driver.clone().watch_member_volumes());
        let status = tokio::process::Command::new("python3")
            .args(["-I", "dual-members.py"])
            .status()
            .await?;
        assert!(status.success());
        // Podman may report exited before the watcher commits the stop.
        tokio::time::timeout(std::time::Duration::from_secs(12), async {
            loop {
                if repo
                    .runtime(&claim.runtime_id)
                    .await?
                    .unwrap()
                    .runtime
                    .status
                    == RuntimeStatus::Stopped
                    && repo
                        .volume_pressure_level(&stored.volume_name, &claim.runtime_owner_key.0)
                        .await?
                        == 0
                {
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await??;
        let events = repo.pending_volume_pressure_events().await?;
        assert_eq!(
            events.iter().map(|e| e.level).collect::<Vec<_>>(),
            vec![100, 0]
        );
        assert!(events.iter().all(|e| e.runtime_id == claim.runtime_id.0
            && e.runtime_owner_key == claim.runtime_owner_key.0
            && e.volume_name == stored.volume_name));
        assert_eq!(events[0].bytes_free, 0);
        println!("Node persisted disk lock and recovery only for member A");
        assert_eq!(
            repo.volume_pressure_level(&peer.volume_name, &second.runtime_owner_key.0)
                .await?,
            0
        );
        assert_eq!(
            crate::member_worker::run(&peer, crate::member_worker::Action::Inspect).await?,
            "running"
        );
        assert_eq!(repo.list_reservations().await?.len(), 2);
        println!("Node stopped only the exhausted member, both resource reservations retained");
        // No lifecycle command or worker inspection during the drift. The
        // periodic host check must independently detect and stop this member.
        let drift = tokio::process::Command::new("python3")
            .args(["-I", "dual-members.py", "drift"])
            .status()
            .await?;
        assert!(drift.success());
        tokio::time::timeout(std::time::Duration::from_secs(12), async {
            while repo
                .runtime(&second.runtime_id)
                .await?
                .unwrap()
                .runtime
                .status
                != RuntimeStatus::Stopped
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        watcher.abort();
        assert_eq!(repo.pending_volume_pressure_events().await?, events);
        assert_eq!(repo.list_reservations().await?.len(), 2);
        println!("Node recorded B stopped without spurious disk events or releasing reservations");
        for record in [stored, peer] {
            driver
                .execute(RuntimeLifecycleCommand::Stop(StopRuntimeCommand {
                    command_id: CommandId(format!("stop-{}", record.runtime.runtime_id.0)),
                    lease: record.runtime.lease,
                    reason: "fixture cleanup".into(),
                    sleep: false,
                    traceparent: None,
                }))
                .await?;
        }
        return Ok(());
    }
    let mut pressure_tested = false;
    let mut delivered = Vec::new();
    let control = match std::env::var("PRAXIS_GATE_CONTROL") {
        Ok(base) => {
            let port = base
                .strip_prefix("http://127.0.0.1:")
                .unwrap()
                .parse::<u16>()?;
            assert_eq!(base, format!("http://127.0.0.1:{port}"));
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(3))
                .build()?;
            let identity = crate::identity::NodeSigningIdentity::load(&std::path::PathBuf::from(
                std::env::var("PRAXIS_GATE_ENROLLED_DIR")?,
            ))?;
            Some((client, base, identity))
        }
        Err(_) => None,
    };
    let upgrade = std::env::var("PRAXIS_GATE_UPGRADE").as_deref() == Ok("yes");
    let mut response = response;
    let mut upgraded = false;
    for i in [0, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4] {
        if upgrade && i == 2 {
            continue;
        }
        if upgrade && i == 4 && !upgraded {
            let old = response.clone();
            let original = repo.runtime(&claim.runtime_id).await?.unwrap();
            assert_eq!(original.runtime.status, RuntimeStatus::Stopped);
            stored.runtime.spec.resources.memory_bytes = 384 << 20;
            let stale = signed_commands(&key, &node, &stored)?;
            assert!(
                AUTHORIZATION
                    .scope((Arc::new(stale), 0), admit(repo.as_ref(), &stored))
                    .await
                    .is_err()
            );
            claim.fencing_token += 1;
            claim.lease_id = LeaseId("gate-test-upgraded".into());
            claim.issued_at = crate::control::now();
            claim.expires_at = UnixMillis(claim.issued_at.0 + 120000);
            stored.runtime.lease = claim.clone();
            response = Arc::new(signed_commands(&key, &node, &stored)?);
            let NodeCommand::Runtime(create) = &response.commands[0] else {
                unreachable!()
            };
            let began = std::time::Instant::now();
            AUTHORIZATION
                .scope((response.clone(), 0), driver.execute(create.clone()))
                .await?;
            println!(
                "Stopped member resized from 256 to 384 MiB and recreated in {} ms",
                began.elapsed().as_millis()
            );
            assert!(
                AUTHORIZATION
                    .scope((old, 1), admit(repo.as_ref(), &original))
                    .await
                    .is_err()
            );
            upgraded = true;
            continue;
        }
        let cmd = match i {
            0 | 1 => {
                let NodeCommand::Runtime(c) = &response.commands[i] else {
                    unreachable!()
                };
                c.clone()
            }
            2 => RuntimeLifecycleCommand::Inspect(InspectRuntimeCommand {
                runtime_id: claim.runtime_id.clone(),
                command_id: CommandId("inspect".into()),
                traceparent: None,
            }),
            3 => RuntimeLifecycleCommand::Stop(StopRuntimeCommand {
                lease: claim.clone(),
                command_id: CommandId("stop".into()),
                reason: "test".into(),
                sleep: false,
                traceparent: None,
            }),
            _ => RuntimeLifecycleCommand::Delete(DeleteRuntimeCommand {
                lease: claim.clone(),
                command_id: CommandId("remove".into()),
                traceparent: None,
            }),
        };
        if i == 1 && !pressure_tested && !upgrade {
            let current = repo.runtime(&claim.runtime_id).await?.unwrap();
            let mut altered = cmd.clone();
            let RuntimeLifecycleCommand::Start(start) = &mut altered else {
                unreachable!()
            };
            start.identity.bootstrap_id.push_str("-changed");
            assert!(
                AUTHORIZATION
                    .scope((response.clone(), i), driver.execute(altered))
                    .await
                    .is_err()
            );
            let inspect =
                || crate::member_worker::run(&current, crate::member_worker::Action::Inspect);
            assert_ne!(inspect().await?, "running");
            println!("Substituted identity rejected before container start");
            if std::env::var("PRAXIS_TEST_NO_CONSUMER").as_deref() == Ok("yes") {
                let began = std::time::Instant::now();
                assert!(
                    AUTHORIZATION
                        .scope((response.clone(), i), driver.execute(cmd))
                        .await
                        .is_err()
                );
                assert!(began.elapsed().as_secs() >= 25);
                assert!(matches!(inspect().await?.as_str(), "exited" | "stopped"));
                println!("Missing bootstrap receipt stopped the container");
                return Ok(());
            }
        }
        let result = AUTHORIZATION
            .scope((response.clone(), i), driver.execute(cmd.clone()))
            .await?;
        if i == 1 && std::env::var("PRAXIS_GATE_EGRESS").as_deref() == Ok("session") {
            driver.check_member_volumes().await?;
            let snapshot = driver.heartbeat_snapshot(&claim.runtime_id).await?;
            assert_eq!(snapshot.active_runs, Some(2));
            assert_eq!(snapshot.principal_access.runtime_id, claim.runtime_id);
            assert_eq!(snapshot.launch_receipt.workload_id.len(), 64);
            assert_eq!(snapshot.launch_receipt.network_id.len(), 64);
            let current = repo.runtime(&claim.runtime_id).await?.unwrap();
            assert_eq!(
                crate::docker::runtime_metrics(driver.as_ref(), &current).await?,
                "active 2\n"
            );
            println!("Verified authenticated member metrics");
            let endpoint = driver.control_endpoint(&claim.runtime_id).await?;
            assert_eq!(endpoint, snapshot.control_endpoint);
            assert!(endpoint.starts_with("http://127.0.0.1:"));
            let health = crate::network_policy::private_service_client_builder()
                .timeout(std::time::Duration::from_secs(3))
                .build()?
                .get(format!("{endpoint}/health"))
                .send()
                .await?
                .text()
                .await?;
            assert_eq!(health, "ok");
            println!(
                "Ready via Goose ingress. Verified signed activity, simulated principal, real workload and network namespace receipt"
            );
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            assert!(driver.control_endpoint(&claim.runtime_id).await.is_err());
            println!("Disconnected Runtime endpoint rejected");
            continue;
        }
        if i == 1 && !pressure_tested && !upgrade {
            let repeated = AUTHORIZATION
                .scope((response.clone(), i), driver.execute(cmd))
                .await?;
            assert_eq!(repeated.runtime.status, RuntimeStatus::Starting);
            assert!(repeated.endpoint.is_none());
            println!("Repeated start accepted existing receipt without reissuing bootstrap");
        }
        println!(
            "{} -> {:?}",
            ["create", "start", "inspect", "stop", "remove"][i],
            result.runtime.status
        );
        assert!(result.endpoint.is_none());
        assert_eq!(
            result.runtime.status,
            match i {
                0 | 3 => RuntimeStatus::Stopped,
                1 | 2 => RuntimeStatus::Starting,
                _ => RuntimeStatus::Deleting,
            }
        );
        if i == 2 {
            let inodes = pressure_tested;
            pressure_tested = true;
            use std::io::{BufRead, BufReader, Write};
            use std::process::{Command, Stdio};
            // Only in the disposable VM. The helper writes an anonymous file as the test
            // account; closing its stdin on a failed assertion automatically frees it.
            let mut helper = Command::new("sudo")
                .args([
                    "-n",
                    "-u",
                    "prx43046ab746af99c6248d1c77",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    include_str!("../../tests/member-pressure.py"),
                ])
                .arg(std::env::var("PRAXIS_VOLUME_DATA_DIR")?)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let mut input = helper.stdin.take().unwrap();
            let mut output = BufReader::new(helper.stdout.take().unwrap());
            let current = repo.runtime(&claim.runtime_id).await?.unwrap();
            let cases: &[(i32, i64)] = if inodes {
                &[(-2, 100), (0, 0)]
            } else {
                &[(13400, 80), (15000, 90), (-1, 100), (15800, 100), (200, 0)]
            };
            let watcher = tokio::spawn(driver.clone().watch_member_volumes());
            for &(blocks, level) in cases {
                writeln!(input, "{blocks}")?;
                let mut line = String::new();
                output.read_line(&mut line)?;
                assert_eq!(line.trim(), "ok");
                if blocks == 15800 {
                    // The old level is already 100. Force a fresh sample at ~96%.
                    driver.check_member_volumes().await?;
                    println!("Partial release rechecked with lock retained");
                } else {
                    let started = std::time::Instant::now();
                    tokio::time::timeout(std::time::Duration::from_secs(12), async {
                        loop {
                            let observed = repo
                                .volume_pressure_level(
                                    &current.volume_name,
                                    &claim.runtime_owner_key.0,
                                )
                                .await?;
                            let stopped = repo
                                .runtime(&claim.runtime_id)
                                .await?
                                .unwrap()
                                .runtime
                                .status
                                == RuntimeStatus::Stopped;
                            if observed == level && (level != 100 || stopped) {
                                return Ok::<_, anyhow::Error>(());
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    })
                    .await??;
                    println!(
                        "Periodic check observed {level}% after {} ms",
                        started.elapsed().as_millis()
                    );
                }
                assert_eq!(
                    repo.volume_pressure_level(&current.volume_name, &claim.runtime_owner_key.0)
                        .await?,
                    level
                );
                let status = repo
                    .runtime(&claim.runtime_id)
                    .await?
                    .unwrap()
                    .runtime
                    .status;
                println!("XFS pressure {level}% -> {status:?}");
                if let Some((client, base, identity)) = &control {
                    use crate::control::pressure::flush;
                    let pending = repo.pending_volume_pressure_events().await?;
                    if level == 100 && delivered.len() == 2 {
                        // The HTTP fixture drops the first receipt after committing the lock.
                        assert!(flush(client, base, repo.as_ref(), identity).await.is_err());
                        assert_eq!(pending, repo.pending_volume_pressure_events().await?);
                        let db = crate::database::open(&directory).await?;
                        let reopened = SqliteNodeStateRepository::open(&directory, db).await?;
                        assert_eq!(pending, reopened.pending_volume_pressure_events().await?);
                        assert_eq!(
                            reopened
                                .volume_pressure_level(
                                    &current.volume_name,
                                    &claim.runtime_owner_key.0
                                )
                                .await?,
                            100
                        );
                        flush(client, base, &reopened, identity).await?;
                        println!(
                            "Reopened SQLite with lock and retried the same event after lost receipt"
                        );
                    } else {
                        flush(client, base, repo.as_ref(), identity).await?;
                    }
                    assert!(repo.pending_volume_pressure_events().await?.is_empty());
                    delivered.extend(pending);
                }
                if level == 100 || level == 0 {
                    assert_eq!(status, RuntimeStatus::Stopped);
                    let actual =
                        crate::member_worker::run(&current, crate::member_worker::Action::Inspect)
                            .await?;
                    assert!(matches!(actual.as_str(), "exited" | "stopped"));
                } else {
                    assert_eq!(status, RuntimeStatus::Starting);
                }
                if level == 100 {
                    let NodeCommand::Runtime(start) = &response.commands[1] else {
                        unreachable!()
                    };
                    assert!(
                        AUTHORIZATION
                            .scope((response.clone(), 1), driver.execute(start.clone()))
                            .await
                            .is_err()
                    );
                }
            }
            watcher.abort();
            assert!(watcher.await.unwrap_err().is_cancelled());
            drop(input);
            assert!(helper.wait()?.success());
            let events = if control.is_some() {
                delivered.clone()
            } else {
                repo.pending_volume_pressure_events().await?
            };
            assert_eq!(
                events.iter().map(|v| v.level).collect::<Vec<_>>(),
                if inodes {
                    vec![80, 90, 100, 0, 100, 0]
                } else {
                    vec![80, 90, 100, 0]
                }
            );
            if inodes {
                assert_eq!(events[4].inodes_free, 0);
                assert!(events[4].bytes_free > 0);
                println!(
                    "Inode limit reached with bytes still available. Six distinct events persisted."
                );
            } else {
                assert_eq!(events[2].bytes_free, 0);
                assert!(events[2].inodes_free > 0);
                println!("Restart blocked at full and 96%. Four distinct events persisted.");
            }
        }
        if i == 0 {
            let result = AUTHORIZATION
                .scope(
                    (response.clone(), 1),
                    crate::member_worker::dispatch(
                        &stored,
                        crate::member_worker::Action::Start,
                        None,
                        Some(b"{}"),
                    ),
                )
                .await;
            assert!(result.is_err(), "worker allowed start without grant");
        }
        if i == 1 {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
    }
    stored.runtime.spec.resources.memory_bytes *= 2;
    for i in [0, 1] {
        assert!(
            AUTHORIZATION
                .scope((response.clone(), i), admit(repo.as_ref(), &stored))
                .await
                .is_err()
        );
    }
    assert_eq!(repo.list_reservations().await?.len(), 1);
    Ok(())
}

fn signed_commands(
    key: &SigningKey,
    node: &NodeId,
    stored: &StoredRuntime,
) -> anyhow::Result<NodeHeartbeatResponse> {
    let claim = &stored.runtime.lease;
    let at = crate::control::now();
    let mut response = NodeHeartbeatResponse {
        acknowledged_sequence: 1,
        acknowledged_at: at,
        commands: vec![
            NodeCommand::Runtime(RuntimeLifecycleCommand::Create(CreateRuntimeCommand {
                command_id: CommandId(format!("create-{}", claim.runtime_id.0)),
                spec: stored.runtime.spec.clone(),
                lease: claim.clone(),
                traceparent: None,
            })),
            NodeCommand::Runtime(RuntimeLifecycleCommand::Start(StartRuntimeCommand {
                command_id: CommandId(format!("start-{}", claim.runtime_id.0)),
                lease: claim.clone(),
                identity: RuntimeIdentityBootstrap {
                    identity_endpoint:
                        "https://identity.example.com/praxis/public/runtime-principals/exchange"
                            .into(),
                    bootstrap_id: "test".into(),
                    bootstrap_secret: "test".into(),
                    audience: "test".into(),
                    execution_profile: "test".into(),
                    expires_at: claim.expires_at,
                },
                traceparent: None,
            })),
        ],
        authentication: ControlCommandAuthentication {
            key_id: "gate-test".into(),
            issued_at: at,
            expires_at: UnixMillis(at.0 + 30000),
            signature: String::new(),
        },
    };
    let payload = node_heartbeat_response_signing_payload(node, &response)?;
    response.authentication.signature = URL_SAFE_NO_PAD.encode(key.sign(&payload).to_bytes());
    Ok(response)
}

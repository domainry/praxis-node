use super::*;
use crate::docker::{DockerRuntimeDriver, RuntimeEgressConfig};
use crate::state::SqliteNodeStateRepository;
use praxis_protocol::NodeId;

// The smoke client already verified the signed heartbeat. Execute that exact
// response through the normal durable command dispatcher and host gate.
pub(super) async fn run(
    dir: PathBuf,
    store: SqliteNodeStateRepository,
    node: NodeId,
    identity: NodeSigningIdentity,
    response: NodeHeartbeatResponse,
    client: reqwest::Client,
    base: String,
    restarting: bool,
) -> anyhow::Result<RuntimeObservation> {
    assert_eq!(std::env::var("PRAXIS_DISPOSABLE_VM")?, "yes");
    let (id, spec, prior) = match (restarting, response.commands.as_slice()) {
        (
            false,
            [
                NodeCommand::Runtime(RuntimeLifecycleCommand::Create(create)),
                NodeCommand::Runtime(RuntimeLifecycleCommand::Start(start)),
            ],
        ) => {
            assert_eq!(create.lease.runtime_id, start.lease.runtime_id);
            assert_eq!(
                create.lease.runtime_owner_key,
                start.lease.runtime_owner_key
            );
            (create.lease.runtime_id.clone(), create.spec.clone(), None)
        }
        (true, [NodeCommand::Runtime(RuntimeLifecycleCommand::Start(start))]) => {
            let prior = store.runtime(&start.lease.runtime_id).await?.unwrap();
            assert_eq!(prior.runtime.status, RuntimeStatus::Stopped);
            assert_eq!(prior.runtime.lease.fencing_token, start.lease.fencing_token);
            assert_eq!(
                prior.runtime.runtime_owner_key,
                start.lease.runtime_owner_key
            );
            assert!(store.pending_limit_events().await?.is_empty());
            assert!(!store.command_processed(&start.command_id).await?);
            (
                start.lease.runtime_id.clone(),
                prior.runtime.spec.clone(),
                Some(prior),
            )
        }
        _ => anyhow::bail!("unexpected commands for approved member"),
    };
    assert_eq!(spec.image.digest, std::env::var("PRAXIS_GATE_IMAGE")?);
    assert_eq!(spec.image.reference, "localhost/gate-test:latest");
    assert_eq!(
        spec.resources,
        praxis_protocol::RuntimeResources {
            cpu_millis: 1000,
            memory_bytes: 1 << 30,
            volume_bytes: 64 << 20,
            pids_limit: 128
        }
    );
    let store: Arc<dyn NodeStateRepository> = Arc::new(store);
    let monitoring = Arc::new(NodeMonitoring::new(false));
    let relay = Arc::new(RelayManager::new(monitoring.clone()));
    let identity = Arc::new(identity);
    let egress = RuntimeEgressConfig::from_args(
        &dir,
        &node,
        None,
        Some("identity.example.com".into()),
        vec!["example.com".into()],
    )?;
    let driver = DockerRuntimeDriver::new(
        store.clone(),
        node,
        "127.0.0.1".parse()?,
        "localhost".into(),
        "localhost".into(),
        dir.join("snapshots"),
        Some(RuntimeVolumeConfig::MemberXfs),
        egress,
        crate::host_firewall::HostFirewallVerifier::new(
            Some("/run/praxis-runtime-firewall/attestation.json".into()),
            true,
        )?,
        None,
        None,
        None,
        None,
        monitoring,
    );
    driver.preflight().await?;
    let host = Arc::new(driver);
    let driver: Arc<dyn RuntimeDriver> = host.clone();
    let response = Arc::new(response);
    for (index, command) in response.commands.iter().enumerate() {
        let ok = crate::member_gate::AUTHORIZATION
            .scope(
                (response.clone(), index),
                execute_command(&store, &driver, &identity, &relay, command.clone()),
            )
            .await;
        anyhow::ensure!(ok, "failed Control command {}", node_command_kind(command));
        assert!(store.command_processed(command_id(command)).await?);
        let row = store.runtime(&id).await?.unwrap();
        assert_eq!(
            row.runtime.status,
            if !restarting && index == 0 {
                RuntimeStatus::Stopped
            } else {
                RuntimeStatus::Starting
            }
        );
        assert!(row.endpoint.is_none());
        assert_eq!(store.cpu_set(&id).await?, vec![4]);
        println!(
            "Control signed {} -> {:?}, dedicated CPU 4",
            node_command_kind(command),
            row.runtime.status
        );
    }
    let row = store.runtime(&id).await?.unwrap();
    assert_eq!(
        crate::member_worker::run(&row, crate::member_worker::Action::Inspect).await?,
        "running"
    );
    assert_eq!(row.runtime.runtime_owner_key.0, "approved-owner");
    if let Some(previous) = prior {
        assert_eq!(previous.volume_name, row.volume_name);
        assert!(previous.secret_key.expose() != row.secret_key.expose());
        assert_eq!(store.list_reservations().await?.len(), 1);
        let watcher = tokio::spawn(host.clone().watch_member_volumes());
        let recovered = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let events = store.pending_limit_events().await?;
                if !events.is_empty() {
                    return Ok::<_, anyhow::Error>(events);
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        })
        .await??;
        assert_eq!(recovered.len(), 1);
        assert!(!recovered[0].active);
        assert_eq!(recovered[0].runtime_id, id.0);
        let reporter = pressure::start(
            client.clone(),
            base.clone(),
            store.clone(),
            identity.clone(),
        );
        tokio::time::timeout(Duration::from_secs(15), async {
            while !store.pending_limit_events().await?.is_empty() {
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        drop(reporter);
        watcher.abort();
        assert_eq!(
            crate::member_worker::run(&row, crate::member_worker::Action::Inspect).await?,
            "running"
        );
        println!(
            "Restart used same disk and single reservation, rotated session secret and reported verified recovery"
        );
    }
    if !restarting && std::env::var("PRAXIS_LIMIT_DRIFT").as_deref() == Ok("yes") {
        let watcher = tokio::spawn(host.watch_member_volumes());
        let status = tokio::process::Command::new("python3")
            .env("PRAXIS_DUAL_MEMBER", "yes")
            .args(["-I", "dual-members.py", "drift"])
            .status()
            .await?;
        assert!(status.success());
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.runtime(&id).await?.unwrap().runtime.status != RuntimeStatus::Stopped {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        watcher.abort();
        let events = store.pending_limit_events().await?;
        assert_eq!(events.len(), 1);
        assert!(events[0].active);
        assert!(store.pending_volume_pressure_events().await?.is_empty());
        let _reporter = pressure::start(client, base, store.clone(), identity);
        tokio::time::timeout(Duration::from_secs(15), async {
            while !store.pending_limit_events().await?.is_empty() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        println!("Control acknowledged signed member limit alert after lost receipt");
    } else {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let mut helper = Command::new("sudo")
            .args([
                "-n",
                "-u",
                "prx0aad133c7a8e669866d404cd",
                "/usr/bin/python3",
                "-I",
                "-c",
                include_str!("../../tests/member-pressure.py"),
            ])
            .arg(std::env::var("PRAXIS_VOLUME_DATA_DIR")?)
            .arg(&row.runtime.runtime_owner_key.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = helper.stdin.take().unwrap();
        let mut output = BufReader::new(helper.stdout.take().unwrap());
        writeln!(input, "-1")?;
        let mut line = String::new();
        output.read_line(&mut line)?;
        assert_eq!(line.trim(), "ok");
        let watcher = tokio::spawn(host.watch_member_volumes());
        let _reporter = pressure::start(client, base, store.clone(), identity);
        for expected in [100, 0] {
            if expected == 0 {
                writeln!(input, "0")?;
                line.clear();
                output.read_line(&mut line)?;
                assert_eq!(line.trim(), "ok");
            }
            tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    if store
                        .volume_pressure_level(&row.volume_name, &row.runtime.runtime_owner_key.0)
                        .await?
                        == expected
                        && store.runtime(&id).await?.unwrap().runtime.status
                            == RuntimeStatus::Stopped
                        && store.pending_volume_pressure_events().await?.is_empty()
                    {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(75)).await;
                }
            })
            .await??;
            println!("Member stopped and signed pressure level {expected} acknowledged");
        }
        drop(input);
        assert!(helper.wait()?.success());
        watcher.abort();
    }
    let stopped = store.runtime(&id).await?.unwrap();
    assert_eq!(stopped.runtime.status, RuntimeStatus::Stopped);
    Ok(RuntimeObservation {
        runtime: stopped.runtime,
        launch_receipt: None,
        endpoint: None,
        control_endpoint: None,
        access: None,
        control_access: None,
        principal_access: None,
        active_runs: None,
        safe_checkpoint: None,
    })
}

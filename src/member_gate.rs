//! Socket-activated, single-request admission. Only the root-owned service
//! supplies the node id, trust bundle, provisioner and mount configuration.
use anyhow::{Context, Result, ensure};
use praxis_protocol::{NodeCommand, NodeHeartbeatResponse, RuntimeLifecycleCommand};
#[cfg(target_os = "linux")]
use praxis_protocol::{NodeId, RuntimeResources, UnixMillis};
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[cfg(target_os = "linux")]
const MAX_REQUEST: usize = 8 << 20;
tokio::task_local! {
    pub static AUTHORIZATION: (Arc<NodeHeartbeatResponse>, usize);
}

#[cfg(target_os = "linux")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    response: NodeHeartbeatResponse,
    index: usize,
    cpus: Vec<i64>,
    resources: RuntimeResources,
}

pub fn require_authorization(lease: &praxis_protocol::RuntimeLease) -> Result<()> {
    check_command(lease, false)
}

#[cfg(target_os = "linux")]
pub fn require_renewal(lease: &praxis_protocol::RuntimeLease) -> Result<()> {
    check_command(lease, true)
}

fn check_command(lease: &praxis_protocol::RuntimeLease, renewal: bool) -> Result<()> {
    if !lease.node_id.0.starts_with("pool-") {
        return Ok(());
    }
    let (response, index) = AUTHORIZATION
        .try_with(Clone::clone)
        .context("missing signed allocation")?;
    let authorized = match response.commands.get(index) {
        Some(NodeCommand::Runtime(RuntimeLifecycleCommand::Create(c))) if !renewal => &c.lease,
        Some(NodeCommand::Runtime(RuntimeLifecycleCommand::Start(c))) if !renewal => &c.lease,
        Some(NodeCommand::Runtime(RuntimeLifecycleCommand::Renew(c))) if renewal => &c.lease,
        _ => anyhow::bail!("missing lifecycle authorization"),
    };
    ensure!(
        lease == authorized && response.authentication.expires_at.0 > crate::control::now().0,
        "stale allocation"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn admit(
    store: &dyn crate::state::NodeStateRepository,
    stored: &crate::state::StoredRuntime,
) -> Result<crate::access::RuntimeAccessSecret> {
    let runtime = &stored.runtime;
    ensure!(runtime.node_id.0.starts_with("pool-"), "expected pool");
    let (response, index) = AUTHORIZATION
        .try_with(Clone::clone)
        .context("missing signed allocation")?;
    let request = Request {
        response: (*response).clone(),
        index,
        cpus: store.cpu_set(&runtime.runtime_id).await?,
        resources: runtime.spec.resources.clone(),
    };
    let (lease, _) = request.assignment()?;
    ensure!(
        lease == &runtime.lease,
        "allocation does not match local lease"
    );
    let data = zeroize::Zeroizing::new(serde_json::to_vec(&request)?);
    ensure!(data.len() <= MAX_REQUEST, "allocation too large");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let permit = tokio::time::timeout(std::time::Duration::from_secs(25), async {
        let mut socket = tokio::net::UnixStream::connect("/run/praxis-member.sock").await?;
        ensure!(
            socket.peer_cred()?.uid() == 0,
            "untrusted allocation service"
        );
        socket.write_all(&data).await?;
        socket.shutdown().await?;
        let mut result = Vec::new();
        socket.take(44).read_to_end(&mut result).await?;
        ensure!(result.len() == 43, "host rejected member allocation");
        crate::access::RuntimeAccessSecret::from_encoded(String::from_utf8(result)?)
    })
    .await??;
    ensure!(
        lease.expires_at.0 > crate::control::now().0,
        "lease expired during allocation"
    );
    Ok(permit)
}

#[cfg(target_os = "linux")]
impl Request {
    fn assignment(&self) -> Result<(&praxis_protocol::RuntimeLease, bool)> {
        match self.response.commands.get(self.index) {
            Some(NodeCommand::Runtime(RuntimeLifecycleCommand::Create(create))) => {
                ensure!(
                    self.resources == create.spec.resources,
                    "unsigned resource change"
                );
                Ok((&create.lease, true))
            }
            Some(NodeCommand::Runtime(RuntimeLifecycleCommand::Start(start))) => {
                Ok((&start.lease, false))
            }
            _ => anyhow::bail!("allocation requires create or start"),
        }
    }
    #[cfg(target_os = "linux")]
    fn validate(
        &self,
        node: &NodeId,
        verifier: &crate::control_commands::ControlCommandVerifier,
        now: UnixMillis,
    ) -> Result<(String, String, bool)> {
        verifier.verify(
            node,
            self.response.acknowledged_sequence,
            &self.response,
            now,
        )?;
        let (lease, create) = self.assignment()?;
        ensure!(
            lease.node_id == *node
                && !lease.runtime_owner_key.0.is_empty()
                && !lease.runtime_id.0.is_empty()
                && !lease.lease_id.0.is_empty()
                && lease.fencing_token > 0
                && lease.issued_at.0 > 0
                && lease.issued_at.0 <= now.0.saturating_add(5000)
                && lease.expires_at.0 > lease.issued_at.0
                && lease.expires_at.0 > now.0,
            "invalid assignment lease"
        );
        ensure!(
            !self.cpus.is_empty()
                && self.cpus.len() * 1000 == self.resources.cpu_millis as usize
                && self.cpus.iter().all(|c| (1..1048576).contains(c))
                && self.cpus.windows(2).all(|w| w[0] < w[1]),
            "invalid reserved CPUs"
        );
        let digest = format!("{:x}", Sha256::digest(lease.runtime_owner_key.0.as_bytes()));
        let cpus = self
            .cpus
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        Ok((digest, cpus, create))
    }
}

#[cfg(target_os = "linux")]
fn binding(node: &NodeId) -> Result<String> {
    let mount = crate::data_mount::member_xfs()?;
    let uuid = std::env::var("PRAXIS_VOLUME_DATA_UUID")?;
    Ok(format!("{} {} {}", node.0, uuid, mount.display()))
}

#[cfg(target_os = "linux")]
pub async fn probe(node: &NodeId) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let expected = binding(node)?;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = tokio::net::UnixStream::connect("/run/praxis-member.sock").await?;
        ensure!(stream.peer_cred()?.uid() == 0, "untrusted member socket");
        stream.write_all(b"probe").await?;
        stream.shutdown().await?;
        let mut reply = String::new();
        stream.take(8192).read_to_string(&mut reply).await?;
        ensure!(
            reply == expected,
            "pool gate is offline or bound to another node or filesystem"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[cfg(target_os = "linux")]
pub fn serve() -> Result<()> {
    use std::{
        io::Read,
        path::Path,
        process::{Command, Stdio},
    };
    let node = NodeId(std::env::var("PRAXIS_NODE_ID")?);
    ensure!(node.0.starts_with("pool-"), "pool host required");
    let trust = Path::new("/etc/praxis-member/trust.json");
    let verifier = crate::control_commands::ControlCommandVerifier::load(trust)?;
    let mut data = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= MAX_REQUEST, "allocation too large");
    if data.as_slice() == b"probe" {
        let root = crate::data_mount::member_xfs()?;
        let state = Command::new("/usr/sbin/xfs_quota")
            .args(["-x", "-c", "state -p"])
            .arg(root)
            .env("LC_ALL", "C")
            .output()?;
        ensure!(
            state.status.success()
                && std::str::from_utf8(&state.stdout)?.contains("Enforcement: ON"),
            "project quota enforcement unavailable"
        );
        for binary in [
            "/usr/bin/podman",
            "/usr/bin/crun",
            "/usr/local/bin/praxis-member-worker",
        ] {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(binary)?;
            ensure!(
                metadata.is_file()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o022 == 0
                    && metadata.mode() & 0o001 != 0,
                "invalid worker executable"
            );
        }
        print!("{}", binding(&node)?);
        return Ok(());
    }
    let request: Request = serde_json::from_slice(&data)?;
    let (digest, cpus, create) = request.validate(&node, &verifier, crate::control::now())?;
    let root = crate::data_mount::current()?.context("missing mount")?;
    let limits = &request.resources;
    let mut command = Command::new("/usr/local/libexec/praxis/provision-member.py");
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .arg(&root)
        .arg(std::env::var("PRAXIS_VOLUME_DATA_UUID")?)
        .arg(&digest)
        .arg(limits.volume_bytes.to_string())
        .arg("--cpus")
        .arg(&cpus)
        .arg("--memory-bytes")
        .arg(limits.memory_bytes.to_string())
        .arg("--pids")
        .arg(limits.pids_limit.to_string());
    let (lease, _) = request.assignment()?;
    command
        .arg(format!("--runtime={}", lease.runtime_id.0))
        .arg("--node-uid")
        .arg(std::env::var("PRAXIS_NODE_UID")?);
    if let NodeCommand::Runtime(RuntimeLifecycleCommand::Create(c)) =
        &request.response.commands[request.index]
    {
        command
            .arg(format!("--create-fence={}", lease.fencing_token))
            .arg(format!("--create-issued={}", lease.issued_at.0))
            .arg(format!(
                "--create-expires={}",
                lease
                    .expires_at
                    .0
                    .min(request.response.authentication.expires_at.0)
            ))
            .arg(format!("--image={}", c.spec.image.digest))
            .arg(format!("--reference={}", c.spec.image.reference));
    }
    if !create {
        command.arg("--existing-only");
    }
    ensure!(command.status()?.success(), "member allocation failed");
    request.validate(&node, &verifier, crate::control::now())?;
    // The worker holds the same file lock for the entire operation.
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
    let base = root.join("members").join(&digest);
    // The volume directory stays stable across atomic manifest replacement.
    let lock = File::open(base.join("data"))?;
    lock.lock()?;
    ensure!(!base.join("resize.json").try_exists()?, "resize pending");
    crate::state::member_audit::verify(&digest, limits, &cpus)?;
    let manifest = File::open(base.join("launch.json"))?;
    request.validate(&node, &verifier, crate::control::now())?;
    let path = base.join("permit.json");
    let fence = lease.fencing_token;
    if path.try_exists()? {
        let previous: serde_json::Value = serde_json::from_reader(File::open(&path)?)?;
        let last = previous["fence"].as_u64().context("missing fence")?;
        ensure!(
            fence > last
                || (fence == last
                    && lease.issued_at.0
                        >= previous["issued"].as_i64().context("missing issue time")?),
            "stale member lease"
        );
    }
    let permit = crate::access::RuntimeAccessSecret::generate()?;
    let tmp = base.join(format!(".permit-{}", uuid::Uuid::now_v7()));
    let target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    fchown(&target, None, Some(manifest.metadata()?.gid()))?;
    use std::os::unix::fs::PermissionsExt;
    target.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    // Bind the worker to the exact identity in Control's signed start command.
    let identity_hash = match &request.response.commands[request.index] {
        NodeCommand::Runtime(RuntimeLifecycleCommand::Start(start)) => {
            let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&start.identity)?);
            Some(format!("{:x}", Sha256::digest(bytes.as_slice())))
        }
        _ => None,
    };
    let data = serde_json::json!({
       "identityHash": identity_hash,
       "action": if create {"create"} else {"start"},
       "issued":lease.issued_at.0, "fence":fence,
       "expires":lease.expires_at.0.min(request.response.authentication.expires_at.0),
       "hash":format!("{:x}", Sha256::digest(permit.expose().as_bytes()))
    });
    serde_json::to_writer(&target, &data)?;
    target.sync_all()?;
    std::fs::rename(tmp, path)?;
    File::open(&base)?.sync_all()?;
    print!("{}", permit.expose());
    Ok(())
}

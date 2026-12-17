//! The Node can select a lifecycle operation, never a host command or path.
use crate::state::StoredRuntime;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Create,
    Start,
    Stop,
    Inspect,
    Remove,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    uid: u32,
    assignment: String,
    state: String,
    launch: Option<Launch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub workload: String,
    pub network: String,
    pub started: String,
}

pub async fn run(stored: &StoredRuntime, action: Action) -> Result<String> {
    dispatch(stored, action, None, None).await
}

pub async fn dispatch(
    stored: &StoredRuntime,
    action: Action,
    permit: Option<crate::access::RuntimeAccessSecret>,
    bootstrap: Option<&[u8]>,
) -> Result<String> {
    Ok(request(stored, action, permit, bootstrap).await?.state)
}

pub async fn launch(stored: &StoredRuntime) -> Result<Launch> {
    let reply = request(stored, Action::Inspect, None, None).await?;
    ensure!(reply.state == "running", "member is not running");
    reply
        .launch
        .ok_or_else(|| anyhow::anyhow!("missing launch identity"))
}

async fn request(
    stored: &StoredRuntime,
    action: Action,
    permit: Option<crate::access::RuntimeAccessSecret>,
    bootstrap: Option<&[u8]>,
) -> Result<Reply> {
    ensure!(
        matches!(action, Action::Start) == bootstrap.is_some(),
        "only start requires bootstrap"
    );
    let runtime = &stored.runtime;
    ensure!(
        runtime.node_id.0.starts_with("pool-")
            && runtime.node_id == runtime.lease.node_id
            && runtime.runtime_owner_key == runtime.lease.runtime_owner_key
            && runtime.runtime_id == runtime.lease.runtime_id,
        "wrong pool assignment"
    );
    if matches!(action, Action::Create | Action::Start) {
        crate::member_gate::require_authorization(&runtime.lease)?;
        ensure!(
            runtime.lease.expires_at.0 > crate::control::now().0,
            "expired assignment"
        );
    }
    let digest = format!(
        "{:x}",
        Sha256::digest(runtime.runtime_owner_key.0.as_bytes())
    );
    let assignment = format!(
        "{:x}",
        Sha256::digest(format!(
            "{digest}/{}/{}",
            runtime.runtime_id.0, runtime.spec.image.digest
        ))
    );
    #[derive(Serialize)]
    struct Message<'a> {
        assignment: &'a str,
        action: Action,
        permit: Option<&'a str>,
    }
    let data = zeroize::Zeroizing::new(serde_json::to_vec(&Message {
        assignment: &assignment,
        action,
        permit: permit.as_ref().map(|p| p.expose()),
    })?);
    let reply = tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let mut socket =
            tokio::net::UnixStream::connect(format!("/run/praxis-worker-{digest}.sock")).await?;
        ensure!(socket.peer_cred()?.uid() == 0, "untrusted member socket");
        socket.write_all(&data).await?;
        // Keep secrets out of command arguments and the lifecycle header.
        socket.write_all(b"\n").await?;
        if let Some(bytes) = bootstrap {
            socket.write_all(bytes).await?;
        }
        socket.shutdown().await?;
        let mut result = Vec::new();
        socket.take(1025).read_to_end(&mut result).await?;
        ensure!(
            !result.is_empty() && result.len() <= 1024,
            "member worker rejected {action:?}"
        );
        Ok::<Reply, anyhow::Error>(serde_json::from_slice(&result)?)
    })
    .await??;
    ensure!(
        reply.uid >= 1000
            && reply.uid != unsafe { libc::geteuid() }
            && reply.assignment == assignment,
        "unexpected worker identity"
    );
    Ok(reply)
}

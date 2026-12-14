use crate::state::StoredRuntime;
use anyhow::{Context, Result, bail, ensure};
use praxis_protocol::{
    RUNTIME_BOOTSTRAP_VERSION, RuntimeBootstrap, RuntimeIdentityBootstrap, RuntimePrincipalAccess,
    UnixMillis, WorkspaceActivity,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

enum ActivityEndpoint {
    Status,
    Quiesce,
    Resume,
}

impl ActivityEndpoint {
    fn suffix(&self) -> &'static str {
        match self {
            Self::Status => "",
            Self::Quiesce => "/quiesce",
            Self::Resume => "/resume",
        }
    }

    fn is_post(&self) -> bool {
        matches!(self, Self::Quiesce | Self::Resume)
    }
}

pub(super) struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub(super) async fn container_exists(container_name: &str) -> bool {
    Command::new("docker")
        .args(["container", "inspect", container_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

pub(super) async fn ensure_image_available(image: &str) -> Result<bool> {
    ensure_image_available_with(
        || image_exists(image),
        || async { docker(&["pull", image]).await.map(|_| ()) },
    )
    .await
}

pub(super) async fn ensure_image_available_with<Inspect, InspectFuture, Pull, PullFuture>(
    inspect: Inspect,
    pull: Pull,
) -> Result<bool>
where
    Inspect: FnOnce() -> InspectFuture,
    InspectFuture: std::future::Future<Output = Result<bool>>,
    Pull: FnOnce() -> PullFuture,
    PullFuture: std::future::Future<Output = Result<()>>,
{
    if inspect().await? {
        return Ok(false);
    }
    pull().await?;
    Ok(true)
}

async fn image_exists(image: &str) -> Result<bool> {
    Ok(Command::new("docker")
        .args(["image", "inspect", image])
        .output()
        .await?
        .status
        .success())
}

pub(super) async fn volume_exists(volume_name: &str) -> bool {
    Command::new("docker")
        .args(["volume", "inspect", volume_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

pub(super) async fn network_exists(network_name: &str) -> bool {
    Command::new("docker")
        .args(["network", "inspect", network_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

pub(super) async fn container_running(container_name: &str) -> bool {
    docker(&["inspect", "--format", "{{.State.Running}}", container_name])
        .await
        .is_ok_and(|running| running == "true")
}

pub(super) async fn runtime_activity(stored: &StoredRuntime) -> Result<WorkspaceActivity> {
    runtime_activity_request(stored, ActivityEndpoint::Status).await
}

pub(super) async fn quiesce_runtime(stored: &StoredRuntime) -> Result<WorkspaceActivity> {
    runtime_activity_request(stored, ActivityEndpoint::Quiesce).await
}

pub(super) async fn resume_runtime(stored: &StoredRuntime) -> Result<WorkspaceActivity> {
    runtime_activity_request(stored, ActivityEndpoint::Resume).await
}

pub(super) async fn runtime_principal_access(
    stored: &StoredRuntime,
) -> Result<RuntimePrincipalAccess> {
    let url = "http://127.0.0.1:3000/praxis/v1/principal";
    let activity_token = Zeroizing::new(crate::access::issue_activity(&stored.secret_key, now())?);
    let curl_config = Zeroizing::new(format!(
        "fail\nsilent\nshow-error\nmax-time = 5\nurl = \"{url}\"\nheader = \"X-Praxis-Activity-Token: {}\"\n",
        activity_token.as_str()
    ));
    let output = docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "curl",
            "--config",
            "-",
        ],
        curl_config.as_bytes(),
    )
    .await?;
    Ok(serde_json::from_str(&output)?)
}

async fn runtime_activity_request(
    stored: &StoredRuntime,
    endpoint: ActivityEndpoint,
) -> Result<WorkspaceActivity> {
    let url = format!(
        "http://127.0.0.1:3000/praxis/v1/activity{}",
        endpoint.suffix()
    );
    let activity_token = Zeroizing::new(crate::access::issue_activity(&stored.secret_key, now())?);
    let mut curl_config = Zeroizing::new(format!(
        "fail\nsilent\nshow-error\nmax-time = 5\nurl = \"{url}\"\nheader = \"X-Praxis-Activity-Token: {}\"\n",
        activity_token.as_str()
    ));
    if endpoint.is_post() {
        curl_config.push_str("request = \"POST\"\n");
    }
    let output = docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "curl",
            "--config",
            "-",
        ],
        curl_config.as_bytes(),
    )
    .await?;
    Ok(serde_json::from_str(&output)?)
}

pub(super) async fn digest_file(path: &Path) -> Result<(String, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut size = 0_u64;
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        size = size.saturating_add(read as u64);
    }
    Ok((format!("sha256:{:x}", digest.finalize()), size))
}

pub(super) async fn provision_runtime_bootstrap(
    stored: &StoredRuntime,
    identity: &RuntimeIdentityBootstrap,
) -> Result<()> {
    let mut contract = RuntimeBootstrap {
        version: RUNTIME_BOOTSTRAP_VERSION,
        access_secret: stored.secret_key.expose().to_owned(),
        runtime_id: stored.runtime.runtime_id.clone(),
        runtime_owner_key: stored.runtime.runtime_owner_key.clone(),
        identity: identity.clone(),
    };
    let encoded = serde_json::to_vec(&contract);
    contract.access_secret.zeroize();
    let bootstrap = Zeroizing::new(encoded?);
    docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "sh",
            "-c",
            "rm -f /tmp/praxis-runtime-bootstrap-consumed /tmp/praxis-runtime-bootstrap; umask 077; temporary=/tmp/praxis-runtime-bootstrap.tmp; cat > \"$temporary\"; mv \"$temporary\" /tmp/praxis-runtime-bootstrap",
        ],
        &bootstrap,
    )
    .await?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        if runtime_bootstrap_consumed(&stored.container_name).await {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    bail!("Runtime did not consume its one-time bootstrap")
}

pub(super) async fn runtime_bootstrap_consumed(container_name: &str) -> bool {
    docker(&[
        "exec",
        container_name,
        "test",
        "-f",
        "/tmp/praxis-runtime-bootstrap-consumed",
    ])
    .await
    .is_ok()
}

pub(super) async fn wait_runtime_ready(stored: &StoredRuntime) -> Result<()> {
    let mut last_error = None;
    for _ in 0..60 {
        match runtime_activity(stored).await {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Runtime did not become ready")))
}

pub(super) async fn docker(args: &[&str]) -> Result<String> {
    let output = Command::new("docker").args(args).output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("Docker command failed: {stderr}");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

pub(super) async fn docker_owned(args: &[String]) -> Result<String> {
    let output = Command::new("docker").args(args).output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("Docker command failed: {stderr}");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

pub(super) async fn docker_with_stdin(args: &[&str], input: &[u8]) -> Result<String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().context("Docker stdin is unavailable")?;
    stdin.write_all(input).await?;
    drop(stdin);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("docker {} failed: {stderr}", args.join(" "));
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

pub(super) fn current_docker_user() -> Result<String> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        ensure!(uid != 0, "Praxis Node must not run as root");
        Ok(format!("{uid}:{gid}"))
    }
    #[cfg(windows)]
    {
        Ok("10001:10001".to_string())
    }
}

pub(super) fn now() -> UnixMillis {
    UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    )
}

use crate::state::StoredRuntime;
use anyhow::{Context, Result, bail, ensure};
use praxis_protocol::{
    RUNTIME_BOOTSTRAP_VERSION, RuntimeBootstrap, RuntimeIdentityBootstrap, RuntimePrincipalAccess,
    UnixMillis, WorkspaceActivity,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn container_cli() -> &'static str {
    static ENGINE: OnceLock<String> = OnceLock::new();
    let engine = ENGINE.get_or_init(|| {
        std::env::var("PRAXIS_RUNTIME_ENGINE")
            .unwrap_or_else(|_| "docker".to_string())
            .trim()
            .to_ascii_lowercase()
    });
    if engine == "podman-crun" || engine == "podman" {
        "podman"
    } else {
        "docker"
    }
}

fn image_pull_lock(image: &str) -> Arc<AsyncMutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(image.to_string())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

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
    Command::new(container_cli())
        .args(["container", "inspect", container_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

pub(super) async fn ensure_image_available(image: &str) -> Result<bool> {
    ensure_image_available_locked(
        image,
        || image_exists(image),
        || async { docker(&["pull", image]).await.map(|_| ()) },
    )
    .await
}

pub(super) async fn ensure_image_available_locked<Inspect, InspectFuture, Pull, PullFuture>(
    image: &str,
    inspect: Inspect,
    pull: Pull,
) -> Result<bool>
where
    Inspect: FnOnce() -> InspectFuture,
    InspectFuture: std::future::Future<Output = Result<bool>>,
    Pull: FnOnce() -> PullFuture,
    PullFuture: std::future::Future<Output = Result<()>>,
{
    let lock = image_pull_lock(image);
    let _guard = lock.lock().await;
    ensure_image_available_with(inspect, pull).await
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
    Ok(Command::new(container_cli())
        .args(["image", "inspect", image])
        .output()
        .await?
        .status
        .success())
}

pub(super) async fn volume_exists(volume_name: &str) -> bool {
    Command::new(container_cli())
        .args(["volume", "inspect", volume_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

pub(super) async fn network_exists(network_name: &str) -> bool {
    Command::new(container_cli())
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

// Keep the short-lived activity credential inside Node. The monitoring
// collector must never receive a runtime secret or choose a Docker command.
pub(crate) async fn runtime_metrics(
    driver: &dyn super::RuntimeDriver,
    stored: &StoredRuntime,
) -> Result<String> {
    if stored.runtime.node_id.0.starts_with("pool-") {
        #[cfg(target_os = "linux")]
        {
            let endpoint = driver.control_endpoint(&stored.runtime.runtime_id).await?;
            let bytes = super::member_session::read_observation(
                format!("{endpoint}/metrics"),
                stored,
                262144,
            )
            .await?;
            return Ok(std::str::from_utf8(&bytes)?.to_owned());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = driver;
            anyhow::bail!("member metrics require Linux");
        }
    }
    let token = Zeroizing::new(crate::access::issue_activity(&stored.secret_key, now())?);
    let config = Zeroizing::new(format!(
        "fail\nsilent\nmax-time = 4\nmax-filesize = 262144\nurl = \"http://127.0.0.1:3000/metrics\"\nheader = \"X-Praxis-Activity-Token: {}\"\n",
        token.as_str()
    ));
    docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "curl",
            "--config",
            "-",
        ],
        config.as_bytes(),
    )
    .await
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
    let principal: RuntimePrincipalAccess = serde_json::from_str(&output)?;
    ensure!(
        principal.runtime_id == stored.runtime.runtime_id,
        "Runtime Principal is bound to another Runtime"
    );
    ensure!(
        principal.expires_at.0 > now().0,
        "Runtime Principal has expired"
    );
    Ok(principal)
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

pub(super) fn encode_runtime_bootstrap(
    stored: &StoredRuntime,
    identity: &RuntimeIdentityBootstrap,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut contract = RuntimeBootstrap {
        version: RUNTIME_BOOTSTRAP_VERSION,
        access_secret: stored.secret_key.expose().to_owned(),
        runtime_id: stored.runtime.runtime_id.clone(),
        runtime_owner_key: stored.runtime.runtime_owner_key.clone(),
        identity: identity.clone(),
    };
    let encoded = serde_json::to_vec(&contract);
    contract.access_secret.zeroize();
    contract.identity.bootstrap_secret.zeroize();
    let bootstrap = Zeroizing::new(encoded?);
    ensure!(bootstrap.len() <= 64 * 1024, "Runtime bootstrap too large");
    Ok(bootstrap)
}

pub(super) async fn provision_runtime_bootstrap(
    stored: &StoredRuntime,
    identity: &RuntimeIdentityBootstrap,
) -> Result<()> {
    let bootstrap = encode_runtime_bootstrap(stored, identity)?;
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
    let mut attempt = 0_u32;
    while tokio::time::Instant::now() < deadline {
        if runtime_bootstrap_consumed(&stored.container_name).await {
            return Ok(());
        }
        attempt = attempt.saturating_add(1);
        let delay_ms = if attempt <= 10 { 50 } else { 150 };
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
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
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut attempt = 0_u32;
    while tokio::time::Instant::now() < deadline {
        match runtime_activity(stored).await {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
        attempt = attempt.saturating_add(1);
        let delay_ms = if attempt <= 10 {
            50
        } else if attempt <= 20 {
            100
        } else {
            250
        };
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Runtime did not become ready")))
}

pub(super) async fn docker(args: &[&str]) -> Result<String> {
    let output = Command::new(container_cli()).args(args).output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("Container runtime command failed: {stderr}");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

pub(super) async fn docker_owned(args: &[String]) -> Result<String> {
    let mut cmd = Command::new(container_cli());
    if container_cli() == "podman"
        && matches!(args.first().map(String::as_str), Some("create" | "run"))
    {
        cmd.arg("--runtime=crun");
    }
    let output = cmd.args(args).output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("Container runtime command failed: {stderr}");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

pub(super) async fn docker_with_stdin(args: &[&str], input: &[u8]) -> Result<String> {
    let mut child = Command::new(container_cli())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[tokio::test]
    async fn concurrent_pulls_for_same_digest_deduplicate_to_one() {
        let image = format!(
            "registry.example/base@sha256:{}",
            uuid::Uuid::now_v7().simple()
        );
        let present = Arc::new(AtomicBool::new(false));
        let pulls = Arc::new(AtomicUsize::new(0));

        let run_one = |img: String, present: Arc<AtomicBool>, pulls: Arc<AtomicUsize>| async move {
            ensure_image_available_locked(
                &img,
                || {
                    let present = present.clone();
                    async move { Ok(present.load(Ordering::SeqCst)) }
                },
                || {
                    let present = present.clone();
                    let pulls = pulls.clone();
                    async move {
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        pulls.fetch_add(1, Ordering::SeqCst);
                        present.store(true, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )
            .await
            .unwrap()
        };

        let (a, b) = tokio::join!(
            run_one(image.clone(), present.clone(), pulls.clone()),
            run_one(image, present, pulls.clone())
        );
        assert_eq!(pulls.load(Ordering::SeqCst), 1);
        assert!(a ^ b, "exactly one caller should have pulled the image");
    }

    #[test]
    fn volume_cleanup_plan_is_read_only_isolated_and_allowlisted() {
        let preview = super::super::plans::RuntimeVolumeCleanupPlan::new(
            "vol-a",
            "registry.example/runtime@sha256:abc",
            true,
        )
        .arguments();
        assert!(preview.contains(&"--read-only".to_string()));
        assert!(preview.contains(&"--network".to_string()));
        assert!(preview.contains(&"none".to_string()));
        assert!(preview.contains(&"--cap-drop".to_string()));
        assert!(preview.contains(&"ALL".to_string()));
        assert!(preview.last().unwrap().contains("du -sk"));
        assert!(!preview.last().unwrap().contains("rm -rf"));

        let clean = super::super::plans::RuntimeVolumeCleanupPlan::new(
            "vol-a",
            "registry.example/runtime@sha256:abc",
            false,
        )
        .arguments();
        assert!(clean.last().unwrap().contains("rm -rf"));
        assert!(clean.last().unwrap().contains("[ ! -L \"$p\" ]"));
    }
}

//! Observe XFS project and active member cgroup limits from the host, even before a session is ready.
use super::{DockerRuntimeDriver, cli::now};
use crate::{
    cleanup::{FilesystemRole, probe_one_filesystem},
    member_worker::{Action, run},
    state::{StoredRuntime, VolumeSpace},
};
use anyhow::{Result, ensure};
use praxis_protocol::{RuntimeId, RuntimeStatus};
use sha2::{Digest, Sha256};
use std::{os::unix::fs::MetadataExt, path::Path};

fn sample(root: &Path, stored: &StoredRuntime) -> Result<VolumeSpace> {
    let owner = &stored.runtime.runtime_owner_key.0;
    let digest = format!("{:x}", Sha256::digest(owner.as_bytes()));
    let dir = root.join("members").join(digest).join("data");
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir()
            && meta.uid() == 0
            && meta.mode() & 0o7777 == 0o750
            && meta.dev() == root.metadata()?.dev()
            && dir.canonicalize()? == dir,
        "untrusted personal volume"
    );
    let fs = probe_one_filesystem(FilesystemRole::UserStorage, &dir)?;
    let limit = stored.runtime.spec.resources.volume_bytes;
    ensure!(
        !fs.read_only
            && fs.available
            && limit > 0
            && fs.bytes_total == limit
            && fs.inodes_total == limit / 4096
            && fs.inodes_total > 0
            && fs.bytes_available <= limit
            && fs.inodes_available <= fs.inodes_total,
        "personal quota drift"
    );
    Ok(VolumeSpace {
        bytes_total: limit,
        bytes_free: fs.bytes_available,
        inodes_total: fs.inodes_total,
        inodes_free: fs.inodes_available,
    })
}

impl DockerRuntimeDriver {
    pub async fn watch_member_volumes(self: std::sync::Arc<Self>) {
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(2));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if let Err(error) = self.check_member_volumes().await {
                tracing::error!(%error, "Member resource monitoring unavailable");
            }
        }
    }

    pub(super) fn member_lock(&self, id: &RuntimeId) -> &tokio::sync::Mutex<()> {
        &self.member_locks[Sha256::digest(id.0.as_bytes())[0] as usize % self.member_locks.len()]
    }

    async fn measure_member(&self, stored: &StoredRuntime, root: &Path) -> Result<i64> {
        let usage = sample(root, stored)?;
        let old = self
            .store
            .volume_pressure_level(&stored.volume_name, &stored.runtime.runtime_owner_key.0)
            .await?;
        if usage.level(old) == old {
            return Ok(old);
        }
        self.store.record_space(stored, usage).await
    }

    pub(super) async fn require_member_space(&self, stored: &StoredRuntime) -> Result<()> {
        let root = crate::data_mount::member_xfs()?;
        ensure!(
            self.measure_member(stored, &root).await? < 100,
            "personal volume space-locked"
        );
        Ok(())
    }

    pub async fn check_member_volumes(&self) -> Result<()> {
        ensure!(self.node_id.0.starts_with("pool-"), "member node required");
        let mount = tokio::task::spawn_blocking(crate::data_mount::member_xfs).await?;
        use futures_util::{StreamExt, stream};
        // A stuck Podman worker must not hold up checks for all other members.
        let root = mount.as_deref().ok();
        let mut checks = stream::iter(self.store.list_runtimes().await?)
            .map(|row| self.check_one_member(row.runtime.runtime_id, root))
            .buffer_unordered(8);
        let mut failed = mount.is_err();
        while let Some(result) = checks.next().await {
            if let Err(error) = result {
                failed = true;
                tracing::error!(%error, "Member resource check failed");
            }
        }
        ensure!(!failed, "one or more member resource checks failed");
        Ok(())
    }

    async fn check_one_member(&self, id: RuntimeId, root: Option<&Path>) -> Result<()> {
        // Queue behind lifecycle commands and other checks sharing this stripe.
        // Skipping a busy stripe could indefinitely starve the same member.
        let _guard = self.member_lock(&id).lock().await;
        let Some(mut stored) = self.store.runtime(&id).await? else {
            return Ok(());
        };
        if matches!(
            stored.runtime.status,
            RuntimeStatus::Deleting | RuntimeStatus::Creating
        ) {
            return Ok(());
        }
        let check = async {
            let root = root.ok_or_else(|| anyhow::anyhow!("shared storage unavailable"))?;
            let level = self.measure_member(&stored, root).await?;
            if level < 100 && stored.runtime.status != RuntimeStatus::Stopped {
                let cpus = self.store.cpu_set(&id).await?;
                let owner = stored.runtime.runtime_owner_key.0.clone();
                let resources = stored.runtime.spec.resources.clone();
                let root = root.to_owned();
                tokio::task::spawn_blocking(move || {
                    crate::state::member_audit::verify_active(&root, &owner, &resources, &cpus)
                })
                .await??;
            }
            Ok::<_, anyhow::Error>(level)
        }
        .await;
        if let Some(failed) = limit_sample(stored.runtime.status, &check) {
            // A failed alert write must never prevent the protective stop.
            if let Err(error) = self.store.record_limit_check(&stored, failed).await {
                tracing::error!(runtime_id=%id.0, %error, "Failed to persist member limit check");
            }
        }
        if matches!(check, Ok(0..=99)) {
            if stored.runtime.status == RuntimeStatus::Starting {
                self.promote_member(&mut stored).await;
                if stored.runtime.status == RuntimeStatus::Ready {
                    self.store.save_runtime(&stored).await?;
                }
            }
            return Ok(());
        }
        if stored.runtime.status != RuntimeStatus::Stopped {
            self.internal_proxies.remove(&stored.container_name).await;
            self.member_egress.revoke(&id.0);
            let state = run(&stored, Action::Stop).await?;
            ensure!(
                matches!(
                    state.as_str(),
                    "stopped" | "exited" | "configured" | "created"
                ),
                "member stop not confirmed"
            );
            stored.runtime.status = RuntimeStatus::Stopped;
            stored.endpoint = None;
            stored.runtime.updated_at = now();
            self.store.save_runtime(&stored).await?;
            match &check {
                Ok(_) => {
                    tracing::warn!(runtime_id=%id.0, "Stopped member due to exhausted storage")
                }
                Err(error) => {
                    tracing::error!(runtime_id=%id.0, %error, "Stopped member due to unverified resource limits")
                }
            }
        }
        check.map(|_| ())
    }
}

// A full volume already emits its own pressure event. Neither fullness nor
// a stopped runtime verifies the cgroup, so neither can clear a prior alert.
fn limit_sample(status: RuntimeStatus, check: &Result<i64>) -> Option<bool> {
    match (status, check) {
        (RuntimeStatus::Stopped, _) | (_, Ok(100)) => None,
        (_, Ok(0..=99)) => Some(false),
        _ => Some(true),
    }
}

#[test]
fn limit_events_distinguish_unverified_storage_from_full_volume() {
    use RuntimeStatus::{Ready, Starting, Stopped};
    let missing = Err(anyhow::anyhow!("shared storage unavailable"));
    assert_eq!(limit_sample(Ready, &missing), Some(true));
    assert_eq!(limit_sample(Starting, &missing), Some(true));
    assert_eq!(limit_sample(Ready, &Ok(100)), None);
    assert_eq!(limit_sample(Stopped, &Ok(0)), None);
    assert_eq!(limit_sample(Stopped, &missing), None);
    assert_eq!(limit_sample(Starting, &Ok(90)), Some(false));
}

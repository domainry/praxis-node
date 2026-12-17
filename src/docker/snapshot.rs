use super::DockerRuntimeDriver;
use super::cli::{TempFileGuard, container_running, digest_file, now};
use super::plans::RuntimeSnapshotArchivePlan;
use super::validation::safe_component;
use crate::monitoring::SloOperation;
use crate::state::{StoredRuntime, StoredSnapshot};
use anyhow::{Context, Result, ensure};
use praxis_protocol::{
    ArtifactUploadPurpose, CreateSnapshotCommand, DeleteSnapshotCommand, InspectSnapshotCommand,
    RuntimeStatus, Snapshot, SnapshotStatus,
};
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

impl DockerRuntimeDriver {
    pub(super) async fn create_snapshot(&self, command: CreateSnapshotCommand) -> Result<Snapshot> {
        self.validate_lease(&command.lease)?;
        ensure!(
            command.upload.purpose == ArtifactUploadPurpose::RuntimeSnapshot
                && command.upload.runtime_id == command.lease.runtime_id
                && command.upload.snapshot_id == command.snapshot_id
                && command.upload.node_id == self.node_id
                && command.upload.max_bytes > 0
                && command.upload.expires_at.0 > now().0,
            "Snapshot upload capability does not match the Runtime"
        );
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Stopped,
            "Runtime must be stopped before creating a snapshot"
        );
        ensure!(
            !container_running(&stored.container_name).await,
            "Runtime container is still running"
        );
        ensure!(
            stored.last_checkpoint.as_ref() == Some(&command.checkpoint),
            "Snapshot checkpoint does not match the Runtime safe checkpoint"
        );
        stored.runtime.lease = command.lease.clone();
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        let snapshot_id = safe_component(&command.snapshot_id.0)?;
        crate::secure_file::prepare_private_directory(
            &self.snapshot_dir,
            "Node snapshot directory",
        )?;
        let archive_path = self.snapshot_dir.join(format!("{snapshot_id}.tar"));
        let mut stored_snapshot = match self.store.snapshot(&command.snapshot_id).await? {
            Some(existing) => {
                ensure!(
                    existing.snapshot.runtime_owner_key == command.lease.runtime_owner_key
                        && existing.snapshot.runtime_id == command.lease.runtime_id
                        && existing.snapshot.source_node_id == self.node_id
                        && existing.snapshot.fencing_token == command.lease.fencing_token
                        && existing.snapshot.checkpoint == command.checkpoint,
                    "snapshot_id was already used for another snapshot"
                );
                ensure!(
                    existing.snapshot.status != SnapshotStatus::Deleted,
                    "snapshot_id refers to a deleted snapshot"
                );
                existing
            }
            None => StoredSnapshot {
                snapshot: Snapshot {
                    snapshot_id: command.snapshot_id,
                    runtime_owner_key: command.lease.runtime_owner_key,
                    runtime_id: command.lease.runtime_id,
                    source_node_id: self.node_id.clone(),
                    fencing_token: command.lease.fencing_token,
                    checkpoint: command.checkpoint,
                    status: SnapshotStatus::Creating,
                    artifact_upload_id: None,
                    content_digest: None,
                    size_bytes: None,
                    created_at: now(),
                },
                archive_path: archive_path.clone(),
            },
        };
        if stored_snapshot.snapshot.status == SnapshotStatus::Ready
            && tokio::fs::try_exists(&stored_snapshot.archive_path).await?
        {
            return Ok(stored_snapshot.snapshot);
        }
        stored_snapshot.archive_path = archive_path.clone();
        stored_snapshot.snapshot.status = SnapshotStatus::Creating;
        stored_snapshot.snapshot.artifact_upload_id = None;
        stored_snapshot.snapshot.content_digest = None;
        stored_snapshot.snapshot.size_bytes = None;
        self.store.save_snapshot(&stored_snapshot).await?;
        let upload = async {
            if !tokio::fs::try_exists(&archive_path).await? {
                self.write_snapshot_archive(&stored, &archive_path).await?;
            }
            let (content_digest, size_bytes) = digest_file(&archive_path).await?;
            ensure!(
                size_bytes > 0 && size_bytes <= command.upload.max_bytes,
                "Snapshot archive exceeds the upload capability"
            );
            let receipt = match self.artifact_uploader.as_ref() {
                Some(uploader) => {
                    uploader
                        .upload(command.upload, &archive_path, &content_digest, size_bytes)
                        .await
                }
                None => Err(anyhow::anyhow!("Artifact upload is unavailable")),
            };
            self.monitoring
                .record_operation(SloOperation::ArtifactUpload, receipt.is_ok());
            let receipt = receipt?;
            Ok::<_, anyhow::Error>((receipt, content_digest, size_bytes))
        }
        .await;
        let (receipt, content_digest, size_bytes) = match upload {
            Ok(value) => value,
            Err(error) => {
                stored_snapshot.snapshot.status = SnapshotStatus::Failed;
                stored_snapshot.snapshot.artifact_upload_id = None;
                stored_snapshot.snapshot.content_digest = None;
                stored_snapshot.snapshot.size_bytes = None;
                self.store.save_snapshot(&stored_snapshot).await?;
                return Err(error);
            }
        };
        stored_snapshot.snapshot.status = SnapshotStatus::Ready;
        stored_snapshot.snapshot.artifact_upload_id = Some(receipt.upload_id);
        stored_snapshot.snapshot.content_digest = Some(content_digest);
        stored_snapshot.snapshot.size_bytes = Some(size_bytes);
        self.store.save_snapshot(&stored_snapshot).await?;
        Ok(stored_snapshot.snapshot)
    }

    async fn write_snapshot_archive(&self, stored: &StoredRuntime, path: &Path) -> Result<()> {
        let temporary =
            TempFileGuard::new(path.with_extension(format!("tar.tmp-{}", uuid::Uuid::now_v7())));
        let mut destination = tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(temporary.path())
            .await?;
        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );
        let plan = RuntimeSnapshotArchivePlan::new(&stored.volume_name, &image);
        let cli = super::container_cli();
        let mut cmd = Command::new(cli);
        if cli == "podman" {
            cmd.arg("--runtime=crun");
        }
        let mut child = cmd
            .args(plan.arguments())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdout = child
            .stdout
            .take()
            .context("Docker stdout is unavailable")?;
        tokio::io::copy(&mut stdout, &mut destination).await?;
        destination.flush().await?;
        destination.sync_all().await?;
        drop(destination);
        let output = child.wait_with_output().await?;
        ensure!(
            output.status.success(),
            "Docker snapshot command failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        tokio::fs::rename(temporary.path(), path).await?;
        temporary.disarm();
        Ok(())
    }

    pub(super) async fn delete_snapshot(&self, command: DeleteSnapshotCommand) -> Result<Snapshot> {
        safe_component(&command.snapshot_id.0)?;
        let mut stored = self
            .store
            .snapshot(&command.snapshot_id)
            .await?
            .context("Snapshot does not exist")?;
        if tokio::fs::try_exists(&stored.archive_path).await? {
            tokio::fs::remove_file(&stored.archive_path).await?;
        }
        stored.snapshot.status = SnapshotStatus::Deleted;
        self.store.save_snapshot(&stored).await?;
        Ok(stored.snapshot)
    }

    pub(super) async fn inspect_snapshot(
        &self,
        command: InspectSnapshotCommand,
    ) -> Result<Snapshot> {
        let mut stored = self
            .store
            .snapshot(&command.snapshot_id)
            .await?
            .context("Snapshot does not exist")?;
        if stored.snapshot.status == SnapshotStatus::Ready
            && !tokio::fs::try_exists(&stored.archive_path).await?
        {
            stored.snapshot.status = SnapshotStatus::Failed;
            self.store.save_snapshot(&stored).await?;
        }
        Ok(stored.snapshot)
    }
}

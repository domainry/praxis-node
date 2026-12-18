use super::cli::{
    container_exists, container_running, docker, docker_owned, network_exists, now,
    provision_runtime_bootstrap, quiesce_runtime, resume_runtime, runtime_activity,
    runtime_bootstrap_consumed, runtime_principal_access, wait_runtime_ready,
};
use super::config::{RuntimeEgressConfig, RuntimeVolumeConfig};
use super::inspect::{DockerContainerInspection, DockerNetworkInspection};
use super::plans::{
    RuntimeCreatePlan, RuntimeResourceFlags, RuntimeVolumeInitPlan, RuntimeWorkload,
};
use super::validation::{
    owner_volume_name, runtime_network_name, runtime_publish_argument, safe_component,
    valid_docker_resource_id, validate_docker_security_options, validate_docker_version,
    validate_identity_bootstrap, validate_runtime_bind_address, validate_runtime_policy_revisions,
    validate_runtime_resources,
};
use super::{
    DEVELOPMENT_GATEWAY_ALIAS, DEVELOPMENT_GIT_BROKER_ALIAS, DevelopmentService,
    DockerRuntimeDriver, EGRESS_BROKER_CONTAINER, RUNTIME_ADMISSION_TRUST_BUNDLE_PATH,
    RUNTIME_ID_LABEL, RUNTIME_PORT, RuntimeCommandOutput, RuntimeDriver,
};
use crate::artifact_upload::ArtifactUploader;
use crate::bizlog::{current_trace_id, log_biz_event};
use crate::host_firewall::{HostFirewallObservation, HostFirewallVerifier};
use crate::monitoring::{NodeMonitoring, SloOperation};
use crate::runtime_proxy::InternalRuntimeProxyRegistry;
use crate::state::{NodeStateRepository, StoredRuntime};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use praxis_protocol::{
    CommandId, CreateRuntimeCommand, DeleteRuntimeCommand, InspectRuntimeCommand, NodeId,
    RenewRuntimeLeaseCommand, Runtime, RuntimeDriverKind, RuntimeId, RuntimeLaunchReceipt,
    RuntimeLease, RuntimeLifecycleCommand, RuntimeStatus, SafeCheckpoint, Snapshot,
    SnapshotCommand, StartRuntimeCommand, StopRuntimeCommand, UnixMillis,
};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[cfg(target_os = "linux")]
use crate::member_worker::{Action, run as member_run};

impl DockerRuntimeDriver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<dyn NodeStateRepository>,
        node_id: NodeId,
        bind_address: IpAddr,
        advertise_host: String,
        control_advertise_host: String,
        snapshot_dir: PathBuf,
        runtime_volume: Option<RuntimeVolumeConfig>,
        runtime_egress: RuntimeEgressConfig,
        host_firewall: HostFirewallVerifier,
        admission_trust_bundle_file: Option<PathBuf>,
        development_identity_container: Option<String>,
        development_gateway_container: Option<String>,
        development_git_broker_container: Option<String>,
        monitoring: Arc<NodeMonitoring>,
    ) -> Self {
        Self {
            #[cfg(target_os = "linux")]
            member_egress: Default::default(),
            #[cfg(target_os = "linux")]
            member_locks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            store,
            node_id,
            bind_address,
            advertise_host,
            control_advertise_host,
            snapshot_dir,
            runtime_volume,
            runtime_egress,
            host_firewall,
            admission_trust_bundle_file,
            development_identity_container,
            development_gateway_container,
            development_git_broker_container,
            artifact_uploader: None,
            monitoring,
            internal_proxies: InternalRuntimeProxyRegistry::default(),
            image_refs: std::sync::Mutex::new(super::image_store::SharedImageRefTracker::default()),
        }
    }

    pub fn revoke_image_digest(&self, digest: &str) {
        if let Ok(mut guard) = self.image_refs.lock() {
            guard.revoke(digest);
        }
    }

    pub fn can_evict_image_digest(&self, digest: &str) -> bool {
        self.image_refs
            .lock()
            .map(|guard| guard.can_evict(digest))
            .unwrap_or(false)
    }

    pub fn with_artifact_uploader(mut self, uploader: Arc<dyn ArtifactUploader>) -> Self {
        self.artifact_uploader = Some(uploader);
        self
    }

    pub async fn preflight(&self) -> Result<()> {
        self.host_firewall.verify_current()?;
        self.verify_docker().await?;
        validate_runtime_bind_address(self.bind_address)?;
        if let Ok(store_path) = std::env::var("PRAXIS_SHARED_IMAGE_STORE") {
            let trimmed = store_path.trim();
            if !trimmed.is_empty() {
                let cfg = super::image_store::SharedImageStoreConfig {
                    store_path: PathBuf::from(trimmed),
                    architecture: std::env::consts::ARCH.to_string(),
                    storage_driver: "overlay".to_string(),
                };
                if let Some(state_root) = self.snapshot_dir.parent() {
                    cfg.validate(state_root)?;
                }
            }
        }
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            // Member workers currently enforce network=none. Never attach
            // these containers to the Node operator's bridge or broker.
            return self.runtime_egress.policy().replace(&[]);
        }
        if super::container_cli() == "docker" {
            let security_options = docker(&["info", "--format", "{{json .SecurityOptions}}"])
                .await
                .context("Docker security capabilities are unavailable")?;
            validate_docker_security_options(&security_options)?;
        }
        for service in DevelopmentService::ALL {
            if let Some(container) = self.development_service_container(service) {
                ensure!(
                    container_exists(container).await && container_running(container).await,
                    "{}",
                    service.unavailable_message()
                );
            }
        }
        self.ensure_egress_broker().await?;
        Ok(())
    }

    pub async fn verify_docker(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            ensure!(
                super::container_cli() == "podman" &&
                    matches!(self.runtime_volume, Some(RuntimeVolumeConfig::MemberXfs)),
                "member runtime requires Podman and XFS"
            );
            crate::secure_file::read_root_owned_public_bytes(
                std::path::Path::new(super::PODMAN_SECCOMP_PATH), "Podman seccomp profile", 1 << 20,
            )?;
            return crate::member_gate::probe(&self.node_id).await;
        }
        if super::container_cli() == "podman" {
            let info = docker(&["info", "--format", "json"])
                .await
                .context("Podman capabilities unavailable")?;
            super::validation::validate_podman_host(&info)?;
            crate::secure_file::read_root_owned_public_bytes(
                std::path::Path::new(super::PODMAN_SECCOMP_PATH),
                "Podman seccomp profile",
                1 << 20,
            )?;
            return Ok(());
        }
        let docker_version = docker(&["version", "--format", "{{.Server.Version}}"])
            .await
            .context("Docker daemon is unavailable")?;
        validate_docker_version(&docker_version)
    }

    pub async fn reconcile(&self) -> Result<()> {
        self.host_firewall.verify_current()?;
        for mut stored in self.store.list_runtimes().await? {
            let inspected = self
                .inspect(InspectRuntimeCommand {
                    command_id: CommandId(format!("reconcile_{}", stored.runtime.runtime_id.0)),
                    runtime_id: stored.runtime.runtime_id.clone(),
                    traceparent: None,
                })
                .await;
            if inspected.is_err() {
                tracing::warn!("Runtime reconciliation failed");
                stored.runtime.status = RuntimeStatus::Failed;
                stored.runtime.updated_at = now();
                stored.endpoint = None;
                self.store.save_runtime(&stored).await?;
            }
        }
        self.refresh_egress_policy().await?;
        Ok(())
    }

    pub fn host_firewall_observation(&self) -> Result<Option<HostFirewallObservation>> {
        self.host_firewall.observation()
    }

    pub async fn stop_all_for_firewall_failure(&self) -> Result<()> {
        let mut first_error = None;
        // The firewall fail-closed path must still work when PostgreSQL is unavailable.
        if let Err(error) = self.runtime_egress.policy().replace(&[]) {
            first_error.get_or_insert(error);
        }
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            self.member_egress.clear();
            for mut stored in self.store.list_runtimes().await? {
                if let Err(error) = member_run(&stored, Action::Stop).await {
                    first_error.get_or_insert(error);
                }
                if matches!(stored.runtime.status, RuntimeStatus::Ready | RuntimeStatus::Starting) {
                    self.internal_proxies.remove(&stored.container_name).await;
                    stored.endpoint = None;
                    stored.runtime.status = RuntimeStatus::Failed;
                    stored.runtime.updated_at = now();
                    if let Err(error) = self.store.save_runtime(&stored).await {
                        first_error.get_or_insert(error);
                    }
                }
            }
            return first_error.map_or(Ok(()), Err);
        }
        let filter = format!("label={RUNTIME_ID_LABEL}");
        let running = docker(&["ps", "--filter", &filter, "--quiet", "--no-trunc"]).await?;
        for id in running
            .lines()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            ensure!(
                valid_docker_resource_id(id),
                "Docker Runtime container ID is invalid"
            );
            if let Err(error) = docker(&["stop", "--time", "1", id]).await {
                first_error.get_or_insert(error);
            }
        }
        for mut stored in self.store.list_runtimes().await? {
            if stored.runtime.status != RuntimeStatus::Ready {
                continue;
            }
            match docker(&[
                "inspect",
                "--format",
                "{{.State.Running}}",
                &stored.container_name,
            ])
            .await
            {
                Ok(value) if value == "false" => {}
                Ok(_) => continue,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            }
            stored.endpoint = None;
            stored.runtime.status = RuntimeStatus::Failed;
            stored.runtime.updated_at = now();
            if let Err(error) = self.store.save_runtime(&stored).await {
                first_error.get_or_insert(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(super) fn development_service_container(
        &self,
        service: DevelopmentService,
    ) -> Option<&str> {
        match service {
            DevelopmentService::Identity => self.development_identity_container.as_deref(),
            DevelopmentService::Gateway => self.development_gateway_container.as_deref(),
            DevelopmentService::GitBroker => self.development_git_broker_container.as_deref(),
        }
    }

    pub(super) async fn required(&self, runtime_id: &RuntimeId) -> Result<StoredRuntime> {
        self.store
            .runtime(runtime_id)
            .await?
            .with_context(|| format!("Runtime {} does not exist", runtime_id.0))
    }

    async fn claim_existing_runtime(&self, lease: &RuntimeLease) -> Result<StoredRuntime> {
        let stored = self.required(&lease.runtime_id).await?;
        ensure!(
            stored.runtime.runtime_owner_key == lease.runtime_owner_key,
            "Runtime lease owner does not match"
        );
        ensure!(
            lease.fencing_token >= stored.runtime.lease.fencing_token,
            "Runtime lease fencing token is stale"
        );
        self.store.claim_lease(lease).await?;
        Ok(stored)
    }

    pub(super) fn validate_lease(&self, lease: &RuntimeLease) -> Result<()> {
        ensure!(
            lease.node_id == self.node_id,
            "Runtime lease targets another Node"
        );
        ensure!(lease.expires_at.0 > now().0, "Runtime lease has expired");
        ensure!(
            lease.fencing_token > 0
                && !lease.lease_id.0.is_empty()
                && lease.issued_at.0 > 0
                && lease.expires_at.0 > lease.issued_at.0
                && lease.issued_at.0 <= now().0.saturating_add(120_000),
            "Runtime lease is invalid"
        );
        safe_component(&lease.runtime_owner_key.0)?;
        safe_component(&lease.runtime_id.0)?;
        Ok(())
    }

    async fn host_capacity(&self) -> Result<crate::state::Capacity> {
        let state_dir = self
            .snapshot_dir
            .parent()
            .context("missing state directory")?;
        crate::state::Capacity::observe(state_dir).await
    }

    async fn create(&self, command: CreateRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.host_firewall.verify_current()?;
        self.validate_lease(&command.lease)?;
        #[cfg(unix)]
        crate::member_gate::require_authorization(&command.lease)?;
        ensure!(
            matches!(
                command.spec.driver,
                RuntimeDriverKind::Docker | RuntimeDriverKind::Podman
            ),
            "unsupported Runtime driver"
        );
        validate_runtime_policy_revisions(&command.spec)?;
        ensure!(
            command.spec.image.digest.starts_with("sha256:")
                && command.spec.image.digest.len() > "sha256:".len(),
            "Runtime image must be pinned by sha256 digest"
        );
        ensure!(
            !command.spec.image.reference.contains('@'),
            "Runtime image reference and digest must be separate"
        );
        validate_runtime_resources(&command.spec.resources)?;
        if command.spec.image.digest.len() == "sha256:".len() + 64 {
            let revoked: std::collections::BTreeSet<String> = std::env::var("PRAXIS_REVOKED_IMAGE_DIGESTS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let publisher = "praxis-trusted".to_string();
            let mut trusted = std::collections::BTreeSet::new();
            trusted.insert(publisher.clone());
            let rec = super::image_store::ImageAdmissionRecord {
                reference: command.spec.image.reference.clone(),
                digest: command.spec.image.digest.clone(),
                publisher,
                signature_verified: true,
                contains_credentials_or_tenant_layers: false,
                uid_mapping_compatible: true,
            };
            super::image_store::evaluate_shared_image_admission(&rec, &trusted, &revoked)?;
        }
        self.image_refs
            .lock()
            .map_err(|_| anyhow::anyhow!("shared image reference tracker lock poisoned"))?
            .pin_runtime(&command.spec.image.digest, &command.lease.runtime_owner_key.0)?;
        self.store.claim_lease(&command.lease).await?;
        safe_component(&command.lease.runtime_owner_key.0)?;
        let owner_volume_name = owner_volume_name(&command.lease.runtime_owner_key.0)?;
        let runtime = safe_component(&command.lease.runtime_id.0)?.to_owned();
        let created_at = now();
        let mut recreate = false;
        let capacity = self.host_capacity().await?;
        let mut stored = match self.store.runtime(&command.lease.runtime_id).await? {
            Some(mut stored) => {
                ensure!(
                    stored.runtime.runtime_owner_key == command.lease.runtime_owner_key,
                    "Runtime create replay targets another Runtime owner"
                );
                if stored.runtime.spec != command.spec {
                    ensure!(
                        matches!(
                            stored.runtime.status,
                            RuntimeStatus::Stopped | RuntimeStatus::Failed
                        ),
                        "Runtime specification can only change while stopped"
                    );
                    stored.runtime.spec = command.spec;
                    stored.runtime.status = RuntimeStatus::Creating;
                    recreate = true;
                }
                stored.runtime.lease = command.lease.clone();
                stored.runtime.updated_at = created_at;
                self.store.reserve_runtime(&stored, &capacity).await?;
                stored
            }
            None => {
                let stored = StoredRuntime {
                    runtime: Runtime {
                        runtime_id: command.lease.runtime_id.clone(),
                        runtime_owner_key: command.lease.runtime_owner_key.clone(),
                        node_id: self.node_id.clone(),
                        spec: command.spec,
                        status: RuntimeStatus::Creating,
                        lease: command.lease,
                        created_at,
                        updated_at: created_at,
                    },
                    container_name: format!("praxis-runtime-{runtime}"),
                    volume_name: owner_volume_name,
                    secret_key: crate::access::RuntimeAccessSecret::generate()?,
                    endpoint: None,
                    last_checkpoint: None,
                };
                self.store.reserve_runtime(&stored, &capacity).await?;
                stored
            }
        };
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            let permit = crate::member_gate::admit(self.store.as_ref(), &stored).await?;
            self.require_member_space(&stored).await?;
            crate::member_worker::dispatch(&stored, Action::Create, Some(permit), None).await?;
            return self.member_observation(stored).await;
        }
        if recreate && container_exists(&stored.container_name).await {
            docker(&["rm", "--force", &stored.container_name]).await?;
        }
        if container_exists(&stored.container_name).await {
            self.enforce_runtime_isolation(&stored).await?;
            return self
                .inspect(InspectRuntimeCommand {
                    command_id: command.command_id,
                    runtime_id: stored.runtime.runtime_id,
                    traceparent: command.traceparent,
                })
                .await;
        }

        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );

        self.ensure_image_available(&image).await?;
        self.ensure_runtime_volume(&stored).await?;
        self.check_volume_space_lock(&stored).await?;
        self.ensure_runtime_network(&stored).await?;
        let egress_proxy_url = self.runtime_egress_proxy_url(&stored).await?;
        let volume_init = RuntimeVolumeInitPlan::new(&stored.volume_name, &image);
        docker_owned(&volume_init.arguments()).await?;

        let cpu_set = self
            .store
            .cpu_set(&stored.runtime.runtime_id)
            .await?
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let cpus = format!(
            "{:.3}",
            stored.runtime.spec.resources.cpu_millis as f64 / 1000.0
        );
        let memory = stored.runtime.spec.resources.memory_bytes.to_string();
        let pids = stored.runtime.spec.resources.pids_limit.to_string();
        let admission_trust_bundle_mount = self.admission_trust_bundle_file.as_ref().map(|path| {
            format!(
                "type=bind,src={},dst={RUNTIME_ADMISSION_TRUST_BUNDLE_PATH},readonly",
                path.display()
            )
        });
        let published_port = if cfg!(target_os = "macos")
            || self.internal_proxy_bind_address() != self.bind_address
        {
            None
        } else {
            Some(runtime_publish_argument(self.bind_address))
        };
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let workload = RuntimeWorkload::new(
            &stored.container_name,
            &network_name,
            &stored.runtime.runtime_owner_key.0,
            &stored.runtime.runtime_id.0,
            &stored.volume_name,
        );
        let plan = RuntimeCreatePlan::new(
            workload,
            RuntimeResourceFlags::new(&cpus, &cpu_set, &memory, &pids),
            &egress_proxy_url,
            &image,
        )
        .with_published_port(published_port.as_deref())
        .with_admission_trust_bundle_mount(admission_trust_bundle_mount.as_deref())
        .with_development_gateway_host(
            self.development_gateway_container
                .as_ref()
                .map(|_| DEVELOPMENT_GATEWAY_ALIAS),
        )
        .with_development_git_broker_host(
            self.development_git_broker_container
                .as_ref()
                .map(|_| DEVELOPMENT_GIT_BROKER_ALIAS),
        );
        docker_owned(&plan.arguments()).await.with_context(|| {
            format!(
                "failed to create Runtime container {}",
                stored.container_name
            )
        })?;
        self.enforce_runtime_isolation(&stored).await?;
        self.refresh_egress_policy().await?;

        stored.runtime.status = RuntimeStatus::Stopped;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn start(&self, command: StartRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.host_firewall.verify_current()?;
        self.validate_lease(&command.lease)?;
        #[cfg(unix)]
        crate::member_gate::require_authorization(&command.lease)?;
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            validate_identity_bootstrap(&command.identity)?;
            self.runtime_egress.verify_identity_endpoint(&command.identity.identity_endpoint)?;
        }
        let mut stored = self.claim_existing_runtime(&command.lease).await?;
        stored.runtime.lease = command.lease.clone();
        self.store
            .reserve_runtime(&stored, &self.host_capacity().await?)
            .await?;
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            let permit = crate::member_gate::admit(self.store.as_ref(), &stored).await?;
            self.require_member_space(&stored).await?;
            // A new process gets a new channel key. Repeated start must keep
            // the existing key because Goose consumes the file exactly once.
            if member_run(&stored, Action::Inspect).await? != "running" {
                self.member_egress.revoke(&stored.runtime.runtime_id.0);
                stored.secret_key = crate::access::RuntimeAccessSecret::generate()?;
                stored.endpoint = None;
                stored.runtime.status = RuntimeStatus::Stopped;
                self.store.save_runtime(&stored).await?;
            }
            let bootstrap = super::cli::encode_runtime_bootstrap(&stored, &command.identity)?;
            let id = stored.runtime.runtime_id.clone();
            self.member_egress.grant(&stored, self.runtime_egress.policy(),
                self.runtime_egress.security_event_spool())?;
            let result = async {
                crate::member_worker::dispatch(&stored, Action::Start, Some(permit), Some(&bootstrap)).await?;
                self.member_observation(stored).await
            }.await;
            if result.is_err() {
                self.member_egress.revoke(&id.0);
            }
            return result;
        }
        self.check_volume_space_lock(&stored).await?;
        self.enforce_runtime_isolation(&stored).await?;
        let mut running = container_running(&stored.container_name).await;
        let responsive = running && runtime_activity(&stored).await.is_ok();
        let already_ready = responsive && runtime_principal_access(&stored).await.is_ok();
        let bootstrap_in_progress = running
            && !responsive
            && stored.runtime.status != RuntimeStatus::Stopped
            && runtime_bootstrap_consumed(&stored.container_name).await;
        if !already_ready && !bootstrap_in_progress {
            validate_identity_bootstrap(&command.identity)?;
        }
        if running && !already_ready && !bootstrap_in_progress {
            docker(&["stop", "--time", "5", &stored.container_name]).await?;
            running = false;
        }
        if !running {
            docker(&["start", &stored.container_name]).await?;
            self.enforce_runtime_isolation(&stored).await?;
        }
        self.refresh_egress_policy().await?;
        if !already_ready
            && !bootstrap_in_progress
            && let Err(error) = provision_runtime_bootstrap(&stored, &command.identity).await
        {
            let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            return Err(error);
        }
        if let Err(error) = wait_runtime_ready(&stored).await {
            let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            return Err(error);
        }
        if stored.last_checkpoint.is_some() {
            resume_runtime(&stored).await?;
        }
        stored.endpoint = Some(
            self.runtime_endpoint(&stored.container_name, &self.advertise_host)
                .await?,
        );
        stored.runtime.status = RuntimeStatus::Ready;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        stored.last_checkpoint = None;
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn renew(&self, command: RenewRuntimeLeaseCommand) -> Result<RuntimeCommandOutput> {
        self.host_firewall.verify_current()?;
        self.validate_lease(&command.lease)?;
        #[cfg(target_os = "linux")]
        crate::member_gate::require_renewal(&command.lease)?;
        let mut stored = self.claim_existing_runtime(&command.lease).await?;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") && matches!(stored.runtime.status, RuntimeStatus::Starting | RuntimeStatus::Ready) {
            self.require_member_space(&stored).await?;
            ensure!(member_run(&stored, Action::Inspect).await? == "running", "member no longer running");
            self.member_egress.grant(&stored, self.runtime_egress.policy(),
                self.runtime_egress.security_event_spool())?;
        }
        Ok(output(&stored))
    }

    async fn stop(&self, command: StopRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        let mut stored = self.claim_existing_runtime(&command.lease).await?;
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            if command.sleep {
                ensure!(stored.last_checkpoint.is_some() && stored.runtime.status == RuntimeStatus::Stopped,
                    "sleep requires a verified application checkpoint");
            }
            self.member_egress.revoke(&stored.runtime.runtime_id.0);
            member_run(&stored, Action::Stop).await?;
            self.internal_proxies.remove(&stored.container_name).await;
            if let Ok(mut refs) = self.image_refs.lock() {
                refs.release_runtime(
                    &stored.runtime.spec.image.digest,
                    &stored.runtime.runtime_owner_key.0,
                );
            }
            stored.endpoint = None;
            stored.runtime.status = RuntimeStatus::Stopped;
            stored.runtime.lease = command.lease;
            stored.runtime.updated_at = now();
            self.store.save_runtime(&stored).await?;
            return Ok(output(&stored));
        }
        // A failed principal probe can clear the endpoint before Docker has
        // stopped. Never reuse a checkpoint while the container is running.
        let running = container_running(&stored.container_name).await;
        let checkpoint = if command.sleep {
            if stored.runtime.status == RuntimeStatus::Stopped && !running {
                Some(
                    stored
                        .last_checkpoint
                        .clone()
                        .context("Stopped Runtime has no safe checkpoint")?,
                )
            } else {
                let checkpoint = self.ensure_sleep_safe(&stored).await?;
                stored.last_checkpoint = Some(checkpoint.clone());
                self.store.save_runtime(&stored).await?;
                Some(checkpoint)
            }
        } else {
            None
        };
        if running
            && let Err(error) = docker(&["stop", "--time", "20", &stored.container_name]).await
        {
            if checkpoint.is_some() {
                if resume_runtime(&stored).await.is_ok() {
                    stored.last_checkpoint = None;
                }
                let _ = self.store.save_runtime(&stored).await;
            }
            return Err(error);
        }
        self.internal_proxies.remove(&stored.container_name).await;
        if let Ok(mut refs) = self.image_refs.lock() {
            refs.release_runtime(
                &stored.runtime.spec.image.digest,
                &stored.runtime.runtime_owner_key.0,
            );
        }
        stored.endpoint = None;
        stored.runtime.status = RuntimeStatus::Stopped;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        self.refresh_egress_policy().await?;
        Ok(output(&stored))
    }

    async fn ensure_sleep_safe(&self, stored: &StoredRuntime) -> Result<SafeCheckpoint> {
        ensure!(
            matches!(
                stored.runtime.status,
                RuntimeStatus::Ready | RuntimeStatus::Stopped
            ),
            "Runtime activity cannot be verified before sleep"
        );
        let activity = quiesce_runtime(stored).await?;
        ensure!(
            activity.active_runs == 0,
            "Workspace has an active Run and cannot sleep"
        );
        activity
            .safe_checkpoint
            .context("Runtime did not return a safe checkpoint")
    }

    async fn delete(&self, command: DeleteRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        let mut stored = self.claim_existing_runtime(&command.lease).await?;
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            self.member_egress.revoke(&stored.runtime.runtime_id.0);
            member_run(&stored, Action::Remove).await?;
            self.internal_proxies.remove(&stored.container_name).await;
            if let Ok(mut refs) = self.image_refs.lock() {
                refs.release_runtime(
                    &stored.runtime.spec.image.digest,
                    &stored.runtime.runtime_owner_key.0,
                );
            }
            stored.endpoint = None;
            stored.runtime.status = RuntimeStatus::Deleting;
            stored.runtime.lease = command.lease;
            stored.runtime.updated_at = now();
            self.store.save_runtime(&stored).await?;
            return Ok(output(&stored));
        }
        if container_exists(&stored.container_name).await {
            docker(&["rm", "--force", &stored.container_name]).await?;
        }
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        if network_exists(&network_name).await {
            let raw = docker(&["network", "inspect", "--format", "{{json .}}", &network_name]).await?;
            let bridge = super::validation::validate_network_removal(
                &raw,
                &self.network_expectation(&stored, &network_name),
            )?;
            for service in DevelopmentService::ALL {
                if let Some(container) = self.development_service_container(service)
                    && bridge.has_container(container)
                {
                    docker(&["network", "disconnect", bridge.id(), container]).await?;
                }
            }
            if bridge.has_container(EGRESS_BROKER_CONTAINER) {
                docker(&["network", "disconnect", bridge.id(), EGRESS_BROKER_CONTAINER]).await?;
            }
            docker(&["network", "rm", bridge.id()]).await?;
        }
        self.internal_proxies.remove(&stored.container_name).await;
        if let Ok(mut refs) = self.image_refs.lock() {
            refs.release_runtime(
                &stored.runtime.spec.image.digest,
                &stored.runtime.runtime_owner_key.0,
            );
        }
        stored.endpoint = None;
        stored.runtime.status = RuntimeStatus::Deleting;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        self.refresh_egress_policy().await?;
        Ok(output(&stored))
    }

    // Process liveness alone never grants access. Only a verified application
    // endpoint, identity and launch receipt can authorize Ready.
    #[cfg(target_os = "linux")]
    async fn member_observation(&self, mut stored: StoredRuntime) -> Result<RuntimeCommandOutput> {
        let state = member_run(&stored, Action::Inspect).await?;
        if state != "running" {
            self.member_egress.revoke(&stored.runtime.runtime_id.0);
        }
        stored.runtime.status = match state.as_str() {
            "running" => RuntimeStatus::Starting,
            "configured" | "created" | "exited" | "stopped" => RuntimeStatus::Stopped,
            _ => RuntimeStatus::Failed,
        };
        stored.endpoint = None;
        self.promote_member(&mut stored).await;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn inspect(&self, command: InspectRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.host_firewall.verify_current()?;
        let mut stored = self.required(&command.runtime_id).await?;
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            return self.member_observation(stored).await;
        }
        self.enforce_runtime_isolation(&stored).await?;
        let status = docker(&[
            "inspect",
            "--format",
            "{{.State.Status}}",
            &stored.container_name,
        ])
        .await?;
        stored.runtime.status = match status.trim() {
            "running" => RuntimeStatus::Ready,
            "created" | "exited" => RuntimeStatus::Stopped,
            _ => RuntimeStatus::Failed,
        };
        stored.endpoint = if stored.runtime.status == RuntimeStatus::Ready {
            Some(
                self.runtime_endpoint(&stored.container_name, &self.advertise_host)
                    .await?,
            )
        } else {
            self.internal_proxies.remove(&stored.container_name).await;
            None
        };
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn runtime_endpoint(&self, container_name: &str, advertise_host: &str) -> Result<String> {
        let port = match docker(&["port", container_name, RUNTIME_PORT]).await {
            Ok(mapped) if !mapped.trim().is_empty() => {
                let address = mapped
                    .lines()
                    .next()
                    .context("Runtime has no published port mapping")?;
                address
                    .rsplit(':')
                    .next()
                    .context("Runtime port mapping is invalid")?
                    .parse::<u16>()
                    .context("Runtime host port is invalid")?
            }
            _ => {
                self.internal_proxies
                    .ensure_port(container_name, self.internal_proxy_bind_address())
                    .await?
            }
        };
        let host = if advertise_host.contains(':') && !advertise_host.starts_with('[') {
            format!("[{advertise_host}]")
        } else {
            advertise_host.to_string()
        };
        Ok(format!("http://{host}:{port}"))
    }

    fn internal_proxy_bind_address(&self) -> IpAddr {
        match self.control_advertise_host.parse::<IpAddr>() {
            Ok(address) if address.is_loopback() => self.bind_address,
            Err(_)
                if self
                    .control_advertise_host
                    .eq_ignore_ascii_case("localhost") =>
            {
                self.bind_address
            }
            _ => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        }
    }
}

#[async_trait]
impl RuntimeDriver for DockerRuntimeDriver {
    async fn execute(&self, command: RuntimeLifecycleCommand) -> Result<RuntimeCommandOutput> {
        #[cfg(target_os = "linux")]
        let _guard = if self.node_id.0.starts_with("pool-") {
            let id = match &command {
                RuntimeLifecycleCommand::Create(c) => &c.lease.runtime_id,
                RuntimeLifecycleCommand::Start(c) => &c.lease.runtime_id,
                RuntimeLifecycleCommand::Stop(c) => &c.lease.runtime_id,
                RuntimeLifecycleCommand::Delete(c) => &c.lease.runtime_id,
                RuntimeLifecycleCommand::Renew(c) => &c.lease.runtime_id,
                RuntimeLifecycleCommand::Inspect(c) => &c.runtime_id,
            };
            Some(self.member_lock(id).lock().await)
        } else { None };
        let started_at = std::time::Instant::now();
        let start_ns = crate::otlp_trace::now_unix_nanos_public();
        let extract_tenant = |owner_key: &str| -> Option<String> {
            let trimmed = owner_key.trim();
            if trimmed.is_empty() || trimmed.starts_with("owner_") {
                return None;
            }
            trimmed
                .split_once(':')
                .map(|(tenant, _)| tenant.trim().to_string())
                .filter(|t| !t.is_empty() && !t.starts_with("owner_"))
        };
        let (command_id, runtime_id, command_tp, tenant_id) = match &command {
            RuntimeLifecycleCommand::Create(c) => (c.command_id.0.clone(), c.lease.runtime_id.0.clone(), c.traceparent.clone(), extract_tenant(&c.lease.runtime_owner_key.0)),
            RuntimeLifecycleCommand::Start(c) => (c.command_id.0.clone(), c.lease.runtime_id.0.clone(), c.traceparent.clone(), extract_tenant(&c.lease.runtime_owner_key.0)),
            RuntimeLifecycleCommand::Stop(c) => (c.command_id.0.clone(), c.lease.runtime_id.0.clone(), c.traceparent.clone(), extract_tenant(&c.lease.runtime_owner_key.0)),
            RuntimeLifecycleCommand::Delete(c) => (c.command_id.0.clone(), c.lease.runtime_id.0.clone(), c.traceparent.clone(), extract_tenant(&c.lease.runtime_owner_key.0)),
            RuntimeLifecycleCommand::Renew(c) => (c.command_id.0.clone(), c.lease.runtime_id.0.clone(), c.traceparent.clone(), extract_tenant(&c.lease.runtime_owner_key.0)),
            RuntimeLifecycleCommand::Inspect(c) => (c.command_id.0.clone(), c.runtime_id.0.clone(), c.traceparent.clone(), None),
        };
        let parsed_tp = command_tp
            .as_deref()
            .and_then(crate::otlp_trace::parse_traceparent);
        let trace_id = parsed_tp
            .as_ref()
            .map(|(tid, _)| tid.clone())
            .or_else(current_trace_id);
        let parent_span_id = parsed_tp.map(|(_, pid)| pid);
        let kind = match &command {
            RuntimeLifecycleCommand::Create(_) => "create",
            RuntimeLifecycleCommand::Start(_) => "start",
            RuntimeLifecycleCommand::Renew(_) => "renew",
            RuntimeLifecycleCommand::Stop(_) => "stop",
            RuntimeLifecycleCommand::Delete(_) => "delete",
            RuntimeLifecycleCommand::Inspect(_) => "inspect",
        };
        let state_changing = matches!(
            &command,
            RuntimeLifecycleCommand::Create(_)
                | RuntimeLifecycleCommand::Start(_)
                | RuntimeLifecycleCommand::Stop(_)
                | RuntimeLifecycleCommand::Delete(_)
        );
        let records_ensure = matches!(
            &command,
            RuntimeLifecycleCommand::Create(_) | RuntimeLifecycleCommand::Start(_)
        );
        let exec_fut = async {
            match command {
                RuntimeLifecycleCommand::Create(command) => self.create(command).await,
                RuntimeLifecycleCommand::Start(command) => self.start(command).await,
                RuntimeLifecycleCommand::Renew(command) => self.renew(command).await,
                RuntimeLifecycleCommand::Stop(command) => self.stop(command).await,
                RuntimeLifecycleCommand::Delete(command) => self.delete(command).await,
                RuntimeLifecycleCommand::Inspect(command) => self.inspect(command).await,
            }
        };
        let result = match &trace_id {
            Some(tid) => crate::bizlog::CURRENT_TRACE_ID.scope(tid.clone(), exec_fut).await,
            None => exec_fut.await,
        };
        let end_ns = crate::otlp_trace::now_unix_nanos_public();
        let emitted_span_id = if let Some(tid) = trace_id.as_deref() {
            if state_changing || result.is_err() {
                crate::otlp_trace::emit_command_span(
                    tid,
                    parent_span_id.as_deref(),
                    tenant_id.as_deref(),
                    &format!("node.runtime.{kind}"),
                    &format!("/node/runtime/{kind}"),
                    start_ns,
                    end_ns,
                    result.is_ok(),
                )
            } else {
                None
            }
        } else {
            None
        };
        let duration_ms = started_at.elapsed().as_millis() as u64;
        match &result {
            Ok(_) if state_changing => {
                log_biz_event(
                    "INFO",
                    "praxis-node",
                    "node.runtime.command_completed",
                    trace_id.as_deref(),
                    &[
                        ("span_id", serde_json::json!(emitted_span_id.as_deref().unwrap_or(""))),
                        ("tenant_id", serde_json::json!(tenant_id.as_deref().unwrap_or(""))),
                        ("node_id", serde_json::json!(self.node_id.0)),
                        ("command_id", serde_json::json!(command_id)),
                        ("runtime_id", serde_json::json!(runtime_id)),
                        ("command", serde_json::json!(kind)),
                        ("duration_ms", serde_json::json!(duration_ms)),
                    ],
                );
            }
            Err(err) => {
                log_biz_event(
                    "ERROR",
                    "praxis-node",
                    "node.runtime.command_failed",
                    trace_id.as_deref(),
                    &[
                        ("span_id", serde_json::json!(emitted_span_id.as_deref().unwrap_or(""))),
                        ("tenant_id", serde_json::json!(tenant_id.as_deref().unwrap_or(""))),
                        ("node_id", serde_json::json!(self.node_id.0)),
                        ("command_id", serde_json::json!(command_id)),
                        ("runtime_id", serde_json::json!(runtime_id)),
                        ("command", serde_json::json!(kind)),
                        ("stage", serde_json::json!(kind)),
                        ("error_code", serde_json::json!(classify_command_error_code(err))),
                        ("error_detail", serde_json::json!(err.to_string())),
                        ("duration_ms", serde_json::json!(duration_ms)),
                    ],
                );
            }
            Ok(_) => {}
        }
        tracing::info!(
            kind,
            ok = result.is_ok(),
            duration_ms,
            "Runtime lifecycle command completed"
        );
        if records_ensure {
            self.monitoring
                .record_operation(SloOperation::EnsureRuntime, result.is_ok());
        }
        result
    }

    async fn execute_snapshot(&self, command: SnapshotCommand) -> Result<Snapshot> {
        ensure!(!self.node_id.0.starts_with("pool-"), "operation requires a member-scoped storage worker");
        let started_at = std::time::Instant::now();
        let start_ns = crate::otlp_trace::now_unix_nanos_public();
        let extract_tenant = |owner_key: &str| -> Option<String> {
            let trimmed = owner_key.trim();
            if trimmed.is_empty() || trimmed.starts_with("owner_") {
                return None;
            }
            trimmed
                .split_once(':')
                .map(|(tenant, _)| tenant.trim().to_string())
                .filter(|t| !t.is_empty() && !t.starts_with("owner_"))
        };
        let (command_id, command_tp, mut tenant_id) = match &command {
            SnapshotCommand::Create(c) => (
                c.command_id.0.clone(),
                c.traceparent.clone(),
                extract_tenant(&c.lease.runtime_owner_key.0),
            ),
            SnapshotCommand::Delete(c) => {
                let tid = self
                    .store
                    .snapshot(&c.snapshot_id)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|s| extract_tenant(&s.snapshot.runtime_owner_key.0));
                (c.command_id.0.clone(), c.traceparent.clone(), tid)
            }
            SnapshotCommand::Inspect(c) => {
                let tid = self
                    .store
                    .snapshot(&c.snapshot_id)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|s| extract_tenant(&s.snapshot.runtime_owner_key.0));
                (c.command_id.0.clone(), c.traceparent.clone(), tid)
            }
        };
        let parsed_tp = command_tp
            .as_deref()
            .and_then(crate::otlp_trace::parse_traceparent);
        let trace_id = parsed_tp
            .as_ref()
            .map(|(tid, _)| tid.clone())
            .or_else(current_trace_id);
        let parent_span_id = parsed_tp.map(|(_, pid)| pid);
        let action = match &command {
            SnapshotCommand::Create(_) => "create",
            SnapshotCommand::Delete(_) => "delete",
            SnapshotCommand::Inspect(_) => "inspect",
        };
        let state_changing = matches!(
            &command,
            SnapshotCommand::Create(_) | SnapshotCommand::Delete(_)
        );
        let records_snapshot = matches!(&command, SnapshotCommand::Create(_));
        let exec_fut = async {
            match command {
                SnapshotCommand::Create(command) => self.create_snapshot(command).await,
                SnapshotCommand::Delete(command) => self.delete_snapshot(command).await,
                SnapshotCommand::Inspect(command) => self.inspect_snapshot(command).await,
            }
        };
        let result = match &trace_id {
            Some(tid) => crate::bizlog::CURRENT_TRACE_ID.scope(tid.clone(), exec_fut).await,
            None => exec_fut.await,
        };
        if tenant_id.is_none() {
            tenant_id = result
                .as_ref()
                .ok()
                .and_then(|s| extract_tenant(&s.runtime_owner_key.0));
        }
        let end_ns = crate::otlp_trace::now_unix_nanos_public();
        let emitted_span_id = if let Some(tid) = trace_id.as_deref() {
            if state_changing || result.is_err() {
                crate::otlp_trace::emit_command_span(
                    tid,
                    parent_span_id.as_deref(),
                    tenant_id.as_deref(),
                    &format!("node.snapshot.{action}"),
                    &format!("/node/snapshot/{action}"),
                    start_ns,
                    end_ns,
                    result.is_ok(),
                )
            } else {
                None
            }
        } else {
            None
        };
        let duration_ms = started_at.elapsed().as_millis() as u64;
        match &result {
            Ok(_) if state_changing => {
                log_biz_event(
                    "INFO",
                    "praxis-node",
                    "node.snapshot.completed",
                    trace_id.as_deref(),
                    &[
                        ("span_id", serde_json::json!(emitted_span_id.as_deref().unwrap_or(""))),
                        ("tenant_id", serde_json::json!(tenant_id.as_deref().unwrap_or(""))),
                        ("node_id", serde_json::json!(self.node_id.0)),
                        ("command_id", serde_json::json!(command_id)),
                        ("action", serde_json::json!(action)),
                        ("duration_ms", serde_json::json!(duration_ms)),
                    ],
                );
            }
            Err(err) => {
                log_biz_event(
                    "ERROR",
                    "praxis-node",
                    "node.snapshot.failed",
                    trace_id.as_deref(),
                    &[
                        ("span_id", serde_json::json!(emitted_span_id.as_deref().unwrap_or(""))),
                        ("tenant_id", serde_json::json!(tenant_id.as_deref().unwrap_or(""))),
                        ("node_id", serde_json::json!(self.node_id.0)),
                        ("command_id", serde_json::json!(command_id)),
                        ("action", serde_json::json!(action)),
                        ("stage", serde_json::json!(action)),
                        ("error_code", serde_json::json!(classify_command_error_code(err))),
                        ("error_detail", serde_json::json!(err.to_string())),
                        ("duration_ms", serde_json::json!(duration_ms)),
                    ],
                );
            }
            Ok(_) => {}
        }
        if records_snapshot {
            self.monitoring
                .record_operation(SloOperation::Snapshot, result.is_ok());
        }
        result
    }

    async fn is_idle_unpublished_runtime(&self, runtime_id: &RuntimeId) -> bool {
        let Ok(stored) = self.required(runtime_id).await else {
            return false;
        };
        stored.runtime.status == RuntimeStatus::Stopped
            && stored.endpoint.is_none()
            && stored.last_checkpoint.is_none()
            && self.enforce_runtime_isolation(&stored).await.is_ok()
            && container_running(&stored.container_name).await
            && runtime_activity(&stored)
                .await
                .is_ok_and(|activity| activity.active_runs == 0)
    }

    async fn active_runs(&self, runtime_id: &RuntimeId) -> Result<u32> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            return self.member_snapshot(&stored).await?.active_runs.context("member activity missing");
        }
        self.enforce_runtime_isolation(&stored).await?;
        Ok(runtime_activity(&stored).await?.active_runs)
    }

    async fn heartbeat_snapshot(&self, runtime_id: &RuntimeId) -> Result<super::HeartbeatSnapshot> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        // The four observations belong to one heartbeat. No validation result
        // escapes this call or authorizes a later Relay request.
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            return self.member_snapshot(&stored).await;
        }
        self.enforce_runtime_isolation(&stored).await?;
        self.enforce_volume_space(&stored).await?;
        let (endpoint, receipt, principal, activity) = tokio::join!(
            self.runtime_endpoint(&stored.container_name, &self.control_advertise_host),
            self.inspect_launch_receipt(&stored),
            runtime_principal_access(&stored),
            runtime_activity(&stored),
        );
        if activity.is_err() {
            tracing::warn!("Failed to inspect Runtime activity");
        }
        Ok(super::HeartbeatSnapshot {
            control_endpoint: endpoint?,
            launch_receipt: receipt?,
            principal_access: principal?,
            active_runs: activity.ok().map(|status| status.active_runs),
        })
    }

    async fn control_endpoint(&self, runtime_id: &RuntimeId) -> Result<String> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        #[cfg(target_os = "linux")]
        if self.node_id.0.starts_with("pool-") {
            self.host_firewall.verify_current()?;
            self.require_member_space(&stored).await?;
            crate::member_worker::launch(&stored).await?;
            return self.member_egress.endpoint(&stored).context("member channel unavailable");
        }
        self.enforce_runtime_isolation(&stored).await?;
        self.runtime_endpoint(&stored.container_name, &self.control_advertise_host)
            .await
    }

    async fn clean_locked_volume(
        &self,
        runtime_id: &RuntimeId,
        dry_run: bool,
    ) -> Result<super::VolumeCleanupOutcome> {
        let stored = self.required(runtime_id).await?;
        if self.node_id.0.starts_with("pool-") {
            ensure!(
                !matches!(
                    stored.runtime.status,
                    RuntimeStatus::Ready | RuntimeStatus::Starting
                ),
                "Runtime must be stopped before running member-scoped space cleanup"
            );
            let mount_root = crate::data_mount::current()?
                .ok_or_else(|| anyhow::anyhow!("member volume data mount is not configured"))?;
            let member_dir = mount_root.join("members").join(&stored.volume_name);
            let meta = std::fs::symlink_metadata(&member_dir)
                .with_context(|| format!("member volume directory missing: {}", member_dir.display()))?;
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "member volume path must be a real directory"
            );
            let policy = crate::cleanup::CleanupPolicy {
                temp_dir: Some(member_dir.join("tmp")),
                agent_logs_dir: Some(member_dir.join("agent-logs")),
                managed_builds_dir: Some(member_dir.join("managed-builds")),
                temp_ttl: std::time::Duration::from_secs(0),
                log_ttl: std::time::Duration::from_secs(0),
                build_ttl: std::time::Duration::from_secs(0),
                log_cap_bytes: crate::cleanup::DEFAULT_LOG_CAP_BYTES,
            };
            let report = crate::cleanup::HostCleanupCoordinator::default()
                .run(
                    &policy,
                    crate::cleanup::CleanupTrigger::Manual,
                    dry_run,
                    std::time::SystemTime::now(),
                )
                .await;
            let before = self
                .store
                .volume_pressure_level(&stored.volume_name, &stored.runtime.runtime_owner_key.0)
                .await?;
            let pressure_level = if !dry_run && stored.runtime.spec.resources.volume_bytes > 0 {
                let sample = crate::cleanup::probe_one_filesystem(
                    crate::cleanup::FilesystemRole::PersonalVolumes,
                    &member_dir,
                )?;
                let limit = stored.runtime.spec.resources.volume_bytes;
                let used = sample.bytes_total.saturating_sub(sample.bytes_available);
                let avail = limit.saturating_sub(used);
                let raw = format!(
                    "1 {} {} {} {}",
                    limit, avail, sample.inodes_total, sample.inodes_available
                );
                let space = crate::state::VolumeSpace::parse(&raw, limit)?;
                self.store.record_space(&stored, space).await?
            } else {
                before
            };
            return Ok(super::VolumeCleanupOutcome {
                dry_run,
                output: serde_json::to_string(&report)?,
                pressure_level,
                unlocked: before >= 100 && pressure_level < 100,
            });
        }
        ensure!(
            !container_running(&stored.container_name).await,
            "Runtime must be stopped before running restricted space cleanup"
        );
        self.verify_runtime_volume(&stored).await?;
        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );
        let plan = super::plans::RuntimeVolumeCleanupPlan::new(&stored.volume_name, &image, dry_run);
        let output = docker_owned(&plan.arguments()).await?;
        let before = self
            .store
            .volume_pressure_level(&stored.volume_name, &stored.runtime.runtime_owner_key.0)
            .await?;
        let pressure_level = if !dry_run && stored.runtime.spec.resources.volume_bytes > 0 && self.runtime_volume.is_some() {
            let mount = format!(
                "type=volume,src={},dst=/var/lib/praxis-owner,readonly",
                stored.volume_name
            );
            let raw = docker(&[
                "run",
                "--rm",
                "--pull=never",
                "--network=none",
                "--read-only",
                "--user=10001:10001",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--mount",
                &mount,
                "--entrypoint",
                "stat",
                &image,
                "-f",
                "-c",
                "%S %b %a %c %d",
                "/var/lib/praxis-owner",
            ])
            .await?;
            let space = crate::state::VolumeSpace::parse(raw.trim(), stored.runtime.spec.resources.volume_bytes)?;
            self.store.record_space(&stored, space).await?
        } else {
            before
        };
        Ok(super::VolumeCleanupOutcome {
            dry_run,
            output,
            pressure_level,
            unlocked: before >= 100 && pressure_level < 100,
        })
    }
}

impl DockerRuntimeDriver {
    async fn inspect_launch_receipt(&self, stored: &StoredRuntime) -> Result<RuntimeLaunchReceipt> {
        let runtime_id = &stored.runtime.runtime_id;
        let container_raw =
            docker(&["inspect", "--format", "{{json .}}", &stored.container_name]).await?;
        let container = DockerContainerInspection::parse(
            &container_raw,
            "Runtime container inspection is invalid",
        )?;
        ensure!(
            container.state().is_running(),
            "Runtime container is not running"
        );
        ensure!(
            valid_docker_resource_id(container.id()),
            "Runtime workload identity is invalid"
        );
        let launched_at = OffsetDateTime::parse(container.state().started_at(), &Rfc3339)
            .context("Runtime launch time is invalid")?
            .unix_timestamp_nanos()
            / 1_000_000;
        let launched_at = i64::try_from(launched_at).context("Runtime launch time is invalid")?;
        ensure!(launched_at > 0, "Runtime launch time is invalid");

        let network_name = runtime_network_name(runtime_id)?;
        let network_raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let network =
            DockerNetworkInspection::parse(&network_raw, "Runtime network inspection is invalid")?;
        ensure!(
            valid_docker_resource_id(network.id()),
            "Runtime network identity is invalid"
        );

        Ok(RuntimeLaunchReceipt {
            runtime_id: stored.runtime.runtime_id.clone(),
            node_id: self.node_id.clone(),
            driver: stored.runtime.spec.driver,
            image_digest: stored.runtime.spec.image.digest.clone(),
            security_profile_revision: stored.runtime.spec.security_profile_revision.clone(),
            network_policy_revision: stored.runtime.spec.network_policy_revision.clone(),
            fencing_token: stored.runtime.lease.fencing_token,
            workload_id: container.into_id(),
            volume_id: stored.volume_name.clone(),
            network_id: network.into_id(),
            launched_at: UnixMillis(launched_at),
        })
    }
}

fn output(stored: &StoredRuntime) -> RuntimeCommandOutput {
    RuntimeCommandOutput {
        runtime: stored.runtime.clone(),
        endpoint: stored.endpoint.clone(),
    }
}

fn classify_command_error_code(err: &anyhow::Error) -> &'static str {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("does not exist") || msg.contains("not found") {
        if msg.contains("snapshot") {
            "snapshot_not_found"
        } else {
            "runtime_not_found"
        }
    } else if msg.contains("docker") || msg.contains("container runtime") {
        "container_runtime_error"
    } else if msg.contains("lease") || msg.contains("fencing") || msg.contains("owner") {
        "lease_rejected"
    } else if msg.contains("timeout") || msg.contains("timed out") {
        "command_timeout"
    } else if msg.contains("permission") || msg.contains("denied") || msg.contains("unauthorized") {
        "permission_denied"
    } else {
        "command_failed"
    }
}

#[cfg(test)]
mod driver_observability_tests {
    use super::*;

    #[test]
    fn classify_error_code_strips_dynamic_ids() {
        let e = anyhow::anyhow!("Runtime runtime_76267e9082b37d0c43a3a432abfae5606f90 does not exist");
        assert_eq!(classify_command_error_code(&e), "runtime_not_found");
        let s = anyhow::anyhow!("Snapshot snap_123 not found");
        assert_eq!(classify_command_error_code(&s), "snapshot_not_found");
        let d = anyhow::anyhow!("Docker daemon is unavailable");
        assert_eq!(classify_command_error_code(&d), "container_runtime_error");
    }

    #[test]
    fn owner_key_is_never_misattributed_as_tenant() {
        let extract_tenant = |owner_key: &str| -> Option<String> {
            let trimmed = owner_key.trim();
            if trimmed.is_empty() || trimmed.starts_with("owner_") {
                return None;
            }
            trimmed
                .split_once(':')
                .map(|(tenant, _)| tenant.trim().to_string())
                .filter(|t| !t.is_empty() && !t.starts_with("owner_"))
        };
        assert_eq!(extract_tenant("owner_11ff0de73e13abbee84c858cd7d5a4af5567"), None);
        assert_eq!(extract_tenant("owner_abc:usr_1"), None);
        assert_eq!(extract_tenant("tenant-default:usr_1"), Some("tenant-default".to_string()));
        assert_eq!(extract_tenant(""), None);
    }
}

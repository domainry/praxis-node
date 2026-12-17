use super::cli::{
    container_exists, container_running, current_docker_user, docker, docker_owned,
    ensure_image_available, network_exists, volume_exists,
};
use super::config::RuntimeVolumeInspection;
use super::inspect::{
    DockerImageConfig, DockerNetworkInspection, RuntimeContainerExpectation,
    RuntimeNetworkExpectation,
};
use super::plans::{
    EgressBrokerCreatePlan, EgressOutboundNetworkPlan, RuntimeNetworkPlan, RuntimeVolumeCreatePlan,
    RuntimeWorkload,
};
use super::validation::{
    runtime_bridge_name, runtime_network_name, valid_docker_resource_id,
    validate_egress_broker_container, validate_egress_outbound_network,
    validate_runtime_container_networks, validate_runtime_container_security,
    validate_runtime_network, validate_runtime_network_topology,
};
use super::{
    DevelopmentService, DockerRuntimeDriver, EGRESS_BROKER_ALIAS, EGRESS_BROKER_CONTAINER,
    EGRESS_OUTBOUND_NETWORK,
};
use crate::egress::RuntimeEgressGrant;
use crate::monitoring::SloOperation;
use crate::state::StoredRuntime;
use anyhow::{Context, Result, ensure};
use praxis_protocol::RuntimeStatus;

// Compose may remove the old peer several seconds before its replacement starts.
// Keep requests blocked until attachment and full network verification succeed.
async fn development_peer_ready<F: Future<Output = bool> + Send>(
    mut running: impl FnMut() -> F,
    delays_ms: &[u64],
) -> bool {
    if running().await {
        return true;
    }
    for delay in delays_ms {
        tokio::time::sleep(std::time::Duration::from_millis(*delay)).await;
        if running().await {
            return true;
        }
    }
    false
}

impl DockerRuntimeDriver {
    pub(super) async fn ensure_egress_broker(&self) -> Result<()> {
        self.ensure_image_available(self.runtime_egress.broker_image()?)
            .await?;
        if !network_exists(EGRESS_OUTBOUND_NETWORK).await {
            docker_owned(&EgressOutboundNetworkPlan.arguments()).await?;
        }
        validate_egress_outbound_network(
            &docker(&[
                "network",
                "inspect",
                "--format",
                "{{json .}}",
                EGRESS_OUTBOUND_NETWORK,
            ])
            .await?,
        )?;
        if !container_exists(EGRESS_BROKER_CONTAINER).await {
            let policy_directory = self
                .runtime_egress
                .policy()
                .path()
                .parent()
                .context("Runtime egress policy has no parent directory")?;
            let user = current_docker_user()?;
            docker_owned(
                &EgressBrokerCreatePlan::new(
                    self.runtime_egress.broker_image()?,
                    policy_directory,
                    self.runtime_egress.security().directory(),
                    &user,
                )
                .arguments(),
            )
            .await?;
        }
        if !container_running(EGRESS_BROKER_CONTAINER).await {
            docker(&["start", EGRESS_BROKER_CONTAINER]).await?;
        }
        validate_egress_broker_container(
            &docker(&["inspect", "--format", "{{json .}}", EGRESS_BROKER_CONTAINER]).await?,
            self.runtime_egress.broker_image()?,
            self.runtime_egress.policy().path(),
            self.runtime_egress.security().directory(),
            &current_docker_user()?,
        )
    }

    pub async fn refresh_egress_policy(&self) -> Result<()> {
        if self.node_id.0.starts_with("pool-") {
            return self.runtime_egress.policy().replace(&[]);
        }
        let mut grants = Vec::new();
        for stored in self.store.list_runtimes().await? {
            if matches!(stored.runtime.status, RuntimeStatus::Deleting)
                || !container_running(&stored.container_name).await
            {
                continue;
            }
            self.verify_runtime_network(&stored).await?;
            grants.push(self.runtime_egress_grant(&stored).await?);
        }
        self.runtime_egress.policy().replace(&grants)
    }

    async fn runtime_egress_grant(&self, stored: &StoredRuntime) -> Result<RuntimeEgressGrant> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let inspected =
            DockerNetworkInspection::parse(&raw, "Runtime network inspection is invalid")?;
        let source = inspected.container_ipv4(&stored.container_name)?;
        RuntimeEgressGrant::new(&stored.runtime.runtime_id.0, source)
    }

    pub(super) async fn ensure_runtime_volume(&self, stored: &StoredRuntime) -> Result<()> {
        crate::data_mount::current()?;
        let disk_bytes = stored.runtime.spec.resources.volume_bytes;
        if disk_bytes > 0 {
            ensure!(
                self.runtime_volume.is_some(),
                "Runtime requests a hard disk quota but this Node has no quota-capable volume driver"
            );
        }
        let known = self
            .store
            .is_known_owner_volume(&stored.volume_name, &stored.runtime.runtime_owner_key.0)
            .await?;
        if !volume_exists(&stored.volume_name).await {
            ensure!(
                !known,
                "personal volume {} is missing for existing member; refusing to create an empty replacement volume",
                stored.volume_name
            );
            let plan = RuntimeVolumeCreatePlan::new(
                &stored.volume_name,
                &stored.runtime.runtime_owner_key.0,
                disk_bytes,
                self.runtime_volume.as_ref(),
            );
            docker_owned(&plan.arguments()).await?;
        }
        self.verify_runtime_volume(stored).await?;
        self.store
            .record_owner_volume(&stored.volume_name, &stored.runtime.runtime_owner_key.0)
            .await
    }

    pub(super) async fn check_volume_space_lock(&self, stored: &StoredRuntime) -> Result<()> {
        let limit = stored.runtime.spec.resources.volume_bytes;
        if limit == 0 {
            return Ok(());
        }
        ensure!(self.runtime_volume.is_some(), "missing quota driver");
        crate::data_mount::current()?;
        self.verify_runtime_volume(stored).await?;
        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );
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
        .await
        .context("failed to verify personal filesystem before start")?;
        let space = crate::state::VolumeSpace::parse(raw.trim(), limit)?;
        let next = self.store.record_space(stored, space).await?;
        ensure!(
            next < 100,
            "personal volume is space-locked; free space below 95% with at least 64 MiB and 128 inodes before starting"
        );
        Ok(())
    }

    pub(super) async fn enforce_volume_space(&self, stored: &StoredRuntime) -> Result<i64> {
        let limit = stored.runtime.spec.resources.volume_bytes;
        if limit == 0 || self.runtime_volume.is_none() {
            return Ok(0);
        }
        let raw = docker(&[
            "exec",
            "--user",
            "10001:10001",
            &stored.container_name,
            "stat",
            "-f",
            "-c",
            "%S %b %a %c %d",
            "/workspaces",
        ])
        .await
        .context("failed to probe running personal volume space")?;
        let space = crate::state::VolumeSpace::parse(raw.trim(), limit)?;
        let level = self.store.record_space(stored, space).await?;
        if level >= 100 {
            self.internal_proxies.remove(&stored.container_name).await;
            if container_running(&stored.container_name).await {
                let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            }
            tracing::error!(
                runtime_id = %stored.runtime.runtime_id.0,
                volume = %stored.volume_name,
                bytes_free = space.bytes_free,
                inodes_free = space.inodes_free,
                "Personal volume exhausted; Runtime stopped and space-locked"
            );
            anyhow::bail!("personal volume space exhausted; Runtime stopped and locked");
        }
        Ok(level)
    }

    pub(super) async fn verify_runtime_volume(&self, stored: &StoredRuntime) -> Result<()> {
        let raw = docker(&[
            "volume",
            "inspect",
            "--format",
            "{{json .}}",
            &stored.volume_name,
        ])
        .await?;
        let inspected: RuntimeVolumeInspection = serde_json::from_str(&raw)?;
        inspected.verify(
            &stored.runtime.runtime_owner_key.0,
            stored.runtime.spec.resources.volume_bytes,
            self.runtime_volume.as_ref(),
        )
    }

    pub(super) async fn ensure_runtime_network(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let bridge_interface_name = runtime_bridge_name(&stored.runtime.runtime_id)?;
        let plan = RuntimeNetworkPlan::new(
            &network_name,
            &bridge_interface_name,
            &stored.runtime.runtime_owner_key.0,
            &stored.runtime.runtime_id.0,
            self.bind_address,
        );
        if !network_exists(&network_name).await {
            docker_owned(&plan.arguments()).await?;
        }
        self.host_firewall
            .wait_for_bridge(&bridge_interface_name)
            .await?;
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let inspected =
            DockerNetworkInspection::parse(&raw, "Runtime network inspection is invalid")?;
        if !inspected.has_container(EGRESS_BROKER_CONTAINER) {
            docker(&[
                "network",
                "connect",
                "--alias",
                EGRESS_BROKER_ALIAS,
                &network_name,
                EGRESS_BROKER_CONTAINER,
            ])
            .await?;
        }
        for service in DevelopmentService::ALL {
            self.connect_development_service(service, &inspected)
                .await?;
        }
        self.verify_runtime_network(stored).await
    }

    async fn connect_development_service(
        &self,
        service: DevelopmentService,
        inspected: &DockerNetworkInspection,
    ) -> Result<bool> {
        let Some(container) = self.development_service_container(service) else {
            return Ok(false);
        };
        if inspected.has_container(container) {
            return Ok(false);
        }
        ensure!(
            valid_docker_resource_id(inspected.id()),
            "Invalid Runtime network ID"
        );
        ensure!(
            development_peer_ready(
                || container_running(container),
                &[250, 500, 1000, 2000, 2000, 2000, 2000],
            )
            .await,
            "{}",
            service.unavailable_message()
        );
        docker(&[
            "network",
            "connect",
            "--alias",
            service.alias(),
            inspected.id(),
            container,
        ])
        .await?;
        Ok(true)
    }

    fn network_expectation<'a>(
        &'a self,
        stored: &'a StoredRuntime,
        network_name: &'a str,
    ) -> RuntimeNetworkExpectation<'a> {
        RuntimeNetworkExpectation::new(
            network_name,
            &stored.runtime.runtime_owner_key.0,
            &stored.runtime.runtime_id.0,
            self.bind_address,
            &stored.container_name,
        )
        .with_development_identity_container(self.development_identity_container.as_deref())
        .with_development_gateway_container(self.development_gateway_container.as_deref())
        .with_development_git_broker_container(self.development_git_broker_container.as_deref())
    }

    pub(super) async fn verify_runtime_network(&self, stored: &StoredRuntime) -> Result<()> {
        let name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&["network", "inspect", "--format", "{{json .}}", &name]).await?;
        validate_runtime_network(&raw, &self.network_expectation(stored, &name))
    }

    async fn reconcile_runtime_network(&self, stored: &StoredRuntime) -> Result<()> {
        let name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&["network", "inspect", "--format", "{{json .}}", &name]).await?;
        let expected = self.network_expectation(stored, &name);
        let inspected = validate_runtime_network_topology(&raw, &expected)?;
        // Compose replaces a service without its dynamically attached Runtime bridges.
        // Use the validated bridge ID, never a name that could have been rebound.
        let mut changed = false;
        for service in DevelopmentService::ALL {
            match self.connect_development_service(service, &inspected).await {
                Ok(attached) => changed |= attached,
                Err(error) => {
                    // A concurrent inspection can win the same attach. Only accept a fully verified network.
                    return self.verify_runtime_network(stored).await.context(error);
                }
            }
        }
        if changed {
            self.verify_runtime_network(stored).await?;
        }
        Ok(())
    }

    pub(super) async fn runtime_egress_proxy_url(&self, stored: &StoredRuntime) -> Result<String> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let inspected =
            DockerNetworkInspection::parse(&raw, "Runtime network inspection is invalid")?;
        inspected.egress_proxy_url()
    }

    async fn verify_runtime_container_network(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "inspect",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            &stored.container_name,
        ])
        .await?;
        validate_runtime_container_networks(&raw, &network_name)
    }

    async fn verify_runtime_container_security(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let egress_proxy_url = self.runtime_egress_proxy_url(stored).await?;
        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );
        let image_config =
            docker(&["image", "inspect", "--format", "{{json .Config}}", &image]).await?;
        let image_config = DockerImageConfig::parse(&image_config)?;
        let raw = docker(&["inspect", "--format", "{{json .}}", &stored.container_name]).await?;
        let workload = RuntimeWorkload::new(
            &stored.container_name,
            &network_name,
            &stored.runtime.runtime_owner_key.0,
            &stored.runtime.runtime_id.0,
            &stored.volume_name,
        );
        let cpu_set = self.store.cpu_set(&stored.runtime.runtime_id).await?;
        let expectation = RuntimeContainerExpectation::new(
            workload,
            &image,
            &stored.runtime.spec.resources,
            &cpu_set,
            self.bind_address,
            &egress_proxy_url,
            image_config.defaults(),
        )
        .with_admission_trust_bundle_file(self.admission_trust_bundle_file.as_deref())
        .with_development_gateway_container(self.development_gateway_container.as_deref())
        .with_development_git_broker_container(self.development_git_broker_container.as_deref());
        let inspection = validate_runtime_container_security(&raw, &expectation)?;
        #[cfg(target_os = "linux")]
        if inspection.state().is_running() {
            crate::state::cgroup::verify(
                inspection.state().pid,
                inspection.id(),
                &stored.runtime.spec.resources,
                &cpu_set,
            )?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = inspection;
        Ok(())
    }

    pub(super) async fn enforce_runtime_isolation(&self, stored: &StoredRuntime) -> Result<()> {
        let mut check = "host_firewall";
        let result = async {
            self.host_firewall.verify_current()?;
            check = "isolation_parallel";
            tokio::try_join!(
                self.verify_runtime_volume(stored),
                self.verify_runtime_container_network(stored),
                self.verify_runtime_container_security(stored),
            )?;
            check = "network_topology";
            self.reconcile_runtime_network(stored).await
        }
        .await;
        self.monitoring
            .record_operation(SloOperation::SecurityTemplateValidation, result.is_ok());
        if result.is_err() {
            self.internal_proxies.remove(&stored.container_name).await;
            if container_running(&stored.container_name).await {
                let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            }
            tracing::error!(check, runtime_id = %stored.runtime.runtime_id.0, "Runtime blocked after Docker isolation validation failed");
        }
        result
    }

    pub(super) async fn ensure_image_available(&self, image: &str) -> Result<()> {
        let result = ensure_image_available(image).await;
        if result.as_ref().is_ok_and(|pulled| *pulled) || result.is_err() {
            self.monitoring
                .record_operation(SloOperation::ImagePull, result.is_ok());
        }
        result.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::development_peer_ready;

    #[tokio::test]
    async fn development_peer_wait_is_bounded_and_stops_when_ready() {
        for (ready_at, expected, checks) in [(1, true, 1), (3, true, 3), (5, false, 4)] {
            let mut attempts = 0;
            let ready = development_peer_ready(
                || {
                    attempts += 1;
                    std::future::ready(attempts >= ready_at)
                },
                &[0, 0, 0],
            )
            .await;
            assert_eq!((ready, attempts), (expected, checks));
        }
    }
}

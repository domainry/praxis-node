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
    runtime_bridge_name, runtime_network_name, validate_egress_broker_container,
    validate_egress_outbound_network, validate_runtime_container_networks,
    validate_runtime_container_security, validate_runtime_network,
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

impl DockerRuntimeDriver {
    pub(super) async fn ensure_egress_broker(&self) -> Result<()> {
        self.ensure_image_available(self.runtime_egress.broker_image())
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
                    self.runtime_egress.broker_image(),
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
            self.runtime_egress.broker_image(),
            self.runtime_egress.policy().path(),
            self.runtime_egress.security().directory(),
            &current_docker_user()?,
        )
    }

    pub async fn refresh_egress_policy(&self) -> Result<()> {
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
        let disk_bytes = stored.runtime.spec.resources.volume_bytes;
        if disk_bytes > 0 {
            ensure!(
                self.runtime_volume.is_some(),
                "Runtime requests a hard disk quota but this Node has no quota-capable volume driver"
            );
        }
        if !volume_exists(&stored.volume_name).await {
            let plan = RuntimeVolumeCreatePlan::new(
                &stored.volume_name,
                &stored.runtime.runtime_owner_key.0,
                disk_bytes,
                self.runtime_volume.as_ref(),
            );
            docker_owned(&plan.arguments()).await?;
        }
        self.verify_runtime_volume(stored).await
    }

    async fn verify_runtime_volume(&self, stored: &StoredRuntime) -> Result<()> {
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
            self.connect_development_service(service, &network_name, &inspected)
                .await?;
        }
        self.verify_runtime_network(stored).await
    }

    async fn connect_development_service(
        &self,
        service: DevelopmentService,
        network_name: &str,
        inspected: &DockerNetworkInspection,
    ) -> Result<()> {
        let Some(container) = self.development_service_container(service) else {
            return Ok(());
        };
        if inspected.has_container(container) {
            return Ok(());
        }
        ensure!(
            container_exists(container).await && container_running(container).await,
            "{}",
            service.unavailable_message()
        );
        docker(&[
            "network",
            "connect",
            "--alias",
            service.alias(),
            network_name,
            container,
        ])
        .await?;
        Ok(())
    }

    pub(super) async fn verify_runtime_network(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let expectation = RuntimeNetworkExpectation::new(
            &network_name,
            &stored.runtime.runtime_owner_key.0,
            &stored.runtime.runtime_id.0,
            self.bind_address,
            &stored.container_name,
        )
        .with_development_identity_container(self.development_identity_container.as_deref())
        .with_development_gateway_container(self.development_gateway_container.as_deref())
        .with_development_git_broker_container(self.development_git_broker_container.as_deref());
        validate_runtime_network(&raw, &expectation)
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
        let expectation = RuntimeContainerExpectation::new(
            workload,
            &image,
            &stored.runtime.spec.resources,
            self.bind_address,
            &egress_proxy_url,
            image_config.defaults(),
        )
        .with_admission_trust_bundle_file(self.admission_trust_bundle_file.as_deref())
        .with_development_gateway_container(self.development_gateway_container.as_deref())
        .with_development_git_broker_container(self.development_git_broker_container.as_deref());
        validate_runtime_container_security(&raw, &expectation)
    }

    pub(super) async fn enforce_runtime_isolation(&self, stored: &StoredRuntime) -> Result<()> {
        let result = async {
            self.host_firewall.verify_current()?;
            self.verify_runtime_volume(stored).await?;
            self.verify_runtime_network(stored).await?;
            self.verify_runtime_container_network(stored).await?;
            self.verify_runtime_container_security(stored).await
        }
        .await;
        self.monitoring
            .record_operation(SloOperation::SecurityTemplateValidation, result.is_ok());
        if result.is_err() {
            self.internal_proxies.remove(&stored.container_name).await;
            if container_running(&stored.container_name).await {
                let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            }
            tracing::error!("Runtime stopped after Docker isolation validation failed");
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

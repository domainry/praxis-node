//! Use only the authenticated per-member channel. Never fall back to the
//! Node service account's container engine or an endpoint read from SQLite.
use super::{
    DockerRuntimeDriver, HeartbeatSnapshot, cli::now, validation::valid_docker_resource_id,
};
use crate::state::StoredRuntime;
use anyhow::{Context, Result, ensure};
use praxis_protocol::{
    RuntimeLaunchReceipt, RuntimePrincipalAccess, RuntimeStatus, UnixMillis, WorkspaceActivity,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

async fn get<T: serde::de::DeserializeOwned>(url: String, stored: &StoredRuntime) -> Result<T> {
    let bytes = read_observation(url, stored, 65536).await?;
    serde_json::from_slice(&bytes).context("invalid Runtime observation")
}

pub(super) async fn read_observation(
    url: String,
    stored: &StoredRuntime,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let token = Zeroizing::new(crate::access::issue_activity(&stored.secret_key, now())?);
    let mut header = reqwest::header::HeaderValue::from_str(&token)?;
    header.set_sensitive(true);
    let mut response = crate::network_policy::private_service_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(4))
        .build()?
        .get(url)
        .header("X-Praxis-Activity-Token", header)
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Runtime observation rejected"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= limit,
            "oversized Runtime observation"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

impl DockerRuntimeDriver {
    pub(super) async fn member_snapshot(
        &self,
        stored: &StoredRuntime,
    ) -> Result<HeartbeatSnapshot> {
        self.host_firewall.verify_current()?;
        self.require_member_space(stored).await?;
        let endpoint = self
            .member_egress
            .endpoint(stored)
            .context("member channel not authenticated")?;
        let launch = crate::member_worker::launch(stored).await?;
        ensure!(
            valid_docker_resource_id(&launch.workload) && valid_docker_resource_id(&launch.network),
            "invalid member launch receipt"
        );
        let launched_at = i64::try_from(
            OffsetDateTime::parse(&launch.started, &Rfc3339)?.unix_timestamp_nanos() / 1_000_000,
        )?;
        ensure!(
            launched_at > 0 && launched_at <= now().0,
            "invalid member launch time"
        );
        let (principal, activity) = tokio::try_join!(
            get::<RuntimePrincipalAccess>(format!("{endpoint}/praxis/v1/principal"), stored),
            get::<WorkspaceActivity>(format!("{endpoint}/praxis/v1/activity"), stored),
        )?;
        let runtime = &stored.runtime;
        ensure!(
            principal.runtime_id == runtime.runtime_id
                && principal.expires_at.0 > now().0
                && principal.audience == "praxis-runtime"
                && !principal.dpop_access_token.is_empty()
                && !principal.tenant_id.is_empty()
                && !principal.user_id.is_empty()
                && !principal.public_key_thumbprint.is_empty()
                && !principal.execution_profile.is_empty()
                && !principal.fencing_revision.is_empty()
                && !principal.authorization_revision.is_empty(),
            "invalid member principal"
        );
        ensure!(
            self.member_egress.endpoint(stored).as_ref() == Some(&endpoint),
            "member lease changed"
        );
        Ok(HeartbeatSnapshot {
            control_endpoint: endpoint,
            launch_receipt: RuntimeLaunchReceipt {
                runtime_id: runtime.runtime_id.clone(),
                node_id: self.node_id.clone(),
                driver: runtime.spec.driver,
                image_digest: runtime.spec.image.digest.clone(),
                security_profile_revision: runtime.spec.security_profile_revision.clone(),
                network_policy_revision: runtime.spec.network_policy_revision.clone(),
                fencing_token: runtime.lease.fencing_token,
                workload_id: launch.workload,
                volume_id: stored.volume_name.clone(),
                network_id: launch.network,
                launched_at: UnixMillis(launched_at),
            },
            principal_access: principal,
            active_runs: Some(activity.active_runs),
        })
    }

    pub(super) async fn promote_member(&self, stored: &mut StoredRuntime) {
        if stored.runtime.status == RuntimeStatus::Starting
            && self.member_egress.endpoint(stored).is_some()
            && let Ok(snapshot) = self.member_snapshot(stored).await
        {
            stored.runtime.status = RuntimeStatus::Ready;
            stored.runtime.updated_at = now();
            stored.endpoint = Some(snapshot.control_endpoint);
        }
    }
}

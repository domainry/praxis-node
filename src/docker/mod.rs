#[cfg(target_os = "linux")]
mod member_session;
#[cfg(target_os = "linux")]
mod member_space;
mod cli;
mod config;
mod driver;
pub mod image_store;
mod inspect;
mod isolation;
mod plans;
mod snapshot;
mod validation;

#[cfg(test)]
mod tests;

pub(crate) use cli::{container_cli, runtime_metrics};
pub use config::{RuntimeEgressConfig, RuntimeVolumeConfig};

use crate::artifact_upload::ArtifactUploader;
use crate::host_firewall::HostFirewallVerifier;
use crate::monitoring::NodeMonitoring;
use crate::runtime_proxy::InternalRuntimeProxyRegistry;
use crate::state::NodeStateRepository;
use anyhow::Result;
use async_trait::async_trait;
use praxis_protocol::{
    NodeId, Runtime, RuntimeId, RuntimeLaunchReceipt, RuntimeLifecycleCommand,
    RuntimePrincipalAccess, Snapshot, SnapshotCommand,
};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

const RUNTIME_UID_GID: &str = "10001:10001";
const RUNTIME_PORT: &str = "3000/tcp";
const RUNTIME_ADMISSION_TRUST_BUNDLE_PATH: &str = "/run/praxis/admission-trust-bundle.json";
const RUNTIME_SECCOMP_PROFILE: &str = "seccomp=builtin";
const PODMAN_SECCOMP_PATH: &str = "/usr/share/containers/seccomp.json";

fn seccomp_option() -> String {
    if container_cli() == "podman" {
        format!("seccomp={PODMAN_SECCOMP_PATH}")
    } else {
        RUNTIME_SECCOMP_PROFILE.to_string()
    }
}
const RUNTIME_SECURITY_PROFILE_REVISION: &str = "runtime-security-v1";
const RUNTIME_NETWORK_POLICY_REVISION: &str = "runtime-network-v1";
const RUNTIME_TMPFS: &str = "/tmp:rw,noexec,nosuid,nodev,size=256m";
const RUNTIME_PRIVATE_STATE_PATH: &str = "/run/praxis-runtime/state";
const RUNTIME_PRIVATE_STATE_TMPFS: &str =
    "/run/praxis-runtime/state:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=0700";
const RUNTIME_CORE_ULIMIT: &str = "core=0";
const RUNTIME_NOFILE_ULIMIT: &str = "nofile=4096:4096";
const OWNER_VOLUME_MOUNT: &str = "/owner";
const RUNTIME_WORKSPACES_PATH: &str = "/workspaces";
const RUNTIME_STATE_PATH: &str = "/var/lib/praxis";
const RUNTIME_HOME_PATH: &str = "/home/praxis";
const RUNTIME_OWNER_LABEL: &str = "io.praxis.runtime-owner";
const RUNTIME_ID_LABEL: &str = "io.praxis.runtime";
const VOLUME_OWNER_LABEL: &str = "io.praxis.runtime-owner";
const VOLUME_DISK_BYTES_LABEL: &str = "io.praxis.runtime.volume-bytes";
const VOLUME_QUOTA_LABEL: &str = "io.praxis.runtime.volume-quota";
const NETWORK_INTER_CONTAINER_OPTION: &str = "com.docker.network.bridge.enable_icc";
const NETWORK_HOST_BINDING_OPTION: &str = "com.docker.network.bridge.host_binding_ipv4";
const NETWORK_BRIDGE_NAME_OPTION: &str = "com.docker.network.bridge.name";
const EGRESS_BROKER_CONTAINER: &str = "praxis-runtime-egress";
const EGRESS_BROKER_ALIAS: &str = "praxis-egress";
const EGRESS_OUTBOUND_NETWORK: &str = "praxis-egress-outbound";
const EGRESS_POLICY_CONTAINER_PATH: &str = "/run/praxis-egress/policy.json";
const EGRESS_SECURITY_CONTAINER_DIRECTORY: &str = "/var/lib/praxis-egress-security";
const EGRESS_PROXY_PORT: u16 = 32100;
const EGRESS_NO_PROXY: &str = "127.0.0.1,localhost";
const RUNTIME_DNS_SERVER: &str = "127.0.0.1";
const RUNTIME_DNS_SEARCH: &str = ".";
const RUNTIME_DNS_OPTION: &str = "ndots:0";
const EGRESS_BROKER_LABEL: &str = "io.praxis.egress-broker";
const DEVELOPMENT_GATEWAY_ALIAS: &str = "praxis-model";
const DEVELOPMENT_GIT_BROKER_ALIAS: &str = "praxis-git-broker";
const DEVELOPMENT_IDENTITY_ALIAS: &str = "praxis-identity";

#[derive(Debug, Clone)]
pub struct RuntimeCommandOutput {
    pub runtime: Runtime,
    pub endpoint: Option<String>,
}

pub struct HeartbeatSnapshot {
    pub control_endpoint: String,
    pub launch_receipt: RuntimeLaunchReceipt,
    pub principal_access: RuntimePrincipalAccess,
    pub active_runs: Option<u32>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeCleanupOutcome {
    pub dry_run: bool,
    pub output: String,
    pub pressure_level: i64,
    pub unlocked: bool,
}

#[async_trait]
pub trait RuntimeDriver: Send + Sync {
    async fn execute(&self, command: RuntimeLifecycleCommand) -> Result<RuntimeCommandOutput>;
    async fn execute_snapshot(&self, command: SnapshotCommand) -> Result<Snapshot>;
    async fn is_idle_unpublished_runtime(&self, runtime_id: &RuntimeId) -> bool;
    async fn active_runs(&self, runtime_id: &RuntimeId) -> Result<u32>;
    async fn heartbeat_snapshot(&self, runtime_id: &RuntimeId) -> Result<HeartbeatSnapshot>;
    async fn control_endpoint(&self, runtime_id: &RuntimeId) -> Result<String>;
    async fn clean_locked_volume(
        &self,
        _runtime_id: &RuntimeId,
        _dry_run: bool,
    ) -> Result<VolumeCleanupOutcome> {
        anyhow::bail!("volume space cleanup is unsupported by this driver")
    }
}

pub struct DockerRuntimeDriver {
    #[cfg(target_os = "linux")]
    member_egress: crate::egress::member::Brokers,
    #[cfg(target_os = "linux")]
    member_locks: [tokio::sync::Mutex<()>; 128],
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
    artifact_uploader: Option<Arc<dyn ArtifactUploader>>,
    monitoring: Arc<NodeMonitoring>,
    internal_proxies: InternalRuntimeProxyRegistry,
    image_refs: std::sync::Mutex<image_store::SharedImageRefTracker>,
}

#[derive(Clone, Copy)]
enum DevelopmentService {
    Identity,
    Gateway,
    GitBroker,
}

impl DevelopmentService {
    const ALL: [Self; 3] = [Self::Identity, Self::Gateway, Self::GitBroker];

    fn alias(self) -> &'static str {
        match self {
            Self::Identity => DEVELOPMENT_IDENTITY_ALIAS,
            Self::Gateway => DEVELOPMENT_GATEWAY_ALIAS,
            Self::GitBroker => DEVELOPMENT_GIT_BROKER_ALIAS,
        }
    }

    fn unavailable_message(self) -> &'static str {
        match self {
            Self::Identity => "Development Identity container is unavailable",
            Self::Gateway => "Development Gateway container is unavailable",
            Self::GitBroker => "Development Git Broker container is unavailable",
        }
    }

    fn ignore_disconnect_error(self) -> bool {
        matches!(self, Self::Identity)
    }
}

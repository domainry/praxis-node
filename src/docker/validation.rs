use super::cli::now;
use super::inspect::{
    DockerContainerHostConfig, DockerContainerInspection, DockerContainerMount, DockerMountSpec,
    DockerNetworkInspection, DockerPortBinding, DockerUlimit, RuntimeContainerExpectation,
    RuntimeNetworkExpectation,
};
use super::{
    DEVELOPMENT_GATEWAY_ALIAS, DEVELOPMENT_GIT_BROKER_ALIAS, EGRESS_BROKER_CONTAINER,
    EGRESS_BROKER_LABEL, EGRESS_NO_PROXY, EGRESS_OUTBOUND_NETWORK, EGRESS_POLICY_CONTAINER_PATH,
    EGRESS_SECURITY_CONTAINER_DIRECTORY, NETWORK_BRIDGE_NAME_OPTION, NETWORK_HOST_BINDING_OPTION,
    NETWORK_INTER_CONTAINER_OPTION, RUNTIME_ADMISSION_TRUST_BUNDLE_PATH, RUNTIME_DNS_OPTION,
    RUNTIME_DNS_SEARCH, RUNTIME_DNS_SERVER, RUNTIME_HOME_PATH, RUNTIME_ID_LABEL,
    RUNTIME_NETWORK_POLICY_REVISION, RUNTIME_OWNER_LABEL, RUNTIME_PORT, RUNTIME_PRIVATE_STATE_PATH,
    RUNTIME_SECURITY_PROFILE_REVISION, RUNTIME_STATE_PATH, RUNTIME_UID_GID,
    RUNTIME_WORKSPACES_PATH,
};
use anyhow::{Context, Result, ensure};
use praxis_protocol::{RuntimeId, RuntimeIdentityBootstrap, RuntimeResources, RuntimeSpec};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

pub(super) fn safe_component(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "identity contains unsafe characters"
    );
    Ok(value)
}

pub(super) fn runtime_network_name(runtime_id: &RuntimeId) -> Result<String> {
    Ok(format!("praxis-network-{}", safe_component(&runtime_id.0)?))
}

pub(super) fn runtime_bridge_name(runtime_id: &RuntimeId) -> Result<String> {
    safe_component(&runtime_id.0)?;
    let digest = format!("{:x}", Sha256::digest(runtime_id.0.as_bytes()));
    Ok(format!("prxrt-{}", &digest[..9]))
}

pub(super) fn owner_volume_name(runtime_owner_key: &str) -> Result<String> {
    safe_component(runtime_owner_key)?;
    Ok(format!(
        "praxis-owner-{:x}-data",
        Sha256::digest(runtime_owner_key.as_bytes())
    ))
}

pub(super) fn valid_docker_resource_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn runtime_publish_argument(bind_address: IpAddr) -> String {
    match bind_address {
        IpAddr::V4(address) => format!("{address}::3000"),
        IpAddr::V6(address) => format!("[{address}]::3000"),
    }
}

pub(super) fn validate_identity_bootstrap(identity: &RuntimeIdentityBootstrap) -> Result<()> {
    ensure!(
        identity.expires_at.0 > now().0,
        "Runtime identity bootstrap has expired"
    );
    ensure!(
        !identity.identity_endpoint.trim().is_empty()
            && !identity.bootstrap_id.trim().is_empty()
            && !identity.bootstrap_secret.trim().is_empty()
            && !identity.audience.trim().is_empty()
            && !identity.execution_profile.trim().is_empty(),
        "Runtime identity bootstrap is incomplete"
    );
    Ok(())
}

pub(super) fn validate_pinned_image(image: &str) -> Result<()> {
    let (reference, digest) = if let Some(digest) = image.strip_prefix("sha256:") {
        (None, digest)
    } else {
        let (reference, digest) = image
            .split_once("@sha256:")
            .context("Egress Broker image must be pinned by sha256 digest")?;
        (Some(reference), digest)
    };
    ensure!(
        reference.is_none_or(|reference| {
            !reference.is_empty() && !reference.chars().any(char::is_whitespace)
        }) && digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "Egress Broker image must be pinned by sha256 digest"
    );
    Ok(())
}

pub(super) fn validate_egress_outbound_network(raw: &str) -> Result<()> {
    let inspected =
        DockerNetworkInspection::parse(raw, "Egress outbound network inspection is invalid")?;
    ensure!(
        inspected.name() == EGRESS_OUTBOUND_NETWORK
            && inspected.driver() == "bridge"
            && !inspected.is_internal()
            && !inspected.is_attachable()
            && !inspected.is_ingress()
            && !inspected.ipv6_enabled(),
        "Egress outbound network topology does not match"
    );
    ensure!(
        inspected
            .labels()
            .get(EGRESS_BROKER_LABEL)
            .map(String::as_str)
            == Some("true")
            && inspected
                .options()
                .get(NETWORK_INTER_CONTAINER_OPTION)
                .map(String::as_str)
                == Some("false")
            && inspected
                .options()
                .get(NETWORK_HOST_BINDING_OPTION)
                .map(String::as_str)
                == Some("127.0.0.1"),
        "Egress outbound network policy does not match"
    );
    ensure!(
        inspected.containers().len() <= 1
            && inspected
                .containers()
                .values()
                .all(|container| container.name() == EGRESS_BROKER_CONTAINER),
        "Egress outbound network contains an unexpected container"
    );
    Ok(())
}

pub(super) fn validate_egress_broker_container(
    raw: &str,
    image: &str,
    policy_path: &Path,
    security_directory: &Path,
    user: &str,
) -> Result<()> {
    let inspected = DockerContainerInspection::parse(raw, "Egress Broker inspection is invalid")?;
    let config = inspected.config();
    ensure!(
        inspected.trimmed_name() == EGRESS_BROKER_CONTAINER
            && config.image() == image
            && config.user() == user
            && config.entrypoint() == Some(["/usr/local/bin/praxis-node".to_string()].as_slice())
            && config.labels().get(EGRESS_BROKER_LABEL).map(String::as_str) == Some("true")
            && inspected.state().is_running(),
        "Egress Broker identity does not match"
    );
    ensure!(
        inspected.args()
            == [
                "egress",
                "--policy-file",
                EGRESS_POLICY_CONTAINER_PATH,
                "--security-event-spool",
                EGRESS_SECURITY_CONTAINER_DIRECTORY,
                "--listen",
                "0.0.0.0:32100",
            ],
        "Egress Broker command does not match"
    );
    ensure!(
        config.environment().iter().all(|entry| {
            entry
                .split_once('=')
                .is_some_and(|(name, _)| !forbidden_broker_environment(name))
        }),
        "Egress Broker image contains credential or proxy environment"
    );
    let host = inspected.host_config();
    ensure!(
        !host.is_privileged()
            && host.is_readonly_rootfs()
            && !host.is_auto_remove()
            && option_slice_is_empty(host.cap_add())
            && host
                .cap_drop()
                .is_some_and(|capabilities| capabilities == ["ALL"])
            && host.restart_policy_name() == "no"
            && host.network_mode() == EGRESS_OUTBOUND_NETWORK,
        "Egress Broker privilege policy does not match"
    );
    ensure!(
        has_expected_security_options(host.security_opt().unwrap_or_default()),
        "Egress Broker security options do not match"
    );
    ensure!(
        has_no_forbidden_host_attachments(host)
            && host.port_bindings().is_empty()
            && inspected
                .network_settings()
                .ports()
                .values()
                .all(Option::is_none),
        "Egress Broker exposes a forbidden host attachment or port"
    );
    let policy_directory = policy_path
        .parent()
        .context("Runtime egress policy has no parent directory")?;
    ensure!(
        inspected.mounts().len() == 2
            && inspected.mounts().iter().any(|mount| {
                mount.kind() == "bind"
                    && bind_mount_source_matches(
                        mount.source(),
                        &policy_directory.to_string_lossy(),
                    )
                    && mount.destination() == "/run/praxis-egress"
                    && !mount.is_read_write()
            })
            && inspected.mounts().iter().any(|mount| {
                mount.kind() == "bind"
                    && bind_mount_source_matches(
                        mount.source(),
                        &security_directory.to_string_lossy(),
                    )
                    && mount.destination() == EGRESS_SECURITY_CONTAINER_DIRECTORY
                    && mount.is_read_write()
            }),
        "Egress Broker mount policy does not match"
    );
    let networks = inspected.network_settings().networks();
    ensure!(
        networks.contains_key(EGRESS_OUTBOUND_NETWORK)
            && networks.keys().all(|network| {
                network == EGRESS_OUTBOUND_NETWORK || network.starts_with("praxis-network-")
            }),
        "Egress Broker network attachments do not match"
    );
    Ok(())
}

pub(super) fn validate_docker_security_options(raw: &str) -> Result<()> {
    let options: Vec<String> = serde_json::from_str(raw)
        .context("Docker security capabilities have an invalid response")?;
    ensure!(
        options
            .iter()
            .any(|option| option == "name=seccomp,profile=builtin"),
        "Docker daemon must provide the builtin seccomp profile"
    );
    Ok(())
}

pub(super) fn validate_docker_version(raw: &str) -> Result<()> {
    let major = raw
        .trim()
        .split('.')
        .next()
        .context("Docker version is empty")?
        .parse::<u32>()
        .context("Docker version is invalid")?;
    ensure!(
        major >= 28,
        "Docker Engine 28 or newer is required for loopback port isolation"
    );
    Ok(())
}

pub(super) fn validate_runtime_bind_address(address: IpAddr) -> Result<()> {
    ensure!(
        address.is_loopback(),
        "Runtime ports must bind to a Node loopback address"
    );
    Ok(())
}

pub(super) fn validate_runtime_network(
    raw: &str,
    expected: &RuntimeNetworkExpectation<'_>,
) -> Result<DockerNetworkInspection> {
    let inspected = validate_runtime_network_topology(raw, expected)?;
    ensure!(
        expected
            .development_identity_container()
            .is_none_or(|identity| inspected.has_container(identity))
            && expected
                .development_gateway_container()
                .is_none_or(|gateway| inspected.has_container(gateway))
            && expected
                .development_git_broker_container()
                .is_none_or(|broker| inspected.has_container(broker)),
        "Runtime network is missing a configured development service"
    );
    Ok(inspected)
}

pub(super) fn validate_runtime_network_topology(
    raw: &str,
    expected: &RuntimeNetworkExpectation<'_>,
) -> Result<DockerNetworkInspection> {
    inspect_owned_bridge(raw, expected, false)
}

// A previous delete may already have disconnected any subset of peers.
// Never use this weaker liveness requirement to authorize traffic.
pub(super) fn validate_network_removal(
    raw: &str,
    expected: &RuntimeNetworkExpectation<'_>,
) -> Result<DockerNetworkInspection> {
    let bridge = inspect_owned_bridge(raw, expected, true)?;
    ensure!(
        valid_docker_resource_id(bridge.id()),
        "Invalid Runtime network ID"
    );
    ensure!(
        !bridge.has_container(expected.container_name()),
        "Runtime is still attached"
    );
    Ok(bridge)
}

fn inspect_owned_bridge(
    raw: &str,
    expected: &RuntimeNetworkExpectation<'_>,
    removing: bool,
) -> Result<DockerNetworkInspection> {
    let inspected = DockerNetworkInspection::parse(raw, "Runtime network inspection is invalid")?;
    ensure!(
        inspected.name() == expected.name(),
        "Runtime network has an unexpected name"
    );
    ensure!(
        inspected.driver() == "bridge" && inspected.is_internal(),
        "Runtime network must be an internal dedicated bridge"
    );
    ensure!(
        !inspected.is_attachable() && !inspected.is_ingress() && !inspected.ipv6_enabled(),
        "Runtime network exposes an unsupported attachment or ingress mode"
    );
    ensure!(
        inspected
            .labels()
            .get(RUNTIME_OWNER_LABEL)
            .map(String::as_str)
            == Some(expected.runtime_owner_key())
            && inspected.labels().get(RUNTIME_ID_LABEL).map(String::as_str)
                == Some(expected.runtime_id()),
        "Runtime network ownership labels do not match the Runtime"
    );
    ensure!(
        inspected
            .options()
            .get(NETWORK_INTER_CONTAINER_OPTION)
            .map(String::as_str)
            == Some("true"),
        "Runtime network must allow only the validated Egress Broker peer"
    );
    let expected_binding = expected.host_binding().to_string();
    ensure!(
        inspected
            .options()
            .get(NETWORK_HOST_BINDING_OPTION)
            .map(String::as_str)
            == Some(expected_binding.as_str()),
        "Runtime network host binding does not match the Node configuration"
    );
    let expected_bridge_name = runtime_bridge_name(&RuntimeId(expected.runtime_id().to_string()))?;
    ensure!(
        inspected
            .options()
            .get(NETWORK_BRIDGE_NAME_OPTION)
            .map(String::as_str)
            == Some(expected_bridge_name.as_str()),
        "Runtime network bridge is not protected by the host firewall identity"
    );
    let expected_peer_limit = 2
        + usize::from(expected.development_identity_container().is_some())
        + usize::from(expected.development_gateway_container().is_some())
        + usize::from(expected.development_git_broker_container().is_some());
    ensure!(
        inspected.containers().len() <= expected_peer_limit
            && (removing || inspected.has_container(EGRESS_BROKER_CONTAINER))
            && inspected.containers().values().all(|container| {
                let name = container.name();
                name == expected.container_name()
                    || name == EGRESS_BROKER_CONTAINER
                    || expected.development_identity_container() == Some(name)
                    || expected.development_gateway_container() == Some(name)
                    || expected.development_git_broker_container() == Some(name)
            }),
        "Runtime network contains an unexpected container"
    );
    Ok(inspected)
}

pub(super) fn validate_runtime_container_networks(raw: &str, expected_name: &str) -> Result<()> {
    let networks: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(raw).context("Runtime container network inspection is invalid")?;
    ensure!(
        networks.len() == 1 && networks.contains_key(expected_name),
        "Runtime container must attach only to its dedicated network"
    );
    Ok(())
}

pub(super) fn validate_runtime_container_security(
    raw: &str,
    expected: &RuntimeContainerExpectation<'_>,
) -> Result<DockerContainerInspection> {
    let inspected =
        DockerContainerInspection::parse(raw, "Runtime container inspection is invalid")?;
    let workload = expected.workload();
    let config = inspected.config();
    ensure!(
        inspected.trimmed_name() == workload.container_name(),
        "Runtime container has an unexpected name"
    );
    ensure!(
        config.user() == RUNTIME_UID_GID,
        "Runtime container must use the fixed non-root identity"
    );
    ensure!(
        config.image() == expected.image(),
        "Runtime container image does not match the pinned specification"
    );
    ensure!(
        config.working_dir() == RUNTIME_WORKSPACES_PATH,
        "Runtime container must use the isolated Runtime workspace root"
    );
    let mut expected_development_arguments = Vec::new();
    if expected.development_gateway_container().is_some() {
        expected_development_arguments.extend([
            "--development-gateway-host".to_string(),
            DEVELOPMENT_GATEWAY_ALIAS.to_string(),
        ]);
    }
    if expected.development_git_broker_container().is_some() {
        expected_development_arguments.extend([
            "--development-git-broker-host".to_string(),
            DEVELOPMENT_GIT_BROKER_ALIAS.to_string(),
        ]);
    }
    let image_defaults = expected.image_defaults();
    ensure!(
        config.entrypoint().unwrap_or(&[]) == image_defaults.entrypoint(),
        "Runtime container entrypoint does not match the pinned image"
    );
    let expected_cmd = if expected_development_arguments.is_empty() {
        image_defaults.cmd().to_vec()
    } else {
        expected_development_arguments
    };
    ensure!(
        config.cmd().unwrap_or(&[]) == expected_cmd.as_slice(),
        "Runtime container command arguments do not match Node policy"
    );
    let expected_args: Vec<String> = image_defaults
        .entrypoint()
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .cloned()
        .chain(expected_cmd.iter().cloned())
        .collect();
    ensure!(
        inspected.args() == expected_args,
        "Runtime container Gateway development arguments do not match Node policy"
    );
    ensure!(
        config.labels().get(RUNTIME_OWNER_LABEL).map(String::as_str)
            == Some(workload.runtime_owner_key())
            && config.labels().get(RUNTIME_ID_LABEL).map(String::as_str)
                == Some(workload.runtime_id()),
        "Runtime container ownership labels do not match"
    );
    let mut expected_environment = environment_map(image_defaults.environment())?;
    ensure!(
        expected_environment
            .keys()
            .all(|name| !forbidden_runtime_image_environment(name)),
        "Runtime image contains credential or network-control environment"
    );
    expected_environment.insert(
        "HTTPS_PROXY".to_string(),
        expected.egress_proxy_url().to_string(),
    );
    expected_environment.insert(
        "https_proxy".to_string(),
        expected.egress_proxy_url().to_string(),
    );
    expected_environment.insert("NO_PROXY".to_string(), EGRESS_NO_PROXY.to_string());
    expected_environment.insert("no_proxy".to_string(), EGRESS_NO_PROXY.to_string());
    expected_environment.insert("HOME".to_string(), RUNTIME_HOME_PATH.to_string());
    expected_environment.insert(
        "XDG_CONFIG_HOME".to_string(),
        format!("{RUNTIME_PRIVATE_STATE_PATH}/config"),
    );
    expected_environment.insert(
        "XDG_DATA_HOME".to_string(),
        format!("{RUNTIME_PRIVATE_STATE_PATH}/data"),
    );
    if expected.admission_trust_bundle_file().is_some() {
        expected_environment.insert(
            "PRAXIS_ADMISSION_TRUST_BUNDLE_FILE".to_string(),
            RUNTIME_ADMISSION_TRUST_BUNDLE_PATH.to_string(),
        );
    }
    ensure!(
        environment_map(config.environment())? == expected_environment,
        "Runtime container environment does not match the pinned image and Node policy"
    );

    let host = inspected.host_config();
    ensure!(
        !host.is_privileged()
            && host.is_readonly_rootfs()
            && !host.is_auto_remove()
            && host.init() == Some(true),
        "Runtime container privilege or root filesystem policy does not match"
    );
    ensure!(
        host.pid_mode().is_empty()
            && host.ipc_mode() == "private"
            && host.uts_mode().is_empty()
            && host.cgroupns_mode() == "private",
        "Runtime container must use private PID, IPC, UTS, and cgroup namespaces"
    );
    ensure!(
        host.network_mode() == workload.network_name(),
        "Runtime container network mode does not match"
    );
    ensure!(
        host.dns()
            .is_some_and(|values| values == [RUNTIME_DNS_SERVER])
            && host
                .dns_search()
                .is_some_and(|values| values == [RUNTIME_DNS_SEARCH])
            && host
                .dns_options()
                .is_some_and(|values| values == [RUNTIME_DNS_OPTION]),
        "Runtime container DNS policy does not block external DNS forwarding"
    );
    ensure!(
        option_slice_is_empty(host.cap_add())
            && host
                .cap_drop()
                .is_some_and(|capabilities| capabilities.len() == 1 && capabilities[0] == "ALL"),
        "Runtime container capabilities do not match the deny-all policy"
    );
    ensure!(
        has_expected_security_options(host.security_opt().unwrap_or_default()),
        "Runtime container security options do not match"
    );
    ensure!(
        has_no_forbidden_host_attachments(host),
        "Runtime container exposes a forbidden host or device attachment"
    );
    validate_runtime_mount_specs(host.mounts(), expected)?;
    ensure!(
        host.restart_policy_name() == "no",
        "Runtime container restart policy must be controlled by Node"
    );
    ensure!(
        host.log_config().kind() == "none" && host.log_config().config().is_empty(),
        "Runtime container logs must not persist untrusted Coding data on the Node"
    );

    let memory = i64::try_from(expected.resources().memory_bytes)
        .context("Runtime memory limit exceeds Docker range")?;
    let pids = i64::from(expected.resources().pids_limit);
    let actual = crate::state::parse_cpus(&host.cpu_set)?;
    ensure!(
        actual.len() * 1000 == expected.resources().cpu_millis as usize
            && actual
                .into_iter()
                .map(i64::from)
                .eq(expected.cpu_set.iter().copied()),
        "Runtime CPU affinity drift"
    );
    let nano_cpus = i64::from(expected.resources().cpu_millis)
        .checked_mul(1_000_000)
        .context("Runtime CPU limit exceeds Docker range")?;
    ensure!(
        host.memory() == memory
            && host.memory_swap() == memory
            && host.nano_cpus() == nano_cpus
            && host.pids_limit() == Some(pids),
        "Runtime container resource limits do not match"
    );
    ensure!(
        runtime_tmpfs_is_expected(host.tmpfs()),
        "Runtime container temporary filesystem policy does not match"
    );
    ensure!(
        runtime_ulimits_are_expected(host.ulimits()),
        "Runtime container ulimits do not match"
    );
    validate_runtime_port_binding(
        host.port_bindings(),
        inspected.network_settings().ports(),
        inspected.state().is_running(),
        expected.bind_address(),
    )?;
    validate_runtime_mounts(inspected.mounts(), expected)?;
    Ok(inspected)
}

pub(super) fn validate_runtime_resources(resources: &RuntimeResources) -> Result<()> {
    ensure!(
        resources.cpu_millis > 0,
        "Runtime CPU limit must be greater than zero"
    );
    ensure!(
        resources.memory_bytes > 0,
        "Runtime memory limit must be greater than zero"
    );
    ensure!(
        resources.pids_limit > 0,
        "Runtime PID limit must be greater than zero"
    );
    Ok(())
}

pub(super) fn validate_runtime_policy_revisions(spec: &RuntimeSpec) -> Result<()> {
    ensure!(
        spec.security_profile_revision == RUNTIME_SECURITY_PROFILE_REVISION,
        "unsupported Runtime security profile revision"
    );
    ensure!(
        spec.network_policy_revision == RUNTIME_NETWORK_POLICY_REVISION,
        "unsupported Runtime network policy revision"
    );
    Ok(())
}

fn has_expected_security_options(security_options: &[String]) -> bool {
    let seccomp = super::seccomp_option();
    let podman = super::container_cli() == "podman";
    security_options.iter().any(|option| {
        if podman {
            option == "no-new-privileges"
        } else {
            option == "no-new-privileges:true" || option == "no-new-privileges=true"
        }
    }) && security_options.iter().any(|option| option == &seccomp)
        && security_options
            .iter()
            .all(|o| !o.contains("unconfined") && (!o.starts_with("seccomp") || o == &seccomp))
}

fn has_no_forbidden_host_attachments(host: &DockerContainerHostConfig) -> bool {
    host.devices().is_empty()
        && option_slice_is_empty(host.device_requests())
        && option_slice_is_empty(host.binds())
        && option_slice_is_empty(host.links())
        && option_slice_is_empty(host.volumes_from())
        && option_slice_is_empty(host.extra_hosts())
        && host.sysctls().is_none_or(BTreeMap::is_empty)
}

fn option_slice_is_empty<T>(value: Option<&[T]>) -> bool {
    value.is_none_or(<[T]>::is_empty)
}

fn forbidden_broker_environment(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.contains("PROXY")
        || name.ends_with("_TOKEN")
        || name.ends_with("_SECRET")
        || name.ends_with("_SECRET_KEY")
        || name.ends_with("_PRIVATE_KEY")
        || name.ends_with("_PASSWORD")
        || name.ends_with("_CREDENTIAL")
        || name.ends_with("_CREDENTIALS")
        || name.ends_with("_DATABASE_URL")
        || name.ends_with("_DSN")
}

fn forbidden_runtime_image_environment(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.contains("PROXY")
        || matches!(
            name.as_str(),
            "ANTHROPIC_BASE_URL"
                | "AZURE_FEDERATED_TOKEN_FILE"
                | "CLAUDE_CONFIG_DIR"
                | "CODEX_HOME"
                | "DOCKER_CONFIG"
                | "DOCKER_HOST"
                | "GH_CONFIG_DIR"
                | "GH_HOST"
                | "GIT_ASKPASS"
                | "GIT_CONFIG_GLOBAL"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_SYSTEM"
                | "GIT_CREDENTIALS"
                | "GOOGLE_APPLICATION_CREDENTIALS"
                | "GOOSE_PATH_ROOT"
                | "IDENTITY_ENDPOINT"
                | "IDENTITY_HEADER"
                | "IMDS_ENDPOINT"
                | "KUBECONFIG"
                | "MSI_ENDPOINT"
                | "OPENAI_BASE_PATH"
                | "OPENAI_BASE_URL"
                | "OPENAI_HOST"
                | "PRAXIS_CODE_POSTGRES_DSN_FILE"
                | "SSH_ASKPASS"
                | "SSH_AUTH_SOCK"
        )
        || name.starts_with("AWS_")
        || name.starts_with("CLAUDE_CODE_")
        || name.starts_with("CODEX_")
        || name.starts_with("PG")
        || name.starts_with("DATABASE_")
        || name.ends_with("_API_KEY")
        || name.ends_with("_ACCESS_KEY")
        || name.ends_with("_AUTH_TOKEN")
        || name.ends_with("_TOKEN")
        || name.ends_with("_SECRET")
        || name.ends_with("_SECRET_KEY")
        || name.ends_with("_PRIVATE_KEY")
        || name.ends_with("_PASSWORD")
        || name.ends_with("_CREDENTIAL")
        || name.ends_with("_CREDENTIALS")
        || name.ends_with("_DATABASE_URL")
        || name.ends_with("_DSN")
}

fn environment_map(entries: &[String]) -> Result<BTreeMap<String, String>> {
    let mut environment = BTreeMap::new();
    for entry in entries {
        let (name, value) = entry
            .split_once('=')
            .context("Runtime container environment entry is invalid")?;
        ensure!(
            !name.is_empty()
                && environment
                    .insert(name.to_string(), value.to_string())
                    .is_none(),
            "Runtime container environment contains an invalid or duplicate name"
        );
    }
    Ok(environment)
}

fn runtime_tmpfs_is_expected(tmpfs: Option<&BTreeMap<String, String>>) -> bool {
    let Some(tmpfs) = tmpfs else {
        return false;
    };
    if tmpfs.len() != 2 {
        return false;
    }
    let Some(public_options) = tmpfs.get("/tmp") else {
        return false;
    };
    let Some(private_options) = tmpfs.get(RUNTIME_PRIVATE_STATE_PATH) else {
        return false;
    };
    let public = public_options.split(',').collect::<BTreeSet<_>>();
    let private = private_options.split(',').collect::<BTreeSet<_>>();
    let mount_flags = ["rw", "noexec", "nosuid", "nodev"];
    public.len() == 5
        && private.len() == 8
        && mount_flags
            .iter()
            .all(|flag| public.contains(flag) && private.contains(flag))
        && (public.contains("size=256m") || public.contains("size=268435456"))
        && (private.contains("size=64m") || private.contains("size=67108864"))
        && private.contains("uid=10001")
        && private.contains("gid=10001")
        && private.contains("mode=0700")
}

fn runtime_ulimits_are_expected(ulimits: Option<&[DockerUlimit]>) -> bool {
    let Some(ulimits) = ulimits else {
        return false;
    };
    if ulimits.len() != 2 {
        return false;
    }
    ulimits
        .iter()
        .any(|limit| limit.name() == "core" && limit.soft() == 0 && limit.hard() == 0)
        && ulimits
            .iter()
            .any(|limit| limit.name() == "nofile" && limit.soft() == 4096 && limit.hard() == 4096)
}

fn validate_runtime_port_binding(
    configured_bindings: &BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    active_bindings: &BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    running: bool,
    bind_address: IpAddr,
) -> Result<()> {
    if configured_bindings.is_empty() {
        ensure!(
            active_bindings.iter().all(|(port, bindings)| {
                port == RUNTIME_PORT && bindings.as_deref().is_none_or(<[_]>::is_empty)
            }),
            "Unpublished Runtime container has an unexpected active port"
        );
        return Ok(());
    }
    ensure!(
        configured_bindings.len() == 1 && configured_bindings.contains_key(RUNTIME_PORT),
        "Runtime container publishes an unexpected port"
    );
    let binding = configured_bindings
        .get(RUNTIME_PORT)
        .and_then(Option::as_deref)
        .filter(|bindings| bindings.len() == 1)
        .and_then(|bindings| bindings.first())
        .context("Runtime container port binding is missing")?;
    ensure!(
        binding.host_ip() == bind_address.to_string()
            && (binding.host_port().is_empty()
                || binding
                    .host_port()
                    .parse::<u16>()
                    .is_ok_and(|port| port > 0)),
        "Runtime container port must use the configured loopback address"
    );
    if running {
        ensure!(
            active_bindings.len() == 1 && active_bindings.contains_key(RUNTIME_PORT),
            "Running Runtime container has an unexpected active port"
        );
        if let Some(bindings) = active_bindings.get(RUNTIME_PORT).and_then(Option::as_deref)
            && !bindings.is_empty()
        {
            ensure!(
                bindings.len() == 1,
                "Running Runtime container has multiple active port bindings"
            );
            let active = &bindings[0];
            ensure!(
                active.host_ip() == bind_address.to_string()
                    && active.host_port().parse::<u16>().is_ok_and(|port| port > 0),
                "Running Runtime container port must use the configured loopback address"
            );
        }
    }
    Ok(())
}

fn validate_runtime_mounts(
    mounts: &[DockerContainerMount],
    expected: &RuntimeContainerExpectation<'_>,
) -> Result<()> {
    let expected_count = if expected.admission_trust_bundle_file().is_some() {
        4
    } else {
        3
    };
    ensure!(
        mounts.len() == expected_count,
        "Runtime container has an unexpected mount"
    );
    let volume_name = expected.workload().volume_name();
    for destination in [
        RUNTIME_WORKSPACES_PATH,
        RUNTIME_STATE_PATH,
        RUNTIME_HOME_PATH,
    ] {
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind() == "volume"
                    && mount.name() == volume_name
                    && mount.destination() == destination
                    && mount.is_read_write()
            }),
            "Runtime container owner volume layout does not match"
        );
    }
    if let Some(path) = expected.admission_trust_bundle_file() {
        let source = path.to_string_lossy();
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind() == "bind"
                    && bind_mount_source_matches(mount.source(), &source)
                    && mount.destination() == RUNTIME_ADMISSION_TRUST_BUNDLE_PATH
                    && !mount.is_read_write()
            }),
            "Runtime Admission Trust Bundle mount does not match"
        );
    }
    Ok(())
}

fn bind_mount_source_matches(observed: &str, expected: &str) -> bool {
    if observed == expected {
        return true;
    }
    if let Some(stripped) = observed.strip_prefix("/host_mnt") {
        if stripped == expected {
            return true;
        }
        if let Some(private_stripped) = stripped.strip_prefix("/private")
            && private_stripped == expected
        {
            return true;
        }
    }
    false
}

fn validate_runtime_mount_specs(
    mounts: &[DockerMountSpec],
    expected: &RuntimeContainerExpectation<'_>,
) -> Result<()> {
    let expected_count = if expected.admission_trust_bundle_file().is_some() {
        4
    } else {
        3
    };
    ensure!(
        mounts.len() == expected_count,
        "Runtime container mount specification changed"
    );
    let volume_name = expected.workload().volume_name();
    for (subpath, target) in [
        ("workspaces", RUNTIME_WORKSPACES_PATH),
        ("runtime", RUNTIME_STATE_PATH),
        ("home", RUNTIME_HOME_PATH),
    ] {
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind() == "volume"
                    && mount.source() == volume_name
                    && mount.target() == target
                    && !mount.is_read_only()
                    && mount.volume_subpath() == Some(subpath)
            }),
            "Runtime container owner volume subpath changed"
        );
    }
    if let Some(path) = expected.admission_trust_bundle_file() {
        let source = path.to_string_lossy();
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind() == "bind"
                    && bind_mount_source_matches(mount.source(), &source)
                    && mount.target() == RUNTIME_ADMISSION_TRUST_BUNDLE_PATH
                    && mount.is_read_only()
                    && !mount.has_volume_options()
            }),
            "Runtime Admission Trust Bundle mount specification changed"
        );
    }
    Ok(())
}

pub(super) fn validate_podman_host(raw: &str) -> Result<()> {
    let info: serde_json::Value = serde_json::from_str(raw)?;
    let host = &info["host"];
    let security = &host["security"];
    ensure!(
        security["rootless"] == true
            && security["seccompEnabled"] == true
            && security["seccompProfilePath"] == super::PODMAN_SECCOMP_PATH,
        "Rootless Podman with seccomp is required"
    );
    ensure!(
        host["ociRuntime"]["name"] == "crun"
            && host["cgroupVersion"] == "v2"
            && host["cgroupManager"] == "systemd",
        "Podman requires crun and systemd cgroup v2"
    );
    let controllers = host["cgroupControllers"]
        .as_array()
        .context("Podman did not report delegated controllers")?;
    for controller in ["cpu", "memory", "cpuset", "pids"] {
        ensure!(
            controllers.iter().any(|name| name == controller),
            "missing delegated controller {controller}"
        );
    }
    Ok(())
}

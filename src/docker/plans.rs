use super::config::{RuntimeVolumeConfig, VolumeQuotaMode};
use super::{
    EGRESS_BROKER_CONTAINER, EGRESS_BROKER_LABEL, EGRESS_NO_PROXY, EGRESS_OUTBOUND_NETWORK,
    EGRESS_POLICY_CONTAINER_PATH, EGRESS_SECURITY_CONTAINER_DIRECTORY, NETWORK_BRIDGE_NAME_OPTION,
    NETWORK_HOST_BINDING_OPTION, NETWORK_INTER_CONTAINER_OPTION, OWNER_VOLUME_MOUNT,
    RUNTIME_ADMISSION_TRUST_BUNDLE_PATH, RUNTIME_CORE_ULIMIT, RUNTIME_DNS_OPTION,
    RUNTIME_DNS_SEARCH, RUNTIME_DNS_SERVER, RUNTIME_HOME_PATH, RUNTIME_ID_LABEL,
    RUNTIME_NOFILE_ULIMIT, RUNTIME_OWNER_LABEL, RUNTIME_PRIVATE_STATE_PATH,
    RUNTIME_PRIVATE_STATE_TMPFS, RUNTIME_STATE_PATH, RUNTIME_TMPFS,
    RUNTIME_UID_GID, RUNTIME_WORKSPACES_PATH, VOLUME_DISK_BYTES_LABEL, VOLUME_OWNER_LABEL,
    VOLUME_QUOTA_LABEL,
};
use std::net::IpAddr;
use std::path::Path;

#[derive(Clone, Copy)]
pub(super) struct RuntimeWorkload<'a> {
    container_name: &'a str,
    network_name: &'a str,
    runtime_owner_key: &'a str,
    runtime_id: &'a str,
    volume_name: &'a str,
}

impl<'a> RuntimeWorkload<'a> {
    pub(super) fn new(
        container_name: &'a str,
        network_name: &'a str,
        runtime_owner_key: &'a str,
        runtime_id: &'a str,
        volume_name: &'a str,
    ) -> Self {
        Self {
            container_name,
            network_name,
            runtime_owner_key,
            runtime_id,
            volume_name,
        }
    }

    pub(super) fn container_name(&self) -> &'a str {
        self.container_name
    }

    pub(super) fn network_name(&self) -> &'a str {
        self.network_name
    }

    pub(super) fn runtime_owner_key(&self) -> &'a str {
        self.runtime_owner_key
    }

    pub(super) fn runtime_id(&self) -> &'a str {
        self.runtime_id
    }

    pub(super) fn volume_name(&self) -> &'a str {
        self.volume_name
    }
}

#[derive(Clone, Copy)]
pub(super) struct RuntimeResourceFlags<'a> {
    cpus: &'a str,
    cpu_set: &'a str,
    memory: &'a str,
    pids: &'a str,
}

impl<'a> RuntimeResourceFlags<'a> {
    pub(super) fn new(cpus: &'a str, cpu_set: &'a str, memory: &'a str, pids: &'a str) -> Self {
        Self {
            cpus,
            cpu_set,
            memory,
            pids,
        }
    }
}

pub(super) struct RuntimeCreatePlan<'a> {
    workload: RuntimeWorkload<'a>,
    resources: RuntimeResourceFlags<'a>,
    published_port: Option<&'a str>,
    egress_proxy_url: &'a str,
    admission_trust_bundle_mount: Option<&'a str>,
    development_gateway_host: Option<&'a str>,
    development_git_broker_host: Option<&'a str>,
    image: &'a str,
}

impl<'a> RuntimeCreatePlan<'a> {
    pub(super) fn new(
        workload: RuntimeWorkload<'a>,
        resources: RuntimeResourceFlags<'a>,
        egress_proxy_url: &'a str,
        image: &'a str,
    ) -> Self {
        Self {
            workload,
            resources,
            published_port: None,
            egress_proxy_url,
            admission_trust_bundle_mount: None,
            development_gateway_host: None,
            development_git_broker_host: None,
            image,
        }
    }

    pub(super) fn with_published_port(mut self, published_port: Option<&'a str>) -> Self {
        self.published_port = published_port;
        self
    }

    pub(super) fn with_admission_trust_bundle_mount(mut self, mount: Option<&'a str>) -> Self {
        self.admission_trust_bundle_mount = mount;
        self
    }

    pub(super) fn with_development_gateway_host(mut self, host: Option<&'a str>) -> Self {
        self.development_gateway_host = host;
        self
    }

    pub(super) fn with_development_git_broker_host(mut self, host: Option<&'a str>) -> Self {
        self.development_git_broker_host = host;
        self
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        let mut arguments = vec![
            "create".to_string(),
            "--name".to_string(),
            self.workload.container_name().to_string(),
            "--label".to_string(),
            format!(
                "{RUNTIME_OWNER_LABEL}={}",
                self.workload.runtime_owner_key()
            ),
            "--label".to_string(),
            format!("{RUNTIME_ID_LABEL}={}", self.workload.runtime_id()),
            "--network".to_string(),
            self.workload.network_name().to_string(),
            "--user".to_string(),
            RUNTIME_UID_GID.to_string(),
            "--workdir".to_string(),
            RUNTIME_WORKSPACES_PATH.to_string(),
            "--cpus".to_string(),
            self.resources.cpus.to_string(),
            "--cpuset-cpus".to_string(),
            self.resources.cpu_set.to_string(),
            "--memory".to_string(),
            self.resources.memory.to_string(),
            "--memory-swap".to_string(),
            self.resources.memory.to_string(),
            "--pids-limit".to_string(),
            self.resources.pids.to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            super::seccomp_option(),
            "--ipc".to_string(),
            "private".to_string(),
            "--cgroupns".to_string(),
            "private".to_string(),
            "--restart".to_string(),
            "no".to_string(),
            "--log-driver".to_string(),
            "none".to_string(),
            "--init".to_string(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            RUNTIME_TMPFS.to_string(),
            "--tmpfs".to_string(),
            RUNTIME_PRIVATE_STATE_TMPFS.to_string(),
            "--ulimit".to_string(),
            RUNTIME_CORE_ULIMIT.to_string(),
            "--ulimit".to_string(),
            RUNTIME_NOFILE_ULIMIT.to_string(),
            "--dns".to_string(),
            RUNTIME_DNS_SERVER.to_string(),
            "--dns-search".to_string(),
            RUNTIME_DNS_SEARCH.to_string(),
            "--dns-opt".to_string(),
            RUNTIME_DNS_OPTION.to_string(),
            "--env".to_string(),
            format!("HTTPS_PROXY={}", self.egress_proxy_url),
            "--env".to_string(),
            format!("https_proxy={}", self.egress_proxy_url),
            "--env".to_string(),
            format!("NO_PROXY={EGRESS_NO_PROXY}"),
            "--env".to_string(),
            format!("no_proxy={EGRESS_NO_PROXY}"),
            "--env".to_string(),
            format!("HOME={RUNTIME_HOME_PATH}"),
            "--env".to_string(),
            format!("XDG_CONFIG_HOME={RUNTIME_PRIVATE_STATE_PATH}/config"),
            "--env".to_string(),
            format!("XDG_DATA_HOME={RUNTIME_PRIVATE_STATE_PATH}/data"),
        ];
        for (subpath, destination) in [
            ("workspaces", RUNTIME_WORKSPACES_PATH),
            ("runtime", RUNTIME_STATE_PATH),
            ("home", RUNTIME_HOME_PATH),
        ] {
            arguments.extend([
                "--mount".to_string(),
                format!(
                    "type=volume,src={},dst={destination},volume-subpath={subpath}",
                    self.workload.volume_name()
                ),
            ]);
        }
        if let Some(published_port) = self.published_port {
            arguments.extend(["--publish".to_string(), published_port.to_string()]);
        }
        if let Some(mount) = self.admission_trust_bundle_mount {
            arguments.extend([
                "--mount".to_string(),
                mount.to_string(),
                "--env".to_string(),
                format!("PRAXIS_ADMISSION_TRUST_BUNDLE_FILE={RUNTIME_ADMISSION_TRUST_BUNDLE_PATH}"),
            ]);
        }
        arguments.push(self.image.to_string());
        if let Some(host) = self.development_gateway_host {
            arguments.extend(["--development-gateway-host".to_string(), host.to_string()]);
        }
        if let Some(host) = self.development_git_broker_host {
            arguments.extend([
                "--development-git-broker-host".to_string(),
                host.to_string(),
            ]);
        }
        arguments
    }
}

pub(super) struct RuntimeNetworkPlan<'a> {
    network_name: &'a str,
    bridge_interface_name: &'a str,
    runtime_owner_key: &'a str,
    runtime_id: &'a str,
    host_binding: IpAddr,
}

impl<'a> RuntimeNetworkPlan<'a> {
    pub(super) fn new(
        network_name: &'a str,
        bridge_interface_name: &'a str,
        runtime_owner_key: &'a str,
        runtime_id: &'a str,
        host_binding: IpAddr,
    ) -> Self {
        Self {
            network_name,
            bridge_interface_name,
            runtime_owner_key,
            runtime_id,
            host_binding,
        }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        vec![
            "network".to_string(),
            "create".to_string(),
            "--driver".to_string(),
            "bridge".to_string(),
            "--internal".to_string(),
            "--ipv6=false".to_string(),
            "--label".to_string(),
            format!("{RUNTIME_OWNER_LABEL}={}", self.runtime_owner_key),
            "--label".to_string(),
            format!("{RUNTIME_ID_LABEL}={}", self.runtime_id),
            "--opt".to_string(),
            format!("{NETWORK_INTER_CONTAINER_OPTION}=true"),
            "--opt".to_string(),
            format!("{NETWORK_HOST_BINDING_OPTION}={}", self.host_binding),
            "--opt".to_string(),
            format!(
                "{NETWORK_BRIDGE_NAME_OPTION}={}",
                self.bridge_interface_name
            ),
            self.network_name.to_string(),
        ]
    }
}

pub(super) struct EgressOutboundNetworkPlan;

impl EgressOutboundNetworkPlan {
    pub(super) fn arguments(&self) -> Vec<String> {
        vec![
            "network".to_string(),
            "create".to_string(),
            "--driver".to_string(),
            "bridge".to_string(),
            "--ipv6=false".to_string(),
            "--label".to_string(),
            format!("{EGRESS_BROKER_LABEL}=true"),
            "--opt".to_string(),
            format!("{NETWORK_INTER_CONTAINER_OPTION}=false"),
            "--opt".to_string(),
            format!("{NETWORK_HOST_BINDING_OPTION}=127.0.0.1"),
            EGRESS_OUTBOUND_NETWORK.to_string(),
        ]
    }
}

pub(super) struct EgressBrokerCreatePlan<'a> {
    image: &'a str,
    policy_directory: &'a Path,
    security_directory: &'a Path,
    user: &'a str,
}

impl<'a> EgressBrokerCreatePlan<'a> {
    pub(super) fn new(
        image: &'a str,
        policy_directory: &'a Path,
        security_directory: &'a Path,
        user: &'a str,
    ) -> Self {
        Self {
            image,
            policy_directory,
            security_directory,
            user,
        }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        vec![
            "create".to_string(),
            "--name".to_string(),
            EGRESS_BROKER_CONTAINER.to_string(),
            "--label".to_string(),
            format!("{EGRESS_BROKER_LABEL}=true"),
            "--network".to_string(),
            EGRESS_OUTBOUND_NETWORK.to_string(),
            "--user".to_string(),
            self.user.to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            super::seccomp_option(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            "/tmp:rw,noexec,nosuid,nodev,size=16m".to_string(),
            "--pids-limit".to_string(),
            "128".to_string(),
            "--memory".to_string(),
            "256m".to_string(),
            "--memory-swap".to_string(),
            "256m".to_string(),
            "--cpus".to_string(),
            "0.500".to_string(),
            "--restart".to_string(),
            "no".to_string(),
            "--log-driver".to_string(),
            if super::container_cli() == "podman" { "k8s-file" } else { "local" }.to_string(),
            "--log-opt".to_string(),
            "max-size=10m".to_string(),
            "--mount".to_string(),
            format!(
                "type=bind,src={},dst=/run/praxis-egress,readonly",
                self.policy_directory.display()
            ),
            "--mount".to_string(),
            format!(
                "type=bind,src={},dst={}",
                self.security_directory.display(),
                EGRESS_SECURITY_CONTAINER_DIRECTORY,
            ),
            self.image.to_string(),
            "egress".to_string(),
            "--policy-file".to_string(),
            EGRESS_POLICY_CONTAINER_PATH.to_string(),
            "--security-event-spool".to_string(),
            EGRESS_SECURITY_CONTAINER_DIRECTORY.to_string(),
            "--listen".to_string(),
            "0.0.0.0:32100".to_string(),
        ]
    }
}

pub(super) struct RuntimeVolumeCreatePlan<'a> {
    volume_name: &'a str,
    owner_key: &'a str,
    disk_bytes: u64,
    config: Option<&'a RuntimeVolumeConfig>,
}

impl<'a> RuntimeVolumeCreatePlan<'a> {
    pub(super) fn new(
        volume_name: &'a str,
        owner_key: &'a str,
        disk_bytes: u64,
        config: Option<&'a RuntimeVolumeConfig>,
    ) -> Self {
        Self {
            volume_name,
            owner_key,
            disk_bytes,
            config,
        }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        let mut arguments = vec![
            "volume".to_string(),
            "create".to_string(),
            "--label".to_string(),
            format!("{VOLUME_OWNER_LABEL}={}", self.owner_key),
            "--label".to_string(),
            format!("{VOLUME_DISK_BYTES_LABEL}={}", self.disk_bytes),
            "--label".to_string(),
            format!(
                "{VOLUME_QUOTA_LABEL}={}",
                VolumeQuotaMode::for_bytes(self.disk_bytes).as_label_value()
            ),
        ];
        if let Some(config) = self.config {
            arguments.extend(["--driver".to_string(), config.driver().to_string()]);
            for (key, value) in config.options(self.disk_bytes) {
                arguments.extend(["--opt".to_string(), format!("{key}={value}")]);
            }
        }
        arguments.push(self.volume_name.to_string());
        arguments
    }
}

pub(super) struct RuntimeVolumeInitPlan<'a> {
    volume_name: &'a str,
    image: &'a str,
}

impl<'a> RuntimeVolumeInitPlan<'a> {
    pub(super) fn new(volume_name: &'a str, image: &'a str) -> Self {
        Self { volume_name, image }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        vec![
            "run".to_string(),
            "--rm".to_string(),
            "--network".to_string(),
            "none".to_string(),
            "--user".to_string(),
            "0:0".to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--cap-add".to_string(),
            "CHOWN".to_string(),
            "--cap-add".to_string(),
            "DAC_OVERRIDE".to_string(),
            "--cap-add".to_string(),
            "FOWNER".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            super::seccomp_option(),
            "--read-only".to_string(),
            "--pids-limit".to_string(),
            "32".to_string(),
            "--memory".to_string(),
            "64m".to_string(),
            "--memory-swap".to_string(),
            "64m".to_string(),
            "--cpus".to_string(),
            "0.250".to_string(),
            "--entrypoint".to_string(),
            "/bin/sh".to_string(),
            "--mount".to_string(),
            format!("type=volume,src={},dst={OWNER_VOLUME_MOUNT}", self.volume_name),
            self.image.to_string(),
            "-c".to_string(),
            "set -eu; umask 077; mkdir -p /owner/workspaces /owner/runtime /owner/home; chown 0:0 /owner/workspaces /owner/runtime /owner/home; chmod 0700 /owner/workspaces /owner/runtime /owner/home; chown -R 10001:10001 /owner/workspaces /owner/runtime /owner/home".to_string(),
        ]
    }
}

pub(super) struct RuntimeSnapshotArchivePlan<'a> {
    volume_name: &'a str,
    image: &'a str,
}

impl<'a> RuntimeSnapshotArchivePlan<'a> {
    pub(super) fn new(volume_name: &'a str, image: &'a str) -> Self {
        Self { volume_name, image }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        vec![
            "run".to_string(),
            "--rm".to_string(),
            "--network".to_string(),
            "none".to_string(),
            "--user".to_string(),
            RUNTIME_UID_GID.to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            super::seccomp_option(),
            "--read-only".to_string(),
            "--pids-limit".to_string(),
            "32".to_string(),
            "--memory".to_string(),
            "64m".to_string(),
            "--memory-swap".to_string(),
            "64m".to_string(),
            "--cpus".to_string(),
            "0.250".to_string(),
            "--entrypoint".to_string(),
            "/bin/tar".to_string(),
            "--mount".to_string(),
            format!(
                "type=volume,src={},dst={OWNER_VOLUME_MOUNT},readonly",
                self.volume_name
            ),
            self.image.to_string(),
            "-C".to_string(),
            OWNER_VOLUME_MOUNT.to_string(),
            "--exclude=runtime".to_string(),
            "--exclude=home/.codex".to_string(),
            "--exclude=home/.cache".to_string(),
            "--exclude=home/.aws".to_string(),
            "--exclude=home/.ssh".to_string(),
            "--exclude=home/.netrc".to_string(),
            "--exclude=*.token".to_string(),
            "-cf".to_string(),
            "-".to_string(),
            "workspaces".to_string(),
            "home".to_string(),
        ]
    }
}

/// Restricted cleanup helper plan for space-locked personal volumes (Q04).
/// Runs non-root, read-only rootfs, no network, dropped capabilities, and only
/// targets fixed allowlisted cache/temp subdirectories without starting a shell.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct RuntimeVolumeCleanupPlan<'a> {
    volume_name: &'a str,
    image: &'a str,
    dry_run: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
impl<'a> RuntimeVolumeCleanupPlan<'a> {
    pub(super) fn new(volume_name: &'a str, image: &'a str, dry_run: bool) -> Self {
        Self {
            volume_name,
            image,
            dry_run,
        }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        let script = if self.dry_run {
            "set -eu; for p in /owner/home/.cache /owner/home/tmp /owner/workspaces/*/.pytest_cache /owner/workspaces/*/.ruff_cache /owner/workspaces/*/.turbo /owner/workspaces/*/coverage; do [ -e \"$p\" ] && [ ! -L \"$p\" ] && du -sk \"$p\" || true; done"
        } else {
            "set -eu; for p in /owner/home/.cache /owner/home/tmp /owner/workspaces/*/.pytest_cache /owner/workspaces/*/.ruff_cache /owner/workspaces/*/.turbo /owner/workspaces/*/coverage; do [ -e \"$p\" ] && [ ! -L \"$p\" ] && rm -rf -- \"$p\" || true; done"
        };
        vec![
            "run".to_string(),
            "--rm".to_string(),
            "--pull=never".to_string(),
            "--network".to_string(),
            "none".to_string(),
            "--user".to_string(),
            RUNTIME_UID_GID.to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            super::seccomp_option(),
            "--read-only".to_string(),
            "--pids-limit".to_string(),
            "32".to_string(),
            "--memory".to_string(),
            "64m".to_string(),
            "--memory-swap".to_string(),
            "64m".to_string(),
            "--cpus".to_string(),
            "0.250".to_string(),
            "--mount".to_string(),
            format!("type=volume,src={},dst={OWNER_VOLUME_MOUNT}", self.volume_name),
            "--entrypoint".to_string(),
            "/bin/sh".to_string(),
            self.image.to_string(),
            "-c".to_string(),
            script.to_string(),
        ]
    }
}

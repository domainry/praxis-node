use super::plans::RuntimeWorkload;
use super::{EGRESS_BROKER_CONTAINER, EGRESS_PROXY_PORT};
use anyhow::{Context, Result, ensure};
use praxis_protocol::RuntimeResources;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

#[derive(Deserialize)]
pub(super) struct DockerNetworkInspection {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Driver")]
    driver: String,
    #[serde(rename = "Internal")]
    internal: bool,
    #[serde(rename = "Attachable")]
    attachable: bool,
    #[serde(rename = "Ingress")]
    ingress: bool,
    #[serde(rename = "EnableIPv6")]
    enable_ipv6: bool,
    #[serde(rename = "Labels", default)]
    labels: BTreeMap<String, String>,
    #[serde(rename = "Options", default)]
    options: BTreeMap<String, String>,
    #[serde(rename = "Containers", default)]
    containers: BTreeMap<String, DockerNetworkContainer>,
}

impl DockerNetworkInspection {
    pub(super) fn parse(raw: &str, context: &'static str) -> Result<Self> {
        serde_json::from_str(raw).context(context)
    }

    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn into_id(self) -> String {
        self.id
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn driver(&self) -> &str {
        &self.driver
    }

    pub(super) fn is_internal(&self) -> bool {
        self.internal
    }

    pub(super) fn is_attachable(&self) -> bool {
        self.attachable
    }

    pub(super) fn is_ingress(&self) -> bool {
        self.ingress
    }

    pub(super) fn ipv6_enabled(&self) -> bool {
        self.enable_ipv6
    }

    pub(super) fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    pub(super) fn options(&self) -> &BTreeMap<String, String> {
        &self.options
    }

    pub(super) fn containers(&self) -> &BTreeMap<String, DockerNetworkContainer> {
        &self.containers
    }

    pub(super) fn has_container(&self, name: &str) -> bool {
        self.containers
            .values()
            .any(|container| container.name == name)
    }

    pub(super) fn container_ipv4(&self, name: &str) -> Result<IpAddr> {
        self.containers
            .values()
            .find(|container| container.name == name)
            .context("Runtime network has no Runtime address")?
            .ipv4_address
            .split_once('/')
            .map(|(address, _)| address)
            .unwrap_or_default()
            .parse::<IpAddr>()
            .context("Runtime network address is invalid")
    }

    pub(super) fn egress_proxy_url(&self) -> Result<String> {
        let mut brokers = self
            .containers
            .values()
            .filter(|container| container.name == EGRESS_BROKER_CONTAINER);
        let broker = brokers
            .next()
            .context("Runtime network has no Egress Broker")?;
        ensure!(
            brokers.next().is_none(),
            "Runtime network has multiple Egress Broker attachments"
        );
        let (address, prefix) = broker
            .ipv4_address
            .split_once('/')
            .context("Runtime Egress Broker has no IPv4 network prefix")?;
        let address = address
            .parse::<Ipv4Addr>()
            .context("Runtime Egress Broker IPv4 address is invalid")?;
        let prefix = prefix
            .parse::<u8>()
            .context("Runtime Egress Broker IPv4 prefix is invalid")?;
        ensure!(
            address.is_private() && (1..=32).contains(&prefix),
            "Runtime Egress Broker must use a private IPv4 address"
        );
        Ok(format!("http://{address}:{EGRESS_PROXY_PORT}"))
    }
}

#[derive(Deserialize)]
pub(super) struct DockerNetworkContainer {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "IPv4Address", default)]
    ipv4_address: String,
}

impl DockerNetworkContainer {
    pub(super) fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Deserialize)]
pub(super) struct DockerContainerInspection {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Config")]
    config: DockerContainerConfig,
    #[serde(rename = "HostConfig")]
    host_config: DockerContainerHostConfig,
    #[serde(rename = "State")]
    state: DockerContainerState,
    #[serde(rename = "NetworkSettings")]
    network_settings: DockerContainerNetworkSettings,
    #[serde(rename = "Mounts", default)]
    mounts: Vec<DockerContainerMount>,
    #[serde(rename = "Args", default)]
    args: Vec<String>,
}

impl DockerContainerInspection {
    pub(super) fn parse(raw: &str, context: &'static str) -> Result<Self> {
        serde_json::from_str(raw).context(context)
    }

    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn into_id(self) -> String {
        self.id
    }

    pub(super) fn trimmed_name(&self) -> &str {
        self.name.trim_start_matches('/')
    }

    pub(super) fn config(&self) -> &DockerContainerConfig {
        &self.config
    }

    pub(super) fn host_config(&self) -> &DockerContainerHostConfig {
        &self.host_config
    }

    pub(super) fn state(&self) -> &DockerContainerState {
        &self.state
    }

    pub(super) fn network_settings(&self) -> &DockerContainerNetworkSettings {
        &self.network_settings
    }

    pub(super) fn mounts(&self) -> &[DockerContainerMount] {
        &self.mounts
    }

    pub(super) fn args(&self) -> &[String] {
        &self.args
    }
}

#[derive(Deserialize)]
pub(super) struct DockerContainerState {
    #[cfg(target_os = "linux")]
    #[serde(rename = "Pid", default)]
    pub(super) pid: u32,
    #[serde(rename = "Running")]
    running: bool,
    #[serde(rename = "StartedAt")]
    started_at: String,
}

impl DockerContainerState {
    pub(super) fn is_running(&self) -> bool {
        self.running
    }

    pub(super) fn started_at(&self) -> &str {
        &self.started_at
    }
}

#[derive(Deserialize)]
pub(super) struct DockerContainerNetworkSettings {
    #[serde(rename = "Ports", default)]
    ports: BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    #[serde(rename = "Networks", default)]
    networks: BTreeMap<String, serde_json::Value>,
}

impl DockerContainerNetworkSettings {
    pub(super) fn ports(&self) -> &BTreeMap<String, Option<Vec<DockerPortBinding>>> {
        &self.ports
    }

    pub(super) fn networks(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.networks
    }
}

#[derive(Deserialize)]
pub(super) struct DockerImageConfig {
    #[serde(rename = "Env", default)]
    environment: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
}

impl DockerImageConfig {
    pub(super) fn parse(raw: &str) -> Result<Self> {
        serde_json::from_str(raw).context("Runtime image configuration inspection is invalid")
    }

    pub(super) fn defaults(&self) -> RuntimeImageDefaults<'_> {
        RuntimeImageDefaults::new(
            self.environment.as_deref().unwrap_or(&[]),
            self.entrypoint.as_deref().unwrap_or(&[]),
            self.cmd.as_deref().unwrap_or(&[]),
        )
    }
}

#[derive(Deserialize)]
pub(super) struct DockerContainerConfig {
    #[serde(rename = "User")]
    user: String,
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "WorkingDir")]
    working_dir: String,
    #[serde(rename = "Labels", default)]
    labels: BTreeMap<String, String>,
    #[serde(rename = "Env", default)]
    environment: Vec<String>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
}

impl DockerContainerConfig {
    pub(super) fn user(&self) -> &str {
        &self.user
    }

    pub(super) fn image(&self) -> &str {
        &self.image
    }

    pub(super) fn working_dir(&self) -> &str {
        &self.working_dir
    }

    pub(super) fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    pub(super) fn environment(&self) -> &[String] {
        &self.environment
    }

    pub(super) fn entrypoint(&self) -> Option<&[String]> {
        self.entrypoint.as_deref()
    }

    pub(super) fn cmd(&self) -> Option<&[String]> {
        self.cmd.as_deref()
    }
}

#[derive(Deserialize)]
pub(super) struct DockerContainerHostConfig {
    #[serde(rename = "Privileged")]
    privileged: bool,
    #[serde(rename = "ReadonlyRootfs")]
    readonly_rootfs: bool,
    #[serde(rename = "AutoRemove")]
    auto_remove: bool,
    #[serde(rename = "Init")]
    init: Option<bool>,
    #[serde(rename = "PidMode")]
    pid_mode: String,
    #[serde(rename = "IpcMode")]
    ipc_mode: String,
    #[serde(rename = "UTSMode")]
    uts_mode: String,
    #[serde(rename = "CgroupnsMode")]
    cgroupns_mode: String,
    #[serde(rename = "NetworkMode")]
    network_mode: String,
    #[serde(rename = "Dns", default)]
    dns: Option<Vec<String>>,
    #[serde(rename = "DnsSearch", default)]
    dns_search: Option<Vec<String>>,
    #[serde(rename = "DnsOptions", default)]
    dns_options: Option<Vec<String>>,
    #[serde(rename = "CapAdd", default)]
    cap_add: Option<Vec<String>>,
    #[serde(rename = "CapDrop", default)]
    cap_drop: Option<Vec<String>>,
    #[serde(rename = "SecurityOpt", default)]
    security_opt: Option<Vec<String>>,
    #[serde(rename = "Devices", default)]
    devices: Vec<serde_json::Value>,
    #[serde(rename = "DeviceRequests", default)]
    device_requests: Option<Vec<serde_json::Value>>,
    #[serde(rename = "Binds", default)]
    binds: Option<Vec<String>>,
    #[serde(rename = "Mounts", default)]
    mounts: Vec<DockerMountSpec>,
    #[serde(rename = "Links", default)]
    links: Option<Vec<String>>,
    #[serde(rename = "VolumesFrom", default)]
    volumes_from: Option<Vec<String>>,
    #[serde(rename = "ExtraHosts", default)]
    extra_hosts: Option<Vec<String>>,
    #[serde(rename = "Sysctls", default)]
    sysctls: Option<BTreeMap<String, String>>,
    #[serde(rename = "Tmpfs", default)]
    tmpfs: Option<BTreeMap<String, String>>,
    #[serde(rename = "PortBindings", default)]
    port_bindings: BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    #[serde(rename = "RestartPolicy")]
    restart_policy: DockerRestartPolicy,
    #[serde(rename = "LogConfig")]
    log_config: DockerLogConfig,
    #[serde(rename = "Memory")]
    memory: i64,
    #[serde(rename = "MemorySwap")]
    memory_swap: i64,
    #[serde(rename = "NanoCpus")]
    nano_cpus: i64,
    #[serde(rename = "CpusetCpus", default)]
    pub(super) cpu_set: String,
    #[serde(rename = "PidsLimit")]
    pids_limit: Option<i64>,
    #[serde(rename = "Ulimits", default)]
    ulimits: Option<Vec<DockerUlimit>>,
}

impl DockerContainerHostConfig {
    pub(super) fn is_privileged(&self) -> bool {
        self.privileged
    }

    pub(super) fn is_readonly_rootfs(&self) -> bool {
        self.readonly_rootfs
    }

    pub(super) fn is_auto_remove(&self) -> bool {
        self.auto_remove
    }

    pub(super) fn init(&self) -> Option<bool> {
        self.init
    }

    pub(super) fn pid_mode(&self) -> &str {
        &self.pid_mode
    }

    pub(super) fn ipc_mode(&self) -> &str {
        &self.ipc_mode
    }

    pub(super) fn uts_mode(&self) -> &str {
        &self.uts_mode
    }

    pub(super) fn cgroupns_mode(&self) -> &str {
        &self.cgroupns_mode
    }

    pub(super) fn network_mode(&self) -> &str {
        &self.network_mode
    }

    pub(super) fn dns(&self) -> Option<&[String]> {
        self.dns.as_deref()
    }

    pub(super) fn dns_search(&self) -> Option<&[String]> {
        self.dns_search.as_deref()
    }

    pub(super) fn dns_options(&self) -> Option<&[String]> {
        self.dns_options.as_deref()
    }

    pub(super) fn cap_add(&self) -> Option<&[String]> {
        self.cap_add.as_deref()
    }

    pub(super) fn cap_drop(&self) -> Option<&[String]> {
        self.cap_drop.as_deref()
    }

    pub(super) fn security_opt(&self) -> Option<&[String]> {
        self.security_opt.as_deref()
    }

    pub(super) fn devices(&self) -> &[serde_json::Value] {
        &self.devices
    }

    pub(super) fn device_requests(&self) -> Option<&[serde_json::Value]> {
        self.device_requests.as_deref()
    }

    pub(super) fn binds(&self) -> Option<&[String]> {
        self.binds.as_deref()
    }

    pub(super) fn mounts(&self) -> &[DockerMountSpec] {
        &self.mounts
    }

    pub(super) fn links(&self) -> Option<&[String]> {
        self.links.as_deref()
    }

    pub(super) fn volumes_from(&self) -> Option<&[String]> {
        self.volumes_from.as_deref()
    }

    pub(super) fn extra_hosts(&self) -> Option<&[String]> {
        self.extra_hosts.as_deref()
    }

    pub(super) fn sysctls(&self) -> Option<&BTreeMap<String, String>> {
        self.sysctls.as_ref()
    }

    pub(super) fn tmpfs(&self) -> Option<&BTreeMap<String, String>> {
        self.tmpfs.as_ref()
    }

    pub(super) fn port_bindings(&self) -> &BTreeMap<String, Option<Vec<DockerPortBinding>>> {
        &self.port_bindings
    }

    pub(super) fn restart_policy_name(&self) -> &str {
        &self.restart_policy.name
    }

    pub(super) fn log_config(&self) -> &DockerLogConfig {
        &self.log_config
    }

    pub(super) fn memory(&self) -> i64 {
        self.memory
    }

    pub(super) fn memory_swap(&self) -> i64 {
        self.memory_swap
    }

    pub(super) fn nano_cpus(&self) -> i64 {
        self.nano_cpus
    }

    pub(super) fn pids_limit(&self) -> Option<i64> {
        self.pids_limit
    }

    pub(super) fn ulimits(&self) -> Option<&[DockerUlimit]> {
        self.ulimits.as_deref()
    }
}

#[derive(Deserialize)]
pub(super) struct DockerMountSpec {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Target")]
    target: String,
    #[serde(rename = "ReadOnly", default)]
    read_only: bool,
    #[serde(rename = "VolumeOptions", default)]
    volume_options: Option<DockerVolumeOptions>,
}

impl DockerMountSpec {
    pub(super) fn kind(&self) -> &str {
        &self.kind
    }

    pub(super) fn source(&self) -> &str {
        &self.source
    }

    pub(super) fn target(&self) -> &str {
        &self.target
    }

    pub(super) fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub(super) fn volume_subpath(&self) -> Option<&str> {
        self.volume_options
            .as_ref()
            .map(|options| options.subpath.as_str())
    }

    pub(super) fn has_volume_options(&self) -> bool {
        self.volume_options.is_some()
    }
}

#[derive(Deserialize)]
struct DockerVolumeOptions {
    #[serde(rename = "Subpath", default)]
    subpath: String,
}

#[derive(Deserialize)]
pub(super) struct DockerPortBinding {
    #[serde(rename = "HostIp")]
    host_ip: String,
    #[serde(rename = "HostPort")]
    host_port: String,
}

impl DockerPortBinding {
    pub(super) fn host_ip(&self) -> &str {
        &self.host_ip
    }

    pub(super) fn host_port(&self) -> &str {
        &self.host_port
    }
}

#[derive(Deserialize)]
struct DockerRestartPolicy {
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Deserialize)]
pub(super) struct DockerLogConfig {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Config", default)]
    config: BTreeMap<String, String>,
}

impl DockerLogConfig {
    pub(super) fn kind(&self) -> &str {
        &self.kind
    }

    pub(super) fn config(&self) -> &BTreeMap<String, String> {
        &self.config
    }
}

#[derive(Deserialize)]
pub(super) struct DockerUlimit {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Soft")]
    soft: i64,
    #[serde(rename = "Hard")]
    hard: i64,
}

impl DockerUlimit {
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn soft(&self) -> i64 {
        self.soft
    }

    pub(super) fn hard(&self) -> i64 {
        self.hard
    }
}

#[derive(Deserialize)]
pub(super) struct DockerContainerMount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "RW")]
    read_write: bool,
}

impl DockerContainerMount {
    pub(super) fn kind(&self) -> &str {
        &self.kind
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn source(&self) -> &str {
        &self.source
    }

    pub(super) fn destination(&self) -> &str {
        &self.destination
    }

    pub(super) fn is_read_write(&self) -> bool {
        self.read_write
    }
}

#[derive(Clone, Copy)]
pub(super) struct RuntimeImageDefaults<'a> {
    environment: &'a [String],
    entrypoint: &'a [String],
    cmd: &'a [String],
}

impl<'a> RuntimeImageDefaults<'a> {
    pub(super) fn new(
        environment: &'a [String],
        entrypoint: &'a [String],
        cmd: &'a [String],
    ) -> Self {
        Self {
            environment,
            entrypoint,
            cmd,
        }
    }

    pub(super) fn environment(&self) -> &'a [String] {
        self.environment
    }

    pub(super) fn entrypoint(&self) -> &'a [String] {
        self.entrypoint
    }

    pub(super) fn cmd(&self) -> &'a [String] {
        self.cmd
    }
}

pub(super) struct RuntimeContainerExpectation<'a> {
    workload: RuntimeWorkload<'a>,
    image: &'a str,
    resources: &'a RuntimeResources,
    pub(super) cpu_set: &'a [i64],
    bind_address: IpAddr,
    egress_proxy_url: &'a str,
    image_defaults: RuntimeImageDefaults<'a>,
    admission_trust_bundle_file: Option<&'a Path>,
    development_gateway_container: Option<&'a str>,
    development_git_broker_container: Option<&'a str>,
}

impl<'a> RuntimeContainerExpectation<'a> {
    pub(super) fn new(
        workload: RuntimeWorkload<'a>,
        image: &'a str,
        resources: &'a RuntimeResources,
        cpu_set: &'a [i64],
        bind_address: IpAddr,
        egress_proxy_url: &'a str,
        image_defaults: RuntimeImageDefaults<'a>,
    ) -> Self {
        Self {
            workload,
            image,
            resources,
            cpu_set,
            bind_address,
            egress_proxy_url,
            image_defaults,
            admission_trust_bundle_file: None,
            development_gateway_container: None,
            development_git_broker_container: None,
        }
    }

    pub(super) fn with_admission_trust_bundle_file(mut self, path: Option<&'a Path>) -> Self {
        self.admission_trust_bundle_file = path;
        self
    }

    pub(super) fn with_development_gateway_container(mut self, container: Option<&'a str>) -> Self {
        self.development_gateway_container = container;
        self
    }

    pub(super) fn with_development_git_broker_container(
        mut self,
        container: Option<&'a str>,
    ) -> Self {
        self.development_git_broker_container = container;
        self
    }

    pub(super) fn workload(&self) -> RuntimeWorkload<'a> {
        self.workload
    }

    pub(super) fn image(&self) -> &'a str {
        self.image
    }

    pub(super) fn resources(&self) -> &'a RuntimeResources {
        self.resources
    }

    pub(super) fn bind_address(&self) -> IpAddr {
        self.bind_address
    }

    pub(super) fn egress_proxy_url(&self) -> &'a str {
        self.egress_proxy_url
    }

    pub(super) fn image_defaults(&self) -> RuntimeImageDefaults<'a> {
        self.image_defaults
    }

    pub(super) fn admission_trust_bundle_file(&self) -> Option<&'a Path> {
        self.admission_trust_bundle_file
    }

    pub(super) fn development_gateway_container(&self) -> Option<&'a str> {
        self.development_gateway_container
    }

    pub(super) fn development_git_broker_container(&self) -> Option<&'a str> {
        self.development_git_broker_container
    }
}

pub(super) struct RuntimeNetworkExpectation<'a> {
    name: &'a str,
    runtime_owner_key: &'a str,
    runtime_id: &'a str,
    host_binding: IpAddr,
    container_name: &'a str,
    development_identity_container: Option<&'a str>,
    development_gateway_container: Option<&'a str>,
    development_git_broker_container: Option<&'a str>,
}

impl<'a> RuntimeNetworkExpectation<'a> {
    pub(super) fn new(
        name: &'a str,
        runtime_owner_key: &'a str,
        runtime_id: &'a str,
        host_binding: IpAddr,
        container_name: &'a str,
    ) -> Self {
        Self {
            name,
            runtime_owner_key,
            runtime_id,
            host_binding,
            container_name,
            development_identity_container: None,
            development_gateway_container: None,
            development_git_broker_container: None,
        }
    }

    pub(super) fn with_development_identity_container(
        mut self,
        container: Option<&'a str>,
    ) -> Self {
        self.development_identity_container = container;
        self
    }

    pub(super) fn with_development_gateway_container(mut self, container: Option<&'a str>) -> Self {
        self.development_gateway_container = container;
        self
    }

    pub(super) fn with_development_git_broker_container(
        mut self,
        container: Option<&'a str>,
    ) -> Self {
        self.development_git_broker_container = container;
        self
    }

    pub(super) fn name(&self) -> &'a str {
        self.name
    }

    pub(super) fn runtime_owner_key(&self) -> &'a str {
        self.runtime_owner_key
    }

    pub(super) fn runtime_id(&self) -> &'a str {
        self.runtime_id
    }

    pub(super) fn host_binding(&self) -> IpAddr {
        self.host_binding
    }

    pub(super) fn container_name(&self) -> &'a str {
        self.container_name
    }

    pub(super) fn development_identity_container(&self) -> Option<&'a str> {
        self.development_identity_container
    }

    pub(super) fn development_gateway_container(&self) -> Option<&'a str> {
        self.development_gateway_container
    }

    pub(super) fn development_git_broker_container(&self) -> Option<&'a str> {
        self.development_git_broker_container
    }
}

use super::network::{canonical_hostname, valid_identifier, valid_runtime_source_ip};
use super::{
    MANAGED_POLICY_MILLIS, MANAGED_RUNTIME_TUNNELS, MANAGED_TUNNEL_BYTES, MANAGED_TUNNEL_SECONDS,
    MAX_CAPABILITY_MILLIS, MAX_DESTINATIONS, MAX_POLICY_BYTES, MAX_RUNTIME_POLICIES,
    MAX_RUNTIME_TUNNELS, MAX_TUNNEL_BYTES, MAX_TUNNEL_SECONDS, RESPONSE_BAD_GATEWAY,
    RESPONSE_BAD_REQUEST, RESPONSE_FORBIDDEN, RESPONSE_TOO_MANY_REQUESTS, RESPONSE_UNAVAILABLE,
    now_unix_millis,
};
use crate::egress_security::{EgressDenialReason, EgressSecurityEvent};
use crate::secure_file;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub(super) enum PolicyFileAccess {
    Private,
    PublicReadOnly,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyDocument {
    version: u32,
    runtimes: Vec<RuntimePolicyDocument>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimePolicyDocument {
    runtime_id: String,
    source_ips: Vec<IpAddr>,
    issued_at_unix_millis: i64,
    expires_at_unix_millis: i64,
    max_tunnel_seconds: u64,
    max_tunnel_bytes: u64,
    max_concurrent_tunnels: usize,
    destinations: Vec<DestinationDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DestinationDocument {
    host: String,
    port: u16,
}

#[derive(Debug, Clone)]
pub struct RuntimeEgressGrant {
    runtime_id: String,
    source_ip: IpAddr,
}

impl RuntimeEgressGrant {
    pub fn new(runtime_id: &str, source_ip: IpAddr) -> Result<Self> {
        ensure!(
            valid_identifier(runtime_id),
            "Runtime egress identity is invalid"
        );
        ensure!(
            valid_runtime_source_ip(source_ip),
            "Runtime egress source IP is invalid"
        );
        Ok(Self {
            runtime_id: runtime_id.to_string(),
            source_ip,
        })
    }
}

pub struct EgressPolicyStore {
    path: PathBuf,
    destinations: Vec<DestinationDocument>,
}

impl EgressPolicyStore {
    pub(crate) fn validate_destinations(destinations: &[String]) -> Result<BTreeSet<String>> {
        ensure!(
            !destinations.is_empty() && destinations.len() <= MAX_DESTINATIONS,
            "Runtime egress destination count is invalid"
        );
        let mut unique = BTreeSet::new();
        for destination in destinations {
            let host = canonical_hostname(destination)
                .context("Runtime egress destination hostname is invalid")?;
            ensure!(unique.insert(host), "duplicate Runtime egress destination");
        }
        Ok(unique)
    }

    pub fn open(data_dir: &Path, destinations: &[String]) -> Result<Self> {
        let unique = Self::validate_destinations(destinations)?;
        let directory = data_dir.join("egress");
        secure_file::prepare_private_directory(&directory, "Runtime egress directory")?;
        let directory = directory.canonicalize()?;
        let store = Self {
            path: directory.join("policy.json"),
            destinations: unique
                .into_iter()
                .map(|host| DestinationDocument { host, port: 443 })
                .collect(),
        };
        store.replace(&[])?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn replace(&self, grants: &[RuntimeEgressGrant]) -> Result<()> {
        ensure!(
            grants.len() <= MAX_RUNTIME_POLICIES,
            "Runtime egress policy count is invalid"
        );
        let issued_at_unix_millis = now_unix_millis();
        let expires_at_unix_millis = issued_at_unix_millis + MANAGED_POLICY_MILLIS;
        let document = PolicyDocument {
            version: 1,
            runtimes: grants
                .iter()
                .map(|grant| RuntimePolicyDocument {
                    runtime_id: grant.runtime_id.clone(),
                    source_ips: vec![grant.source_ip],
                    issued_at_unix_millis,
                    expires_at_unix_millis,
                    max_tunnel_seconds: MANAGED_TUNNEL_SECONDS,
                    max_tunnel_bytes: MANAGED_TUNNEL_BYTES,
                    max_concurrent_tunnels: MANAGED_RUNTIME_TUNNELS,
                    destinations: self.destinations.clone(),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&document)?;
        secure_file::replace_private_file(
            &self.path,
            "Runtime egress policy",
            &bytes,
            MAX_POLICY_BYTES,
        )
    }
}

pub(super) struct ConnectRequest {
    host: String,
    port: u16,
    buffered_tunnel_bytes: Vec<u8>,
}

impl ConnectRequest {
    pub(super) fn new(host: String, port: u16, buffered_tunnel_bytes: Vec<u8>) -> Self {
        Self {
            host,
            port,
            buffered_tunnel_bytes,
        }
    }
}

pub(super) struct AuthorizedConnect {
    runtime_id: String,
    host: String,
    port: u16,
    tunnel_timeout: Duration,
    max_tunnel_bytes: u64,
    max_concurrent_tunnels: usize,
    buffered_tunnel_bytes: Vec<u8>,
}

impl AuthorizedConnect {
    pub(super) fn runtime_id(&self) -> &str {
        &self.runtime_id
    }

    pub(super) fn host(&self) -> &str {
        &self.host
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }

    pub(super) fn tunnel_timeout(&self) -> Duration {
        self.tunnel_timeout
    }

    pub(super) fn max_tunnel_bytes(&self) -> u64 {
        self.max_tunnel_bytes
    }

    pub(super) fn max_concurrent_tunnels(&self) -> usize {
        self.max_concurrent_tunnels
    }

    pub(super) fn buffered_tunnel_bytes(&self) -> &[u8] {
        &self.buffered_tunnel_bytes
    }
}

#[derive(Debug, Clone)]
pub(super) struct Rejection {
    response: &'static [u8],
    event: EgressSecurityEvent,
}

impl Rejection {
    pub(super) const fn bad_request(reason: EgressDenialReason) -> Self {
        Self {
            response: RESPONSE_BAD_REQUEST,
            event: EgressSecurityEvent::denied(reason),
        }
    }

    pub(super) const fn forbidden(reason: EgressDenialReason) -> Self {
        Self {
            response: RESPONSE_FORBIDDEN,
            event: EgressSecurityEvent::denied(reason),
        }
    }

    pub(super) const fn bad_gateway(reason: EgressDenialReason) -> Self {
        Self {
            response: RESPONSE_BAD_GATEWAY,
            event: EgressSecurityEvent::denied(reason),
        }
    }

    pub(super) const fn unavailable(reason: EgressDenialReason) -> Self {
        Self {
            response: RESPONSE_UNAVAILABLE,
            event: EgressSecurityEvent::denied(reason),
        }
    }

    pub(super) const fn too_many_requests(reason: EgressDenialReason) -> Self {
        Self {
            response: RESPONSE_TOO_MANY_REQUESTS,
            event: EgressSecurityEvent::denied(reason),
        }
    }

    pub(super) fn with_runtime(mut self, runtime_id: &str) -> Self {
        self.event = self.event.with_runtime(runtime_id);
        self
    }

    pub(super) fn with_destination(mut self, host: &str, port: u16) -> Self {
        self.event = self.event.with_destination(host, port);
        self
    }

    #[cfg(test)]
    pub(super) fn response(&self) -> &'static [u8] {
        self.response
    }

    pub(super) fn into_parts(self) -> (&'static [u8], EgressSecurityEvent) {
        (self.response, self.event)
    }
}

pub(super) struct PolicySet {
    runtimes: Vec<RuntimePolicy>,
}

pub(super) struct RuntimePolicy {
    runtime_id: String,
    source_ips: BTreeSet<IpAddr>,
    issued_at_unix_millis: i64,
    expires_at_unix_millis: i64,
    max_tunnel_seconds: u64,
    max_tunnel_bytes: u64,
    max_concurrent_tunnels: usize,
    destinations: BTreeSet<(String, u16)>,
}

impl PolicySet {
    pub(super) fn load(path: &Path, access: PolicyFileAccess) -> Result<Self> {
        match access {
            PolicyFileAccess::Private => {
                let raw = secure_file::read_private_string(
                    path,
                    "Runtime egress policy",
                    MAX_POLICY_BYTES,
                )?;
                Self::parse(&raw)
            }
            PolicyFileAccess::PublicReadOnly => {
                let raw = secure_file::read_public_bytes(
                    path,
                    "Runtime egress policy",
                    MAX_POLICY_BYTES,
                )?;
                let raw =
                    std::str::from_utf8(&raw).context("Runtime egress policy must be UTF-8")?;
                Self::parse(raw)
            }
        }
    }

    pub(super) fn parse(raw: &str) -> Result<Self> {
        let document: PolicyDocument =
            serde_json::from_str(raw).context("Runtime egress policy is invalid")?;
        ensure!(
            document.version == 1,
            "unsupported Runtime egress policy version"
        );
        ensure!(
            document.runtimes.len() <= MAX_RUNTIME_POLICIES,
            "Runtime egress policy count is invalid"
        );
        let mut runtime_ids = HashSet::new();
        let mut source_ips = HashSet::new();
        let mut runtimes = Vec::with_capacity(document.runtimes.len());
        for policy in document.runtimes {
            ensure!(
                valid_identifier(&policy.runtime_id),
                "Runtime egress identity is invalid"
            );
            ensure!(
                runtime_ids.insert(policy.runtime_id.clone()),
                "duplicate Runtime egress policy"
            );
            ensure!(
                !policy.source_ips.is_empty()
                    && policy.source_ips.len() <= 8
                    && policy.source_ips.iter().all(|address| {
                        valid_runtime_source_ip(*address) && source_ips.insert(*address)
                    }),
                "Runtime egress source IP is invalid or shared"
            );
            ensure!(
                policy.issued_at_unix_millis >= 0
                    && policy.expires_at_unix_millis > policy.issued_at_unix_millis
                    && policy
                        .expires_at_unix_millis
                        .saturating_sub(policy.issued_at_unix_millis)
                        <= MAX_CAPABILITY_MILLIS,
                "Runtime egress capability lifetime is invalid"
            );
            ensure!(
                policy.max_tunnel_seconds > 0 && policy.max_tunnel_seconds <= MAX_TUNNEL_SECONDS,
                "Runtime egress tunnel lifetime is invalid"
            );
            ensure!(
                policy.max_tunnel_bytes > 0 && policy.max_tunnel_bytes <= MAX_TUNNEL_BYTES,
                "Runtime egress tunnel byte limit is invalid"
            );
            ensure!(
                policy.max_concurrent_tunnels > 0
                    && policy.max_concurrent_tunnels <= MAX_RUNTIME_TUNNELS,
                "Runtime egress connection limit is invalid"
            );
            ensure!(
                !policy.destinations.is_empty() && policy.destinations.len() <= MAX_DESTINATIONS,
                "Runtime egress destinations are invalid"
            );
            let mut destinations = BTreeSet::new();
            for destination in policy.destinations {
                let host = canonical_hostname(&destination.host)
                    .context("Runtime egress destination hostname is invalid")?;
                ensure!(
                    host.parse::<IpAddr>().is_err() && destination.port == 443,
                    "Runtime egress destinations must be HTTPS hostnames"
                );
                ensure!(
                    destinations.insert((host, destination.port)),
                    "duplicate Runtime egress destination"
                );
            }
            runtimes.push(RuntimePolicy {
                runtime_id: policy.runtime_id,
                source_ips: policy.source_ips.into_iter().collect(),
                issued_at_unix_millis: policy.issued_at_unix_millis,
                expires_at_unix_millis: policy.expires_at_unix_millis,
                max_tunnel_seconds: policy.max_tunnel_seconds,
                max_tunnel_bytes: policy.max_tunnel_bytes,
                max_concurrent_tunnels: policy.max_concurrent_tunnels,
                destinations,
            });
        }
        Ok(Self { runtimes })
    }

    pub(super) fn authorize(
        &self,
        request: ConnectRequest,
        source_ip: IpAddr,
        now: i64,
    ) -> std::result::Result<AuthorizedConnect, Rejection> {
        let destination = (&request.host, request.port);
        let policy = self
            .runtimes
            .iter()
            .find(|policy| policy.source_ips.contains(&source_ip))
            .ok_or_else(|| {
                Rejection::forbidden(EgressDenialReason::RuntimeIdentityUnknown)
                    .with_destination(destination.0, destination.1)
            })?;
        policy.authorize(request, now)
    }

    #[cfg(test)]
    pub(super) fn runtime_count(&self) -> usize {
        self.runtimes.len()
    }
}

#[cfg(target_os = "linux")]
impl EgressPolicyStore {
    pub(super) fn member_policy(&self, runtime_id: &str, expires: i64) -> Result<RuntimePolicy> {
        let now = now_unix_millis();
        ensure!(
            valid_identifier(runtime_id) && expires > now,
            "invalid member lease"
        );
        Ok(RuntimePolicy {
            runtime_id: runtime_id.to_owned(),
            source_ips: BTreeSet::new(),
            issued_at_unix_millis: now,
            expires_at_unix_millis: expires,
            max_tunnel_seconds: MANAGED_TUNNEL_SECONDS,
            max_tunnel_bytes: MANAGED_TUNNEL_BYTES,
            max_concurrent_tunnels: MANAGED_RUNTIME_TUNNELS,
            destinations: self
                .destinations
                .iter()
                .map(|d| (d.host.clone(), d.port))
                .collect(),
        })
    }
}

impl RuntimePolicy {
    pub(super) fn authorize(
        &self,
        request: ConnectRequest,
        now: i64,
    ) -> std::result::Result<AuthorizedConnect, Rejection> {
        let policy = self;
        let destination = (&request.host, request.port);
        if now < policy.issued_at_unix_millis {
            return Err(
                Rejection::forbidden(EgressDenialReason::CapabilityNotYetValid)
                    .with_runtime(&policy.runtime_id)
                    .with_destination(destination.0, destination.1),
            );
        }
        if now >= policy.expires_at_unix_millis {
            return Err(Rejection::forbidden(EgressDenialReason::CapabilityExpired)
                .with_runtime(&policy.runtime_id)
                .with_destination(destination.0, destination.1));
        }
        if !policy
            .destinations
            .contains(&(request.host.clone(), request.port))
        {
            return Err(
                Rejection::forbidden(EgressDenialReason::DestinationNotAllowed)
                    .with_runtime(&policy.runtime_id)
                    .with_destination(destination.0, destination.1),
            );
        }
        let remaining_millis =
            u64::try_from(policy.expires_at_unix_millis - now).map_err(|_| {
                Rejection::forbidden(EgressDenialReason::CapabilityExpired)
                    .with_runtime(&policy.runtime_id)
                    .with_destination(destination.0, destination.1)
            })?;
        let policy_millis = policy.max_tunnel_seconds.saturating_mul(1_000);
        Ok(AuthorizedConnect {
            runtime_id: policy.runtime_id.clone(),
            host: request.host,
            port: request.port,
            tunnel_timeout: Duration::from_millis(remaining_millis.min(policy_millis)),
            max_tunnel_bytes: policy.max_tunnel_bytes,
            max_concurrent_tunnels: policy.max_concurrent_tunnels,
            buffered_tunnel_bytes: request.buffered_tunnel_bytes,
        })
    }
}

use crate::secure_file;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::OffsetDateTime;

const MAX_ATTESTATION_BYTES: usize = 256 * 1024;
const MAX_PROTECTED_BRIDGES: usize = 4096;
const ATTESTATION_VERSION: u32 = 2;
const BRIDGE_INTERFACE_PREFIX: &str = "prxrt-";
const MAX_ATTESTATION_LIFETIME_MILLIS: i64 = 120_000;
const MAX_FUTURE_SKEW_MILLIS: i64 = 5_000;
const BRIDGE_WAIT_ATTEMPTS: usize = 90;
const BRIDGE_WAIT_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostFirewallAttestation {
    version: u32,
    enforced: bool,
    bridge_interface_prefix: String,
    protected_bridges: Vec<String>,
    issued_at_unix_millis: i64,
    expires_at_unix_millis: i64,
    ruleset_sha256: String,
    host_input_denied_packets: u64,
    cross_bridge_denied_packets: u64,
}

pub struct HostFirewallObservation {
    protected_bridges: BTreeSet<String>,
    pub host_input_denied_packets: u64,
    pub cross_bridge_denied_packets: u64,
}

#[derive(Clone)]
pub struct HostFirewallVerifier {
    attestation_file: Option<PathBuf>,
}

impl HostFirewallVerifier {
    pub fn new(attestation_file: Option<PathBuf>, required: bool) -> Result<Self> {
        if let Some(path) = attestation_file.as_deref() {
            ensure!(
                path.is_absolute(),
                "Runtime host firewall attestation path must be absolute"
            );
        }
        if required {
            attestation_file.as_deref().context(
                "Linux Control-managed Nodes require a Runtime host firewall attestation",
            )?;
        }
        let verifier = Self { attestation_file };
        verifier.verify_current()?;
        Ok(verifier)
    }

    pub fn verify_current(&self) -> Result<()> {
        if let Some(path) = &self.attestation_file {
            self.read_attestation(path).map(|_| ())
        } else {
            Ok(())
        }
    }

    pub fn observation(&self) -> Result<Option<HostFirewallObservation>> {
        self.attestation_file
            .as_deref()
            .map(|path| self.read_attestation(path))
            .transpose()
    }

    pub async fn wait_for_bridge(&self, bridge_name: &str) -> Result<()> {
        ensure!(
            valid_bridge_name(bridge_name),
            "Runtime bridge interface name is invalid"
        );
        let Some(path) = &self.attestation_file else {
            return Ok(());
        };
        let mut last_error = None;
        for _ in 0..BRIDGE_WAIT_ATTEMPTS {
            match self.read_attestation(path) {
                Ok(observation) if observation.protected_bridges.contains(bridge_name) => {
                    return Ok(());
                }
                Ok(_) => {
                    last_error = Some(anyhow::anyhow!(
                        "Runtime bridge is not protected by the host firewall"
                    ));
                }
                Err(error) => last_error = Some(error),
            }
            tokio::time::sleep(BRIDGE_WAIT_INTERVAL).await;
        }
        Err(last_error
            .unwrap_or_else(|| anyhow::anyhow!("Runtime host firewall attestation is unavailable")))
    }

    fn read_attestation(&self, path: &Path) -> Result<HostFirewallObservation> {
        let bytes = secure_file::read_root_owned_public_bytes(
            path,
            "Runtime host firewall attestation",
            MAX_ATTESTATION_BYTES,
        )?;
        let attestation: HostFirewallAttestation = serde_json::from_slice(&bytes)
            .context("Runtime host firewall attestation is invalid")?;
        validate_attestation(attestation, now_unix_millis())
    }
}

fn validate_attestation(
    attestation: HostFirewallAttestation,
    now_unix_millis: i64,
) -> Result<HostFirewallObservation> {
    ensure!(
        attestation.version == ATTESTATION_VERSION
            && attestation.enforced
            && attestation.bridge_interface_prefix == BRIDGE_INTERFACE_PREFIX,
        "Runtime host firewall attestation policy does not match the Node"
    );
    ensure!(
        attestation.issued_at_unix_millis <= now_unix_millis + MAX_FUTURE_SKEW_MILLIS
            && attestation.expires_at_unix_millis > now_unix_millis
            && attestation.expires_at_unix_millis > attestation.issued_at_unix_millis
            && attestation.expires_at_unix_millis - attestation.issued_at_unix_millis
                <= MAX_ATTESTATION_LIFETIME_MILLIS,
        "Runtime host firewall attestation is stale"
    );
    ensure!(
        valid_sha256(&attestation.ruleset_sha256),
        "Runtime host firewall attestation digest is invalid"
    );
    ensure!(
        attestation.protected_bridges.len() <= MAX_PROTECTED_BRIDGES,
        "Runtime host firewall attestation contains too many bridges"
    );
    let bridge_count = attestation.protected_bridges.len();
    let protected = attestation
        .protected_bridges
        .into_iter()
        .map(|bridge| {
            ensure!(
                valid_bridge_name(&bridge),
                "Runtime host firewall attestation contains an invalid bridge"
            );
            Ok(bridge)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    ensure!(
        protected.len() == bridge_count,
        "Runtime host firewall attestation contains duplicate bridges"
    );
    Ok(HostFirewallObservation {
        protected_bridges: protected,
        host_input_denied_packets: attestation.host_input_denied_packets,
        cross_bridge_denied_packets: attestation.cross_bridge_denied_packets,
    })
}

fn valid_bridge_name(value: &str) -> bool {
    value.len() == 15
        && value.starts_with(BRIDGE_INTERFACE_PREFIX)
        && value[BRIDGE_INTERFACE_PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn now_unix_millis() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{HostFirewallAttestation, validate_attestation};

    const HOST_FIREWALL_SCRIPT: &str = include_str!("../deploy/runtime-firewall.sh");

    fn attestation(now: i64) -> HostFirewallAttestation {
        HostFirewallAttestation {
            version: 2,
            enforced: true,
            bridge_interface_prefix: "prxrt-".to_string(),
            protected_bridges: vec!["prxrt-012345678".to_string()],
            issued_at_unix_millis: now - 1_000,
            expires_at_unix_millis: now + 60_000,
            ruleset_sha256: format!("sha256:{}", "a".repeat(64)),
            host_input_denied_packets: 7,
            cross_bridge_denied_packets: 11,
        }
    }

    #[test]
    fn accepts_current_root_firewall_attestation() {
        let now = 1_000_000;
        let observation = validate_attestation(attestation(now), now).unwrap();
        assert!(observation.protected_bridges.contains("prxrt-012345678"));
        assert_eq!(observation.host_input_denied_packets, 7);
        assert_eq!(observation.cross_bridge_denied_packets, 11);
    }

    #[test]
    fn rejects_stale_or_unprotected_firewall_attestation() {
        let now = 1_000_000;
        let mut stale = attestation(now);
        stale.expires_at_unix_millis = now;
        assert!(validate_attestation(stale, now).is_err());

        let mut invalid = attestation(now);
        invalid.protected_bridges = vec!["docker0".to_string()];
        assert!(validate_attestation(invalid, now).is_err());
    }

    #[test]
    fn rejects_forged_or_ambiguous_firewall_attestation() {
        let now = 1_000_000;

        let mut future = attestation(now);
        future.issued_at_unix_millis = now + 5_001;
        future.expires_at_unix_millis = future.issued_at_unix_millis + 60_000;
        assert!(validate_attestation(future, now).is_err());

        let mut excessive_lifetime = attestation(now);
        excessive_lifetime.expires_at_unix_millis =
            excessive_lifetime.issued_at_unix_millis + 120_001;
        assert!(validate_attestation(excessive_lifetime, now).is_err());

        let mut duplicate = attestation(now);
        duplicate
            .protected_bridges
            .push("prxrt-012345678".to_string());
        assert!(validate_attestation(duplicate, now).is_err());

        let mut invalid_digest = attestation(now);
        invalid_digest.ruleset_sha256 = format!("sha256:{}", "A".repeat(64));
        assert!(validate_attestation(invalid_digest, now).is_err());
    }

    #[test]
    fn root_helper_blocks_host_and_cross_bridge_traffic_before_attesting() {
        for boundary in [
            "runtime_input iifname \\\"$bridge\\\" counter drop",
            "runtime_forward iifname \\\"$bridge\\\" oifname != \\\"$bridge\\\" counter drop",
            "Praxis Runtime cannot reach the Docker host",
            "Praxis Runtime cannot leave its dedicated bridge",
            "\"$nft_bin\" --check -f \"$rules_file\"",
            "hostInputDeniedPackets",
            "crossBridgeDeniedPackets",
            "denial-counters",
        ] {
            assert!(HOST_FIREWALL_SCRIPT.contains(boundary), "{boundary}");
        }
        let apply = HOST_FIREWALL_SCRIPT
            .find("\"$nft_bin\" -f \"$rules_file\"")
            .unwrap();
        let attest = HOST_FIREWALL_SCRIPT
            .find("mv -f \"$attestation_tmp\" \"$attestation_file\"")
            .unwrap();
        assert!(apply < attest);
    }
}

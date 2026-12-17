use super::validation::validate_pinned_image;
use super::{VOLUME_DISK_BYTES_LABEL, VOLUME_OWNER_LABEL, VOLUME_QUOTA_LABEL};
use crate::egress::EgressPolicyStore;
use crate::egress_security::EgressSecurityLocation;
use anyhow::{Context, Result, bail, ensure};
use praxis_protocol::NodeId;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

enum EgressBackend {
    Member { identity_host: String },
    Bridge { image: String },
}

pub struct RuntimeEgressConfig {
    backend: EgressBackend,
    policy: EgressPolicyStore,
    security: EgressSecurityLocation,
}

impl RuntimeEgressConfig {
    fn member_destinations(host: &str, destinations: &mut Vec<String>) -> Result<String> {
        let identity_host = host.to_ascii_lowercase();
        ensure!(
            identity_host.contains('.')
                && !identity_host.ends_with('.')
                && identity_host.trim() == identity_host
                && matches!(url::Host::parse(&identity_host), Ok(url::Host::Domain(ref parsed)) if parsed == &identity_host),
            "pool requires a DNS name for --runtime-identity-host"
        );
        destinations.push(identity_host.clone());
        Ok(identity_host)
    }

    pub fn check_member_egress(host: &str, additional: &str) -> Result<()> {
        let mut destinations: Vec<String> = if additional.is_empty() {
            vec![]
        } else {
            additional.split(',').map(str::to_owned).collect()
        };
        ensure!(
            destinations
                .iter()
                .all(|d| d.is_ascii() && !d.ends_with('.') && d.trim() == d),
            "expected comma-separated hostnames without spaces or trailing dots"
        );
        Self::member_destinations(host, &mut destinations)?;
        EgressPolicyStore::validate_destinations(&destinations)?;
        Ok(())
    }

    pub fn from_args(
        data_dir: &Path,
        node_id: &NodeId,
        broker_image: Option<String>,
        identity_host: Option<String>,
        mut destinations: Vec<String>,
    ) -> Result<Self> {
        let backend = match (node_id.0.starts_with("pool-"), broker_image, identity_host) {
            (true, None, Some(host)) => {
                let identity_host = Self::member_destinations(&host, &mut destinations)?;
                EgressBackend::Member { identity_host }
            }
            (false, Some(image), None) => {
                validate_pinned_image(&image)?;
                EgressBackend::Bridge { image }
            }
            (true, _, _) => bail!("pool requires --runtime-identity-host and no broker image"),
            _ => bail!("bridge requires --runtime-egress-broker-image and no member identity host"),
        };
        Ok(Self {
            backend,
            policy: EgressPolicyStore::open(data_dir, &destinations)?,
            security: EgressSecurityLocation::prepare(data_dir, &node_id.0)?,
        })
    }

    pub fn security_event_spool(&self) -> &Path {
        self.security.directory()
    }

    pub fn node_identity_digest(&self) -> &str {
        self.security.node_identity_digest()
    }

    pub(super) fn broker_image(&self) -> Result<&str> {
        match &self.backend {
            EgressBackend::Bridge { image } => Ok(image),
            EgressBackend::Member { .. } => bail!("member egress cannot use the bridge"),
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn verify_identity_endpoint(&self, endpoint: &str) -> Result<()> {
        let EgressBackend::Member { identity_host } = &self.backend else {
            bail!("member identity host missing");
        };
        // Compare the original spelling too. URL normalization must not hide
        // userinfo, query parameters, encoded paths or dot segments.
        const PATH: &str = "/praxis/public/runtime-principals/exchange";
        let authority = endpoint
            .strip_prefix("https://")
            .and_then(|v| v.strip_suffix(PATH))
            .context("invalid member identity exchange URL")?;
        ensure!(
            authority
                .strip_suffix(":443")
                .unwrap_or(authority)
                .eq_ignore_ascii_case(identity_host),
            "member identity exchange does not match the installed host"
        );
        Ok(())
    }

    pub(super) fn policy(&self) -> &EgressPolicyStore {
        &self.policy
    }

    pub(super) fn security(&self) -> &EgressSecurityLocation {
        &self.security
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VolumeQuotaMode {
    Hard,
    Unbounded,
}

impl VolumeQuotaMode {
    pub(super) fn for_bytes(disk_bytes: u64) -> Self {
        if disk_bytes > 0 {
            Self::Hard
        } else {
            Self::Unbounded
        }
    }

    pub(super) fn as_label_value(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Unbounded => "unbounded",
        }
    }
}

#[derive(Debug, Clone)]
pub enum RuntimeVolumeConfig {
    MemberXfs,
    Engine {
        driver: String,
        quota_key: String,
        quota_value_template: String,
        options: BTreeMap<String, String>,
    },
}

impl RuntimeVolumeConfig {
    pub fn from_args(
        driver: Option<String>,
        quota_option_template: Option<String>,
        options: Vec<String>,
    ) -> Result<Option<Self>> {
        match (driver, quota_option_template) {
            (None, None) => {
                ensure!(
                    options.is_empty(),
                    "--runtime-volume-option requires --runtime-volume-driver"
                );
                Ok(None)
            }
            (Some(driver), Some(quota_option_template)) => {
                ensure!(
                    !driver.trim().is_empty(),
                    "--runtime-volume-driver cannot be empty"
                );
                let (quota_key, quota_value_template) = quota_option_template
                    .split_once('=')
                    .filter(|(key, value)| {
                        !key.trim().is_empty()
                            && !key.contains("{bytes}")
                            && value.matches("{bytes}").count() == 1
                    })
                    .context("--runtime-volume-quota-option must use a fixed key and a value with exactly one {bytes} placeholder")?;
                let mut fixed_options = BTreeMap::new();
                for option in options {
                    let (key, value) = option
                        .split_once('=')
                        .filter(|(key, value)| {
                            !key.trim().is_empty()
                                && !value.trim().is_empty()
                                && !option.contains("{bytes}")
                        })
                        .context("--runtime-volume-option must use non-empty key=value syntax")?;
                    ensure!(
                        key != quota_key
                            && fixed_options
                                .insert(key.to_owned(), value.to_owned())
                                .is_none(),
                        "--runtime-volume-option keys must be unique and distinct from the quota option"
                    );
                }
                Ok(Some(Self::Engine {
                    driver,
                    quota_key: quota_key.to_owned(),
                    quota_value_template: quota_value_template.to_owned(),
                    options: fixed_options,
                }))
            }
            _ => bail!(
                "--runtime-volume-driver and --runtime-volume-quota-option must be configured together"
            ),
        }
    }

    pub fn driver(&self) -> &str {
        match self {
            Self::MemberXfs => "xfs-project",
            Self::Engine { driver, .. } => driver,
        }
    }

    pub(super) fn options(&self, disk_bytes: u64) -> BTreeMap<String, String> {
        let Self::Engine {
            quota_key,
            quota_value_template,
            options,
            ..
        } = self
        else {
            return BTreeMap::new();
        };
        let mut options = options.clone();
        if disk_bytes > 0 {
            options.insert(
                quota_key.clone(),
                quota_value_template.replace("{bytes}", &disk_bytes.to_string()),
            );
        }
        options
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct RuntimeVolumeInspection {
    driver: String,
    labels: BTreeMap<String, String>,
    options: Option<BTreeMap<String, String>>,
}

impl RuntimeVolumeInspection {
    pub(super) fn verify(
        &self,
        owner_key: &str,
        disk_bytes: u64,
        config: Option<&RuntimeVolumeConfig>,
    ) -> Result<()> {
        let label = |name: &str| self.labels.get(name).map(String::as_str);
        ensure!(
            label(VOLUME_OWNER_LABEL) == Some(owner_key),
            "Runtime volume belongs to another Runtime owner"
        );
        ensure!(
            label(VOLUME_DISK_BYTES_LABEL) == Some(disk_bytes.to_string().as_str()),
            "Runtime volume disk quota does not match the Runtime specification"
        );
        ensure!(
            label(VOLUME_QUOTA_LABEL)
                == Some(VolumeQuotaMode::for_bytes(disk_bytes).as_label_value()),
            "Runtime volume quota mode does not match the Runtime specification"
        );
        ensure!(
            disk_bytes == 0 || config.is_some(),
            "Runtime requests a hard disk quota but this Node has no quota-capable volume driver"
        );
        let driver = config.map_or("local", RuntimeVolumeConfig::driver);
        ensure!(
            self.driver == driver,
            "Runtime volume uses a different Docker volume driver"
        );

        let expected = config
            .map(|config| config.options(disk_bytes))
            .unwrap_or_default();
        ensure!(
            self.options
                .as_ref()
                .map_or_else(|| expected.is_empty(), |actual| actual == &expected),
            "Runtime volume driver options do not match the configured quota and storage options"
        );
        Ok(())
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn pool_pins_identity_separately_from_general_egress() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("pool-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir)?;
        let pool = NodeId("pool-test".into());
        RuntimeEgressConfig::check_member_egress("identity.example.com", "")?;
        RuntimeEgressConfig::check_member_egress(
            "identity.example.com",
            "gateway.example.com,git.example.com",
        )?;
        for bad in [
            "Identity.example.com",
            "git.example.com,",
            "a.com, b.com",
            "x.com:443",
            "x.com.",
        ] {
            assert!(RuntimeEgressConfig::check_member_egress("identity.example.com", bad).is_err());
        }
        let config = |host: &str| {
            RuntimeEgressConfig::from_args(
                &dir,
                &pool,
                None,
                Some(host.into()),
                vec!["gateway.example.com".into()],
            )
        };
        for host in [
            "localhost",
            "169.254.169.254",
            "127.1",
            "0x7f.1",
            "example.com:443",
            "id.example.com.",
            "a..com",
            "gateway.example.com",
        ] {
            assert!(config(host).is_err(), "{host}");
        }
        let image = format!("sha256:{}", "a".repeat(64));
        assert!(
            RuntimeEgressConfig::from_args(&dir, &pool, Some(image.clone()), None, vec![]).is_err()
        );
        let member = config("ID.example.com")?;
        assert!(member.broker_image().is_err());
        let endpoint = "https://id.example.com/praxis/public/runtime-principals/exchange";
        member.verify_identity_endpoint(endpoint)?;
        member.verify_identity_endpoint(&endpoint.replace(".com/", ".com:443/"))?;
        for wrong in [
            "http://id.example.com",
            "https://gateway.example.com",
            "https://id.example.com.evil.org",
            "https://user@id.example.com",
            "https://id.example.com:444",
            "https://id.example.com/a/..",
        ] {
            assert!(
                member
                    .verify_identity_endpoint(&endpoint.replace("https://id.example.com", wrong))
                    .is_err()
            );
        }
        for suffix in ["?query", "#fragment", "/"] {
            assert!(
                member
                    .verify_identity_endpoint(&format!("{endpoint}{suffix}"))
                    .is_err()
            );
        }
        let bridge = RuntimeEgressConfig::from_args(
            &dir,
            &NodeId("node-test".into()),
            Some(image.clone()),
            None,
            vec!["gateway.example.com".into()],
        )?;
        assert_eq!(bridge.broker_image()?, image);
        assert!(bridge.verify_identity_endpoint(endpoint).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}

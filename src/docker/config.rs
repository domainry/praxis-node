use super::validation::validate_pinned_image;
use super::{VOLUME_DISK_BYTES_LABEL, VOLUME_OWNER_LABEL, VOLUME_QUOTA_LABEL};
use crate::egress::EgressPolicyStore;
use crate::egress_security::EgressSecurityLocation;
use anyhow::{Context, Result, bail, ensure};
use praxis_protocol::NodeId;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

pub struct RuntimeEgressConfig {
    broker_image: String,
    policy: EgressPolicyStore,
    security: EgressSecurityLocation,
}

impl RuntimeEgressConfig {
    pub fn from_args(
        data_dir: &Path,
        node_id: &NodeId,
        broker_image: String,
        destinations: Vec<String>,
    ) -> Result<Self> {
        validate_pinned_image(&broker_image)?;
        Ok(Self {
            broker_image,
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

    pub(super) fn broker_image(&self) -> &str {
        &self.broker_image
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
pub struct RuntimeVolumeConfig {
    driver: String,
    quota_key: String,
    quota_value_template: String,
    options: BTreeMap<String, String>,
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
                Ok(Some(Self {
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
        &self.driver
    }

    pub(super) fn options(&self, disk_bytes: u64) -> BTreeMap<String, String> {
        let mut options = self.options.clone();
        if disk_bytes > 0 {
            options.insert(
                self.quota_key.clone(),
                self.quota_value_template
                    .replace("{bytes}", &disk_bytes.to_string()),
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

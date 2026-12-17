use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Read-only shared base image store configuration (I01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedImageStoreConfig {
    pub store_path: PathBuf,
    pub architecture: String,
    pub storage_driver: String,
}

impl SharedImageStoreConfig {
    /// Verify the shared store is absolute, non-symlink, read-only (not group/world writable),
    /// and strictly separated from any per-user graphroot (I01).
    pub fn validate(&self, user_graphroot: &Path) -> Result<()> {
        ensure!(
            self.store_path.is_absolute(),
            "shared image store must be an absolute path"
        );
        ensure!(
            user_graphroot.is_absolute(),
            "user graphroot must be an absolute path"
        );
        ensure!(
            self.store_path != user_graphroot
                && !self.store_path.starts_with(user_graphroot)
                && !user_graphroot.starts_with(&self.store_path),
            "shared image store must not overlap user graphroot"
        );
        let meta = std::fs::symlink_metadata(&self.store_path)?;
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "shared image store must be a real directory"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                (meta.permissions().mode() & 0o022) == 0,
                "shared image store must not be group- or world-writable"
            );
        }
        ensure!(
            matches!(self.storage_driver.as_str(), "overlay" | "fuse-overlayfs"),
            "unsupported shared image storage driver"
        );
        Ok(())
    }

    pub fn dedupe_key(&self, digest: &str) -> String {
        format!("{}:{}:{}", self.architecture, self.storage_driver, digest)
    }
}

/// Metadata audited before an image may be shared across accounts (I02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageAdmissionRecord {
    pub reference: String,
    pub digest: String,
    pub publisher: String,
    pub signature_verified: bool,
    pub contains_credentials_or_tenant_layers: bool,
    pub uid_mapping_compatible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageReuseDecision {
    ReuseSharedStore,
    FallbackPersonalCopy { reason: String },
}

/// Enforce I02 admission rules:
/// - Must be pinned by sha256 digest and signature-verified
/// - Must not be revoked
/// - Must not contain credentials or tenant-specific layers
/// - Must not allow unpinned local same-name image override
/// - When UID/overlay mapping is incompatible, safely fall back to a verified personal copy
pub fn evaluate_shared_image_admission(
    record: &ImageAdmissionRecord,
    trusted_publishers: &BTreeSet<String>,
    revoked_digests: &BTreeSet<String>,
) -> Result<ImageReuseDecision> {
    ensure!(
        record.digest.starts_with("sha256:") && record.digest.len() == "sha256:".len() + 64,
        "image digest must be a full sha256 digest"
    );
    ensure!(
        !record.reference.is_empty() && !record.reference.contains('@'),
        "image reference must be separate from digest"
    );
    if revoked_digests.contains(&record.digest) {
        bail!("image digest {} is revoked", record.digest);
    }
    ensure!(
        record.signature_verified,
        "image signature verification failed"
    );
    ensure!(
        trusted_publishers.contains(&record.publisher),
        "untrusted image publisher"
    );
    if record.contains_credentials_or_tenant_layers {
        return Ok(ImageReuseDecision::FallbackPersonalCopy {
            reason: "image contains private or tenant-specific layers".to_string(),
        });
    }
    if !record.uid_mapping_compatible {
        return Ok(ImageReuseDecision::FallbackPersonalCopy {
            reason: "incompatible UID/overlay mapping for shared store".to_string(),
        });
    }
    Ok(ImageReuseDecision::ReuseSharedStore)
}

/// Cross-user image reference tracker (I03) preventing single-user cleanup from
/// evicting layers still used by active, sleeping/wakeable, or rollback-pinned runtimes.
#[derive(Debug, Default)]
pub struct SharedImageRefTracker {
    active_refs: BTreeMap<String, BTreeSet<String>>,
    rollback_pinned: BTreeSet<String>,
    revoked: BTreeSet<String>,
}

impl SharedImageRefTracker {
    pub fn pin_runtime(&mut self, digest: &str, owner_key: &str) -> Result<()> {
        ensure!(
            !self.revoked.contains(digest),
            "cannot pin revoked image digest {digest}"
        );
        self.active_refs
            .entry(digest.to_string())
            .or_default()
            .insert(owner_key.to_string());
        Ok(())
    }

    pub fn release_runtime(&mut self, digest: &str, owner_key: &str) {
        if let Some(owners) = self.active_refs.get_mut(digest) {
            owners.remove(owner_key);
            if owners.is_empty() {
                self.active_refs.remove(digest);
            }
        }
    }

    pub fn pin_rollback(&mut self, digest: &str) {
        self.rollback_pinned.insert(digest.to_string());
    }

    pub fn revoke(&mut self, digest: &str) {
        self.revoked.insert(digest.to_string());
    }

    pub fn can_evict(&self, digest: &str) -> bool {
        if self.rollback_pinned.contains(digest) {
            return false;
        }
        self.active_refs
            .get(digest)
            .map_or(true, |owners| owners.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(hex_char: char) -> String {
        format!("sha256:{}", std::iter::repeat_n(hex_char, 64).collect::<String>())
    }

    #[test]
    fn shared_image_store_rejects_overlap_and_world_writable_dirs() {
        let dir = std::env::temp_dir().join(format!("praxis-shared-img-{}", uuid::Uuid::now_v7()));
        let store = dir.join("shared-ro");
        let user_root = dir.join("users").join("alice");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&user_root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cfg = SharedImageStoreConfig {
            store_path: store.clone(),
            architecture: "arm64".into(),
            storage_driver: "overlay".into(),
        };
        assert!(cfg.validate(&user_root).is_ok());
        assert!(cfg.validate(&store).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(cfg.validate(&user_root).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shared_image_admission_enforces_signature_revocation_and_safe_fallback() {
        let d = sample_digest('a');
        let trusted = BTreeSet::from(["praxis-release-signer".to_string()]);
        let revoked = BTreeSet::from([sample_digest('f')]);

        let ok = ImageAdmissionRecord {
            reference: "registry.example/praxis/dev".into(),
            digest: d.clone(),
            publisher: "praxis-release-signer".into(),
            signature_verified: true,
            contains_credentials_or_tenant_layers: false,
            uid_mapping_compatible: true,
        };
        assert_eq!(
            evaluate_shared_image_admission(&ok, &trusted, &revoked).unwrap(),
            ImageReuseDecision::ReuseSharedStore
        );

        let mut incompatible = ok.clone();
        incompatible.uid_mapping_compatible = false;
        assert!(matches!(
            evaluate_shared_image_admission(&incompatible, &trusted, &revoked).unwrap(),
            ImageReuseDecision::FallbackPersonalCopy { .. }
        ));

        let mut revoked_rec = ok.clone();
        revoked_rec.digest = sample_digest('f');
        assert!(evaluate_shared_image_admission(&revoked_rec, &trusted, &revoked).is_err());

        let mut unsigned = ok;
        unsigned.signature_verified = false;
        assert!(evaluate_shared_image_admission(&unsigned, &trusted, &revoked).is_err());
    }

    #[test]
    fn shared_image_ref_tracker_protects_other_users_and_rollback_versions() {
        let d = sample_digest('b');
        let mut tracker = SharedImageRefTracker::default();
        tracker.pin_runtime(&d, "tenant-a:alice").unwrap();
        tracker.pin_runtime(&d, "tenant-a:bob").unwrap();
        assert!(!tracker.can_evict(&d));

        // Alice cleaning her cache must not allow evicting Bob's shared layer.
        tracker.release_runtime(&d, "tenant-a:alice");
        assert!(!tracker.can_evict(&d));

        // Rollback-pinned versions remain protected even with 0 active users.
        tracker.pin_rollback(&d);
        tracker.release_runtime(&d, "tenant-a:bob");
        assert!(!tracker.can_evict(&d));

        // Revoked digest cannot be newly pinned.
        let r = sample_digest('c');
        tracker.revoke(&r);
        assert!(tracker.pin_runtime(&r, "tenant-a:alice").is_err());
    }
}

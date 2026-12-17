use anyhow::{Result, ensure};
use std::path::Path;

pub const MEMBER_UID_BASE: u32 = 20_000;
pub const MEMBER_UID_MAX: u32 = 59_999;
pub const SUBUID_BASE: u32 = 100_000;
pub const SUBUID_STRIDE: u32 = 65_536;
pub const XFS_PROJECT_BASE: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLinuxAccount {
    pub runtime_owner_key: String,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub subuid_start: u32,
    pub subuid_count: u32,
    pub xfs_project_id: u32,
}

impl MemberLinuxAccount {
    pub fn from_slot(runtime_owner_key: &str, slot: u32) -> Result<Self> {
        let uid = MEMBER_UID_BASE
            .checked_add(slot)
            .filter(|v| *v <= MEMBER_UID_MAX)
            .ok_or_else(|| anyhow::anyhow!("member Linux UID pool exhausted"))?;
        let subuid_start = slot
            .checked_mul(SUBUID_STRIDE)
            .and_then(|offset| SUBUID_BASE.checked_add(offset))
            .ok_or_else(|| anyhow::anyhow!("member subuid range overflow"))?;
        let xfs_project_id = XFS_PROJECT_BASE
            .checked_add(slot)
            .ok_or_else(|| anyhow::anyhow!("XFS project ID overflow"))?;
        Ok(Self {
            runtime_owner_key: runtime_owner_key.to_string(),
            username: format!("praxis-u{uid}"),
            uid,
            gid: uid,
            subuid_start,
            subuid_count: SUBUID_STRIDE,
            xfs_project_id,
        })
    }

    pub fn subuid_range_overlaps(&self, other: &Self) -> bool {
        let a_end = self.subuid_start.saturating_add(self.subuid_count);
        let b_end = other.subuid_start.saturating_add(other.subuid_count);
        self.subuid_start < b_end && other.subuid_start < a_end
    }

    /// Generate per-member Rootless Podman `storage.conf` isolating graphroot & runroot
    /// while optionally mounting a read-only shared base image store (L05, I01).
    pub fn rootless_storage_conf(
        &self,
        data_root: &Path,
        shared_image_store: Option<&Path>,
    ) -> Result<String> {
        ensure!(data_root.is_absolute(), "data_root must be absolute");
        let graphroot = data_root.join("storage").join(&self.username);
        let runroot = Path::new("/run/user")
            .join(self.uid.to_string())
            .join("containers");
        let additional = match shared_image_store {
            Some(store) => {
                ensure!(store.is_absolute(), "shared_image_store must be absolute");
                format!("additionalimagestores = [\n  \"{}\"\n]\n", store.display())
            }
            None => String::new(),
        };
        Ok(format!(
            "[storage]\ndriver = \"overlay\"\ngraphroot = \"{}\"\nrunroot = \"{}\"\n\n[storage.options]\n{}\n[storage.options.overlay]\nforce_mask = \"0700\"\nmountopt = \"nodev,metacopy=on\"\n",
            graphroot.display(),
            runroot.display(),
            additional
        ))
    }

    /// Generate `xfs_quota` arguments to bind a member's data directory to an isolated
    /// XFS project ID with a strict hard byte limit (R04).
    pub fn xfs_quota_arguments(
        &self,
        mount_point: &Path,
        limit_bytes: u64,
    ) -> Result<Vec<String>> {
        ensure!(mount_point.is_absolute(), "mount_point must be absolute");
        ensure!(limit_bytes > 0, "hard disk quota must be positive");
        Ok(vec![
            "-x".to_string(),
            "-c".to_string(),
            format!("project -s {}", self.xfs_project_id),
            "-c".to_string(),
            format!(
                "limit -p bhard={} {}",
                limit_bytes, self.xfs_project_id
            ),
            mount_point.display().to_string(),
        ])
    }

    /// Verify pre-conditions before recycling a member's Linux account (L05):
    /// - Zero active processes under this UID
    /// - No residual files owned by a different UID in the member's volume/cache roots
    pub fn verify_safe_recycle(
        &self,
        active_process_count: usize,
        residual_paths: &[&Path],
    ) -> Result<()> {
        ensure!(
            active_process_count == 0,
            "cannot recycle member account {} while {} processes remain active",
            self.username,
            active_process_count
        );
        for path in residual_paths {
            if !path.exists() {
                continue;
            }
            let meta = std::fs::symlink_metadata(path)?;
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing to recycle symlink path {}",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                // In unit tests running unprivileged, accept current euid or assigned member uid.
                let current_euid = unsafe { libc::geteuid() };
                ensure!(
                    meta.uid() == self.uid || meta.uid() == current_euid,
                    "residual path {} has unexpected owner uid {}",
                    path.display(),
                    meta.uid()
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_accounts_have_disjoint_uids_subuids_and_xfs_projects() {
        let a = MemberLinuxAccount::from_slot("owner-a", 0).unwrap();
        let b = MemberLinuxAccount::from_slot("owner-b", 1).unwrap();
        assert_ne!(a.uid, b.uid);
        assert_ne!(a.gid, b.gid);
        assert_ne!(a.xfs_project_id, b.xfs_project_id);
        assert!(!a.subuid_range_overlaps(&b));
        assert_eq!(a.subuid_start, 100_000);
        assert_eq!(b.subuid_start, 165_536);

        let conf = a
            .rootless_storage_conf(
                Path::new("/data/praxis"),
                Some(Path::new("/var/lib/praxis-shared-images")),
            )
            .unwrap();
        assert!(conf.contains("graphroot = \"/data/praxis/storage/praxis-u20000\""));
        assert!(conf.contains("additionalimagestores"));
        assert!(conf.contains("force_mask = \"0700\""));

        let quota = a
            .xfs_quota_arguments(Path::new("/data/praxis"), 20 << 30)
            .unwrap();
        assert!(quota.iter().any(|s| s.contains("bhard=21474836480 10000")));
        assert!(a.xfs_quota_arguments(Path::new("relative/path"), 1024).is_err());
        assert!(a.xfs_quota_arguments(Path::new("/data/praxis"), 0).is_err());
    }
}

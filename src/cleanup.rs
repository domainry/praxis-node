use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const CLEANUP_POLICY_VERSION: &str = "host-cleanup-v1";
pub const DEFAULT_SCHEDULE_INTERVAL: Duration = Duration::from_secs(6 * 3600);
pub const DEFAULT_PRESSURE_COOLDOWN: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_RECOVERY_HOLD: Duration = Duration::from_secs(5 * 60);
pub const DEFAULT_TEMP_TTL: Duration = Duration::from_secs(24 * 3600);
pub const DEFAULT_LOG_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const DEFAULT_BUILD_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const DEFAULT_LOG_CAP_BYTES: u64 = 256 << 20;
pub const MAX_SCAN_DEPTH: usize = 8;
pub const MAX_SCAN_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilesystemRole {
    System,
    NodeState,
    SharedImages,
    UserStorage,
    PersonalVolumes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemSample {
    pub role: FilesystemRole,
    pub device_id: u64,
    pub bytes_total: u64,
    pub bytes_available: u64,
    pub inodes_total: u64,
    pub inodes_available: u64,
    pub read_only: bool,
    pub available: bool,
}

impl FilesystemSample {
    pub fn bytes_used_percent(&self) -> u64 {
        if self.bytes_total == 0 {
            return 100;
        }
        let used = self.bytes_total.saturating_sub(self.bytes_available);
        ((u128::from(used) * 100) / u128::from(self.bytes_total)) as u64
    }

    pub fn inodes_used_percent(&self) -> u64 {
        if self.inodes_total == 0 {
            return 0;
        }
        let used = self.inodes_total.saturating_sub(self.inodes_available);
        ((u128::from(used) * 100) / u128::from(self.inodes_total)) as u64
    }

    pub fn max_pressure_percent(&self) -> u64 {
        if !self.available || self.read_only {
            return 100;
        }
        self.bytes_used_percent().max(self.inodes_used_percent())
    }
}

/// Probe multiple host directories and deduplicate by underlying device ID so
/// shared filesystems are never double-counted (M02).
pub fn probe_filesystems(targets: &[(FilesystemRole, &Path)]) -> Vec<FilesystemSample> {
    let mut seen_devices = BTreeSet::new();
    let mut samples = Vec::new();
    for (role, path) in targets {
        match probe_one_filesystem(*role, path) {
            Ok(sample) => {
                if seen_devices.insert(sample.device_id) {
                    samples.push(sample);
                }
            }
            Err(_) => {
                samples.push(FilesystemSample {
                    role: *role,
                    device_id: 0,
                    bytes_total: 0,
                    bytes_available: 0,
                    inodes_total: 0,
                    inodes_available: 0,
                    read_only: true,
                    available: false,
                });
            }
        }
    }
    samples
}

#[cfg(unix)]
fn file_device_id(meta: &fs::Metadata) -> u64 {
    meta.dev()
}

#[cfg(not(unix))]
fn file_device_id(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
pub(crate) fn probe_one_filesystem(role: FilesystemRole, path: &Path) -> Result<FilesystemSample> {
    let meta = fs::metadata(path).with_context(|| format!("stat failed for {}", path.display()))?;
    let device_id = file_device_id(&meta);
    let cpath = CString::new(path.as_os_str().as_bytes()).context("invalid path")?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        anyhow::bail!("statvfs failed for {}", path.display());
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let bytes_total = (stat.f_blocks as u64).saturating_mul(frsize);
    let bytes_available = (stat.f_bavail as u64).saturating_mul(frsize);
    let inodes_total = stat.f_files as u64;
    let inodes_available = stat.f_favail as u64;
    let read_only = (stat.f_flag & libc::ST_RDONLY as libc::c_ulong) != 0;
    Ok(FilesystemSample {
        role,
        device_id,
        bytes_total,
        bytes_available,
        inodes_total,
        inodes_available,
        read_only,
        available: true,
    })
}

#[cfg(not(unix))]
pub(crate) fn probe_one_filesystem(role: FilesystemRole, path: &Path) -> Result<FilesystemSample> {
    let meta = fs::metadata(path).with_context(|| format!("stat failed for {}", path.display()))?;
    let read_only = meta.permissions().readonly();
    // Deduplicate paths on the same Windows drive letter (e.g. C:\...).
    let drive_letter = path
        .to_string_lossy()
        .chars()
        .next()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');
    let device_id = drive_letter as u64;
    let (bytes_total, bytes_available) = windows_drive_space(drive_letter);
    Ok(FilesystemSample {
        role,
        device_id,
        bytes_total,
        bytes_available,
        inodes_total: 0,
        inodes_available: 0,
        read_only,
        available: bytes_total > 0,
    })
}

#[cfg(not(unix))]
fn windows_drive_space(drive: char) -> (u64, u64) {
    let script = format!(
        "$d = Get-PSDrive -Name '{}' -ErrorAction SilentlyContinue; if ($d) {{ Write-Output \"$($d.Used + $d.Free) $($d.Free)\" }}",
        drive
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .output();
    let Ok(output) = output else {
        return (0, 0);
    };
    if !output.status.success() {
        return (0, 0);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut parts = text.split_whitespace();
    let total = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let free = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    (total, free)
}

/// Capacity watermark gate (G01, M03):
/// - >= 80% bytes or inodes: trigger pressure cleanup (15m cooldown)
/// - >= 90% or read-only/unavailable or below min free bytes: pause scheduling
/// - < 75% and healthy continuously for 5m: clear scheduling pause
#[derive(Debug, Clone)]
pub struct CapacityWatermarkState {
    pub scheduling_paused: bool,
    pub healthy_since: Option<Instant>,
    pub last_pressure_cleanup: Option<Instant>,
    pub min_free_bytes: u64,
    pub recovery_hold: Duration,
    pub pressure_cooldown: Duration,
}

impl Default for CapacityWatermarkState {
    fn default() -> Self {
        Self {
            scheduling_paused: false,
            healthy_since: None,
            last_pressure_cleanup: None,
            min_free_bytes: 5 << 30,
            recovery_hold: DEFAULT_RECOVERY_HOLD,
            pressure_cooldown: DEFAULT_PRESSURE_COOLDOWN,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatermarkDecision {
    pub scheduling_paused: bool,
    pub trigger_pressure_cleanup: bool,
}

impl CapacityWatermarkState {
    pub fn evaluate(&mut self, samples: &[FilesystemSample], now: Instant) -> WatermarkDecision {
        let mut max_pct = 0_u64;
        let mut critical_fault = false;
        for sample in samples {
            if !sample.available || sample.read_only {
                critical_fault = true;
                max_pct = 100;
                continue;
            }
            let pct = sample.max_pressure_percent();
            max_pct = max_pct.max(pct);
            if sample.bytes_available < self.min_free_bytes && sample.bytes_total >= self.min_free_bytes * 2 {
                critical_fault = true;
            }
        }

        if critical_fault || max_pct >= 90 {
            self.scheduling_paused = true;
            self.healthy_since = None;
        } else if self.scheduling_paused {
            if max_pct < 75 {
                let since = *self.healthy_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= self.recovery_hold {
                    self.scheduling_paused = false;
                    self.healthy_since = None;
                }
            } else {
                self.healthy_since = None;
            }
        }

        let trigger_pressure_cleanup = max_pct >= 80
            && self
                .last_pressure_cleanup
                .is_none_or(|prev| now.saturating_duration_since(prev) >= self.pressure_cooldown);
        if trigger_pressure_cleanup {
            self.last_pressure_cleanup = Some(now);
        }

        WatermarkDecision {
            scheduling_paused: self.scheduling_paused,
            trigger_pressure_cleanup,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanupTrigger {
    Scheduled,
    Pressure,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedBuildManifest {
    pub workspace_id: String,
    pub task_id: String,
    pub tool: String,
    pub completed_at_unix: u64,
    pub rebuildable: bool,
    #[serde(default)]
    pub published_or_rollback: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupReport {
    pub policy_version: String,
    pub trigger: String,
    pub dry_run: bool,
    pub temp_candidates: usize,
    pub log_candidates: usize,
    pub build_candidates: usize,
    pub estimated_bytes: u64,
    pub freed_bytes: u64,
    pub skipped: usize,
    pub failed: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct CleanupPolicy {
    pub temp_dir: Option<PathBuf>,
    pub agent_logs_dir: Option<PathBuf>,
    pub managed_builds_dir: Option<PathBuf>,
    pub temp_ttl: Duration,
    pub log_ttl: Duration,
    pub build_ttl: Duration,
    pub log_cap_bytes: u64,
}

impl CleanupPolicy {
    pub fn for_node_data_dir(data_dir: &Path) -> Self {
        Self {
            temp_dir: Some(data_dir.join("tmp")),
            agent_logs_dir: Some(data_dir.join("agent-logs")),
            managed_builds_dir: Some(data_dir.join("managed-builds")),
            temp_ttl: DEFAULT_TEMP_TTL,
            log_ttl: DEFAULT_LOG_TTL,
            build_ttl: DEFAULT_BUILD_TTL,
            log_cap_bytes: DEFAULT_LOG_CAP_BYTES,
        }
    }
}

#[derive(Clone, Default)]
pub struct HostCleanupCoordinator {
    run_lock: Arc<Mutex<()>>,
}

impl HostCleanupCoordinator {
    pub async fn run(
        &self,
        policy: &CleanupPolicy,
        trigger: CleanupTrigger,
        dry_run: bool,
        now: SystemTime,
    ) -> CleanupReport {
        let _guard = self.run_lock.lock().await;
        let started = Instant::now();
        let mut report = CleanupReport {
            policy_version: CLEANUP_POLICY_VERSION.to_string(),
            trigger: format!("{trigger:?}"),
            dry_run,
            ..Default::default()
        };

        if let Some(dir) = policy.temp_dir.as_deref()
            && dir.is_dir()
        {
            clean_temp_dir(dir, policy.temp_ttl, dry_run, now, &mut report);
        }
        if let Some(dir) = policy.agent_logs_dir.as_deref()
            && dir.is_dir()
        {
            clean_rotated_logs_dir(
                dir,
                policy.log_ttl,
                policy.log_cap_bytes,
                dry_run,
                now,
                &mut report,
            );
        }
        if let Some(dir) = policy.managed_builds_dir.as_deref()
            && dir.is_dir()
        {
            clean_managed_builds_dir(dir, policy.build_ttl, dry_run, now, &mut report);
        }

        report.duration_ms = started.elapsed().as_millis() as u64;
        report
    }
}

fn is_protected_name(name: &str) -> bool {
    matches!(
        name,
        ".git" | "CODEX_HOME" | ".codex" | ".agents" | "node-state.db" | "node-state-encryption-key"
    ) || name.ends_with(".jsonl")
        || name.ends_with(".sqlite")
        || name.ends_with(".db")
}

fn rename_isolate_delete(root: &Path, target: &Path, is_dir: bool) -> Result<()> {
    let quarantine_name = format!(".praxis-quarantine-{}", uuid::Uuid::now_v7().simple());
    let quarantine = root.join(quarantine_name);
    fs::rename(target, &quarantine).with_context(|| format!("quarantine rename failed for {}", target.display()))?;
    if is_dir {
        fs::remove_dir_all(&quarantine)?;
    } else {
        fs::remove_file(&quarantine)?;
    }
    Ok(())
}

fn clean_temp_dir(
    root: &Path,
    ttl: Duration,
    dry_run: bool,
    now: SystemTime,
    report: &mut CleanupReport,
) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return;
    };
    if root_meta.file_type().is_symlink() {
        report.skipped += 1;
        return;
    }
    let root_dev = file_device_id(&root_meta);
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut visited = 0_usize;
    for entry in entries.flatten() {
        visited += 1;
        if visited > MAX_SCAN_ENTRIES {
            break;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".praxis-quarantine-") || is_protected_name(&name_str) {
            report.skipped += 1;
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            report.skipped += 1;
            continue;
        };
        if meta.file_type().is_symlink() || file_device_id(&meta) != root_dev {
            report.skipped += 1;
            continue;
        }
        let age = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .unwrap_or_default();
        if age < ttl {
            report.skipped += 1;
            continue;
        }
        let size = entry_size_bounded(&path, root_dev, 0);
        report.temp_candidates += 1;
        report.estimated_bytes = report.estimated_bytes.saturating_add(size);
        if !dry_run {
            match rename_isolate_delete(root, &path, meta.is_dir()) {
                Ok(()) => report.freed_bytes = report.freed_bytes.saturating_add(size),
                Err(_) => report.failed += 1,
            }
        }
    }
}

/// Clean only closed, rotated agent diagnostic log segments (G05).
/// Never removes active `.log`, `.jsonl` sessions, audit logs, or `CODEX_HOME`.
fn clean_rotated_logs_dir(
    root: &Path,
    ttl: Duration,
    cap_bytes: u64,
    dry_run: bool,
    now: SystemTime,
    report: &mut CleanupReport,
) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return;
    };
    if root_meta.file_type().is_symlink() {
        report.skipped += 1;
        return;
    }
    let root_dev = file_device_id(&root_meta);
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut rotated: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut total_rotated_bytes = 0_u64;
    for entry in entries.flatten().take(MAX_SCAN_ENTRIES) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if is_protected_name(&name) {
            report.skipped += 1;
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            report.skipped += 1;
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || file_device_id(&meta) != root_dev {
            report.skipped += 1;
            continue;
        }
        let is_closed_rotated =
            name.ends_with(".log.gz") || name.ends_with(".log.1") || name.ends_with(".rotated");
        if !is_closed_rotated {
            report.skipped += 1;
            continue;
        }
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        let size = meta.len();
        total_rotated_bytes = total_rotated_bytes.saturating_add(size);
        rotated.push((path, size, mtime));
    }
    // Evict oldest first when over TTL or over 256 MiB cap.
    rotated.sort_by_key(|(_, _, mtime)| *mtime);
    for (path, size, mtime) in rotated {
        let age = now.duration_since(mtime).unwrap_or_default();
        let over_ttl = age >= ttl;
        let over_cap = total_rotated_bytes > cap_bytes;
        if !over_ttl && !over_cap {
            continue;
        }
        report.log_candidates += 1;
        report.estimated_bytes = report.estimated_bytes.saturating_add(size);
        total_rotated_bytes = total_rotated_bytes.saturating_sub(size);
        if !dry_run {
            match rename_isolate_delete(root, &path, false) {
                Ok(()) => report.freed_bytes = report.freed_bytes.saturating_add(size),
                Err(_) => report.failed += 1,
            }
        }
    }
}

/// Clean only managed build directories carrying a verified rebuildable manifest (G06).
/// Hand-created `target`/`dist` directories without a manifest or containing `.git` are skipped.
fn clean_managed_builds_dir(
    root: &Path,
    ttl: Duration,
    dry_run: bool,
    now: SystemTime,
    report: &mut CleanupReport,
) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return;
    };
    if root_meta.file_type().is_symlink() {
        report.skipped += 1;
        return;
    }
    let root_dev = file_device_id(&root_meta);
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let now_unix = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for entry in entries.flatten().take(MAX_SCAN_ENTRIES) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(".praxis-quarantine-") || is_protected_name(&name) {
            report.skipped += 1;
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            report.skipped += 1;
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || file_device_id(&meta) != root_dev {
            report.skipped += 1;
            continue;
        }
        if path.join(".git").exists() {
            report.skipped += 1;
            continue;
        }
        let manifest_path = path.join(".praxis-managed-build.json");
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            report.skipped += 1;
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<ManagedBuildManifest>(&raw) else {
            report.skipped += 1;
            continue;
        };
        if !manifest.rebuildable || manifest.published_or_rollback {
            report.skipped += 1;
            continue;
        }
        let age_secs = now_unix.saturating_sub(manifest.completed_at_unix);
        if age_secs < ttl.as_secs() {
            report.skipped += 1;
            continue;
        }
        let size = entry_size_bounded(&path, root_dev, 0);
        report.build_candidates += 1;
        report.estimated_bytes = report.estimated_bytes.saturating_add(size);
        if !dry_run {
            match rename_isolate_delete(root, &path, true) {
                Ok(()) => report.freed_bytes = report.freed_bytes.saturating_add(size),
                Err(_) => report.failed += 1,
            }
        }
    }
}

fn entry_size_bounded(path: &Path, root_dev: u64, depth: usize) -> u64 {
    if depth > MAX_SCAN_DEPTH {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || file_device_id(&meta) != root_dev {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return 0;
        };
        let mut total = 0_u64;
        for entry in entries.flatten().take(MAX_SCAN_ENTRIES) {
            total = total.saturating_add(entry_size_bounded(&entry.path(), root_dev, depth + 1));
        }
        return total;
    }
    0
}

/// Q04: Restricted member file export when a personal volume is space-locked.
/// Enforces canonical containment inside `member_root/workspaces` or `member_root/home`,
/// rejects symlinks, path traversal, and secret/credential files, and enforces a strict byte cap.
pub fn export_member_files_safely(
    member_root: &Path,
    relative_paths: &[&Path],
    max_total_bytes: u64,
) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let canon_root = fs::canonicalize(member_root)
        .with_context(|| format!("member root unavailable: {}", member_root.display()))?;
    let allowed_roots = [canon_root.join("workspaces"), canon_root.join("home")];
    let mut exported = Vec::new();
    let mut total_bytes = 0_u64;

    for rel in relative_paths {
        anyhow::ensure!(!rel.is_absolute(), "export path must be relative");
        let candidate = canon_root.join(rel);
        let sym_meta = fs::symlink_metadata(&candidate)
            .with_context(|| format!("missing export path {}", rel.display()))?;
        anyhow::ensure!(
            sym_meta.is_file() && !sym_meta.file_type().is_symlink(),
            "only regular non-symlink files may be exported"
        );
        let resolved = fs::canonicalize(&candidate)?;
        anyhow::ensure!(
            allowed_roots.iter().any(|base| resolved.starts_with(base)),
            "export path escapes allowed workspaces/home boundary"
        );
        let name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        anyhow::ensure!(
            !name.starts_with(".env")
                && !name.ends_with(".pem")
                && !name.ends_with(".key")
                && !name.contains("token")
                && !name.contains("credential"),
            "credential or secret file cannot be exported via restricted space recovery"
        );
        let size = sym_meta.len();
        total_bytes = total_bytes.saturating_add(size);
        anyhow::ensure!(
            total_bytes <= max_total_bytes,
            "export size exceeds limit ({max_total_bytes} bytes)"
        );
        let bytes = fs::read(&resolved)?;
        exported.push((rel.to_path_buf(), bytes));
    }
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn probe_filesystems_deduplicates_same_device() {
        let dir = std::env::temp_dir().join(format!("praxis-fs-probe-{}", uuid::Uuid::now_v7()));
        let sub = dir.join("nested");
        fs::create_dir_all(&sub).unwrap();
        let samples = probe_filesystems(&[
            (FilesystemRole::NodeState, dir.as_path()),
            (FilesystemRole::UserStorage, sub.as_path()),
        ]);
        assert_eq!(samples.len(), 1);
        assert!(samples[0].available);
        assert!(samples[0].bytes_total > 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn capacity_watermark_pauses_at_90_and_recovers_after_5m_below_75() {
        let mut state = CapacityWatermarkState::default();
        let t0 = Instant::now();
        let sample = |pct: u64| FilesystemSample {
            role: FilesystemRole::NodeState,
            device_id: 1,
            bytes_total: 100 << 30,
            bytes_available: (100 - pct) << 30,
            inodes_total: 100_000,
            inodes_available: 90_000,
            read_only: false,
            available: true,
        };

        // 80% triggers pressure cleanup, does not pause scheduling.
        let d80 = state.evaluate(&[sample(80)], t0);
        assert!(!d80.scheduling_paused);
        assert!(d80.trigger_pressure_cleanup);
        // Within 15m cooldown, does not re-trigger pressure cleanup.
        let d80_again = state.evaluate(&[sample(82)], t0 + Duration::from_secs(60));
        assert!(!d80_again.trigger_pressure_cleanup);

        // 90% pauses scheduling immediately.
        let d90 = state.evaluate(&[sample(90)], t0 + Duration::from_secs(120));
        assert!(d90.scheduling_paused);

        // Dropping to 76% does NOT recover.
        let d76 = state.evaluate(&[sample(76)], t0 + Duration::from_secs(600));
        assert!(d76.scheduling_paused);

        // Dropping to 74% starts 5-minute hold.
        let t_healthy = t0 + Duration::from_secs(700);
        let d74_start = state.evaluate(&[sample(74)], t_healthy);
        assert!(d74_start.scheduling_paused);
        let d74_mid = state.evaluate(&[sample(74)], t_healthy + Duration::from_secs(299));
        assert!(d74_mid.scheduling_paused);
        let d74_done = state.evaluate(&[sample(74)], t_healthy + Duration::from_secs(300));
        assert!(!d74_done.scheduling_paused);
    }

    #[tokio::test]
    async fn allowlist_cleanup_removes_only_verified_expired_artifacts_and_protects_user_data() {
        let dir = std::env::temp_dir().join(format!("praxis-cleanup-{}", uuid::Uuid::now_v7()));
        let policy = CleanupPolicy {
            temp_dir: Some(dir.join("tmp")),
            agent_logs_dir: Some(dir.join("agent-logs")),
            managed_builds_dir: Some(dir.join("managed-builds")),
            temp_ttl: Duration::from_secs(0),
            log_ttl: Duration::from_secs(0),
            build_ttl: Duration::from_secs(0),
            log_cap_bytes: 1024,
        };
        fs::create_dir_all(policy.temp_dir.as_ref().unwrap()).unwrap();
        fs::create_dir_all(policy.agent_logs_dir.as_ref().unwrap()).unwrap();
        fs::create_dir_all(policy.managed_builds_dir.as_ref().unwrap()).unwrap();

        // 1. Temp file (should be cleaned) + symlink to outside secret (must be skipped).
        let secret = dir.join("outside-secret.txt");
        fs::write(&secret, b"keep-me").unwrap();
        let expired_tmp = policy.temp_dir.as_ref().unwrap().join("download.part");
        fs::write(&expired_tmp, b"temp-bytes").unwrap();
        #[cfg(unix)]
        let link_tmp = {
            let p = policy.temp_dir.as_ref().unwrap().join("escape-link");
            symlink(&secret, &p).unwrap();
            p
        };

        // 2. Agent logs: rotated `.log.gz` cleaned; active `.log` & session `.jsonl` preserved.
        let rotated_log = policy.agent_logs_dir.as_ref().unwrap().join("codex.log.gz");
        let active_log = policy.agent_logs_dir.as_ref().unwrap().join("codex.log");
        let session_jsonl = policy.agent_logs_dir.as_ref().unwrap().join("session.jsonl");
        fs::write(&rotated_log, b"old-log").unwrap();
        fs::write(&active_log, b"live-log").unwrap();
        fs::write(&session_jsonl, b"session-data").unwrap();

        // 3. Managed builds: verified rebuildable cleaned; hand-made `target` without manifest & `.git` preserved.
        let managed = policy.managed_builds_dir.as_ref().unwrap().join("cargo-out-1");
        fs::create_dir_all(&managed).unwrap();
        fs::write(
            managed.join(".praxis-managed-build.json"),
            serde_json::to_string(&ManagedBuildManifest {
                workspace_id: "ws-1".into(),
                task_id: "task-1".into(),
                tool: "cargo".into(),
                completed_at_unix: 1,
                rebuildable: true,
                published_or_rollback: false,
            })
            .unwrap(),
        )
        .unwrap();
        let handmade = policy.managed_builds_dir.as_ref().unwrap().join("target");
        fs::create_dir_all(&handmade).unwrap();
        fs::write(handmade.join("manual.bin"), b"keep").unwrap();

        let coord = HostCleanupCoordinator::default();
        // Dry run counts candidates without deleting.
        let preview = coord
            .run(&policy, CleanupTrigger::Manual, true, SystemTime::now())
            .await;
        assert_eq!(preview.temp_candidates, 1);
        assert_eq!(preview.log_candidates, 1);
        assert_eq!(preview.build_candidates, 1);
        assert_eq!(preview.freed_bytes, 0);
        assert!(expired_tmp.exists());

        // Real run deletes only allowlisted verified artifacts.
        let actual = coord
            .run(&policy, CleanupTrigger::Scheduled, false, SystemTime::now())
            .await;
        assert_eq!(actual.failed, 0);
        assert!(actual.freed_bytes > 0);
        assert!(!expired_tmp.exists());
        assert!(secret.exists());
        #[cfg(unix)]
        assert!(link_tmp.symlink_metadata().is_ok());
        assert!(!rotated_log.exists());
        assert!(active_log.exists());
        assert!(session_jsonl.exists());
        assert!(!managed.exists());
        assert!(handmade.join("manual.bin").exists());

        fs::remove_dir_all(dir).unwrap();
    }
}

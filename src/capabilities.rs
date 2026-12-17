use crate::docker::RuntimeVolumeConfig;
use praxis_protocol::{
    CpuArchitecture, NodeCapabilities, NodeResources, OperatingSystem, RuntimeDriverKind,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub fn collect(
    data_dir: &Path,
    runtime_volume: Option<&RuntimeVolumeConfig>,
    signed_message_admission: bool,
) -> NodeCapabilities {
    let cpu_total_millis = std::thread::available_parallelism()
        .map(|count| count.get() as u64 * 1000)
        .unwrap_or(1000);
    let (memory_total_bytes, memory_available_bytes) = memory();
    let member_xfs = matches!(runtime_volume, Some(RuntimeVolumeConfig::MemberXfs));
    let mount = if member_xfs {
        crate::data_mount::member_xfs().map(Some)
    } else {
        crate::data_mount::current()
    };
    let (disk_total_bytes, disk_available_bytes) = match &mount {
        Ok(Some(path)) => disk(path),
        Ok(None) => disk(data_dir),
        Err(_) => (0, 0),
    };
    let mut labels = BTreeMap::new();
    let mut fs_targets: Vec<(crate::cleanup::FilesystemRole, &Path)> = vec![
        (crate::cleanup::FilesystemRole::System, Path::new("/")),
        (crate::cleanup::FilesystemRole::NodeState, data_dir),
    ];
    if let Ok(Some(path)) = &mount {
        fs_targets.push((crate::cleanup::FilesystemRole::PersonalVolumes, path));
    }
    let shared_image_store = std::env::var("PRAXIS_SHARED_IMAGE_STORE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if let Some(store_path) = shared_image_store.as_deref() {
        let p = Path::new(store_path);
        fs_targets.push((crate::cleanup::FilesystemRole::SharedImages, p));
        if is_read_only_shared_image_store(p) {
            labels.insert(
                "io.praxis.shared-image-store".to_string(),
                "true".to_string(),
            );
        }
    }
    let fs_samples = crate::cleanup::probe_filesystems(&fs_targets);
    let max_fs_pressure = fs_samples
        .iter()
        .map(crate::cleanup::FilesystemSample::max_pressure_percent)
        .max()
        .unwrap_or(0);
    let member_scheduling_ready = member_xfs
        && signed_message_admission
        && disk_total_bytes > 0
        && max_fs_pressure < 90
        && std::env::var("PRAXIS_MEMBER_SCHEDULING_READY")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let monitor_only = member_xfs && !member_scheduling_ready;
    if monitor_only {
        labels.insert("io.praxis.monitor-only".into(), "true".into());
    }
    if monitor_only || max_fs_pressure >= 90 || disk_total_bytes == 0 {
        labels.insert(
            "io.praxis.scheduling-paused".to_string(),
            "true".to_string(),
        );
    }
    let runtime_engine = std::env::var("PRAXIS_RUNTIME_ENGINE")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "docker".to_string());
    let driver_kind = if runtime_engine == "podman" || runtime_engine == "podman-crun" {
        RuntimeDriverKind::Podman
    } else {
        RuntimeDriverKind::Docker
    };
    if runtime_engine == "podman-crun" {
        labels.insert("io.praxis.runtime-oci-runtime".to_string(), "crun".to_string());
    }
    labels.insert("io.praxis.runtime-engine".to_string(), runtime_engine);
    // Rootless members share the host kernel regardless of environment labels.
    labels.insert(
        "io.praxis.isolation-tier".to_string(),
        "shared_kernel".to_string(),
    );
    if let Some(config) = runtime_volume.filter(|_| disk_total_bytes > 0) {
        labels.insert(
            "io.praxis.runtime-volume-hard-quota".to_string(),
            "true".to_string(),
        );
        labels.insert(
            "io.praxis.runtime-volume-driver".to_string(),
            config.driver().to_string(),
        );
    }
    if signed_message_admission && !monitor_only {
        labels.insert(
            "io.praxis.runtime-message-admission".to_string(),
            "signed-artifact-v1".to_string(),
        );
    }
    NodeCapabilities {
        operating_system: operating_system(),
        architecture: architecture(),
        runtime_drivers: vec![driver_kind],
        resources: NodeResources {
            cpu_total_millis,
            cpu_available_millis: cpu_total_millis,
            memory_total_bytes,
            memory_available_bytes,
            disk_total_bytes,
            disk_available_bytes,
        },
        max_active_runtimes: u32::try_from((cpu_total_millis / 1000).clamp(1, 1024))
            .unwrap_or(1024),
        supports_persistent_volumes: disk_total_bytes > 0,
        supports_snapshots: !monitor_only,
        supports_migration_source: !monitor_only,
        supports_migration_target: !monitor_only,
        // Member scheduling stays off until admission and encrypted relay are verified together.
        supports_direct_connection: !monitor_only,
        supports_encrypted_relay: !monitor_only,
        labels,
    }
}

fn is_read_only_shared_image_store(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Shared base image store must never be group- or world-writable (I01-I02).
        (meta.permissions().mode() & 0o022) == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn operating_system() -> OperatingSystem {
    if cfg!(target_os = "macos") {
        OperatingSystem::Macos
    } else if cfg!(target_os = "windows") {
        OperatingSystem::Windows
    } else {
        OperatingSystem::Linux
    }
}

fn architecture() -> CpuArchitecture {
    if cfg!(target_arch = "aarch64") {
        CpuArchitecture::Aarch64
    } else {
        CpuArchitecture::X86_64
    }
}

fn memory() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let contents = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let value = |name: &str| {
            contents
                .lines()
                .find(|line| line.starts_with(name))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                * 1024
        };
        return (value("MemTotal:"), value("MemAvailable:"));
    }
    #[cfg(target_os = "macos")]
    {
        let total = command_number("sysctl", &["-n", "hw.memsize"]);
        return (total, total);
    }
    #[cfg(target_os = "windows")]
    {
        let (total, available) = powershell_numbers(
            "$os=Get-CimInstance Win32_OperatingSystem; [Console]::WriteLine($os.TotalVisibleMemorySize); [Console]::WriteLine($os.FreePhysicalMemory)",
            None,
        );
        return (total.saturating_mul(1024), available.saturating_mul(1024));
    }
    #[allow(unreachable_code)]
    (0, 0)
}

#[cfg(not(target_os = "windows"))]
fn disk(path: &Path) -> (u64, u64) {
    let output = Command::new("df").args(["-P", "-k"]).arg(path).output();
    let Ok(output) = output else {
        return (0, 0);
    };
    if !output.status.success() {
        return (0, 0);
    }
    parse_df_k_output(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(target_os = "windows"))]
fn parse_df_k_output(text: &str) -> (u64, u64) {
    let Some(line) = text.lines().rev().find(|line| !line.trim().is_empty()) else {
        return (0, 0);
    };
    let fields = line.split_whitespace().collect::<Vec<_>>();
    // POSIX `df -P -k`: Filesystem 1024-blocks Used Available Capacity Mounted-on (6+ fields)
    // Wrapped fallback: 1024-blocks Used Available Capacity Mounted-on (5 fields, numbers start at index 0)
    if fields.len() >= 6
        && let (Ok(total), Ok(available)) = (fields[1].parse::<u64>(), fields[3].parse::<u64>())
    {
        return (total.saturating_mul(1024), available.saturating_mul(1024));
    }
    if fields.len() >= 4
        && let (Ok(total), Ok(available)) = (fields[0].parse::<u64>(), fields[2].parse::<u64>())
    {
        return (total.saturating_mul(1024), available.saturating_mul(1024));
    }
    (0, 0)
}

#[cfg(target_os = "windows")]
fn disk(path: &Path) -> (u64, u64) {
    powershell_numbers(
        "$item=Get-Item -LiteralPath $env:PRAXIS_CAPABILITY_PATH; $drive=Get-PSDrive -Name $item.PSDrive.Name; [Console]::WriteLine($drive.Used + $drive.Free); [Console]::WriteLine($drive.Free)",
        Some(path),
    )
}

#[cfg(target_os = "windows")]
fn powershell_numbers(script: &str, path: Option<&Path>) -> (u64, u64) {
    let mut command = Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    if let Some(path) = path {
        command.env("PRAXIS_CAPABILITY_PATH", path);
    }
    let Ok(output) = command.output() else {
        return (0, 0);
    };
    if !output.status.success() {
        return (0, 0);
    }
    let output = String::from_utf8_lossy(&output.stdout);
    let mut values = output
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok());
    (values.next().unwrap_or(0), values.next().unwrap_or(0))
}

#[cfg(target_os = "macos")]
fn command_number(command: &str, args: &[&str]) -> u64 {
    Command::new(command)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn shared_image_store_rejects_writable_or_symlink_paths() {
        let dir = std::env::temp_dir().join(format!("praxis-shared-img-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_read_only_shared_image_store(&dir));

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!is_read_only_shared_image_store(&dir));

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.with_extension("link");
        symlink(&dir, &link).unwrap();
        assert!(!is_read_only_shared_image_store(&link));

        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn offline_members_do_not_advertise_session_access() {
    let capabilities = collect(Path::new("/"), Some(&RuntimeVolumeConfig::MemberXfs), true);
    assert!(!capabilities.supports_direct_connection);
    assert!(!capabilities.supports_encrypted_relay);
    assert!(
        !capabilities
            .labels
            .contains_key("io.praxis.runtime-message-admission")
    );
    assert_eq!(
        capabilities.labels["io.praxis.isolation-tier"],
        "shared_kernel"
    );
}

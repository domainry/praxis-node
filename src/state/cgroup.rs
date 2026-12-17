use anyhow::{Context, Result, ensure};
use praxis_protocol::RuntimeResources;
use std::path::Path;

#[cfg(target_os = "linux")]
pub fn verify(pid: u32, container: &str, resources: &RuntimeResources, cpus: &[i64]) -> Result<()> {
    ensure!(
        pid > 1 && container.len() == 64 && container.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid runtime process"
    );
    // Containerized Node has its own PID namespace. Read only the host's
    // cgroup hierarchy, and resolve exactly the full ID from engine inspect.
    let root = Path::new("/run/praxis-cgroups");
    if root.try_exists()? {
        let direct = root.join("docker").join(container);
        let systemd = root
            .join("system.slice")
            .join(format!("docker-{container}.scope"));
        let dir = if direct.try_exists()? {
            direct
        } else {
            systemd
        };
        return verify_limits(&dir, resources, cpus);
    }
    let proc_path = format!("/proc/{pid}/cgroup");
    let membership = std::fs::read_to_string(&proc_path)?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .context("cgroup v2 is required")?;
    ensure!(
        relative.split('/').all(|s| !matches!(s, "" | "." | ".."))
            && relative.split('/').any(|s| s == container
                || s.strip_prefix("docker-")
                    .or_else(|| s.strip_prefix("libpod-"))
                    .and_then(|s| s.strip_suffix(".scope"))
                    == Some(container)),
        "runtime cgroup identity mismatch"
    );
    let dir = Path::new("/sys/fs/cgroup").join(relative);
    verify_limits(&dir, resources, cpus)?;
    ensure!(
        std::fs::read_to_string(&proc_path)? == membership,
        "runtime cgroup changed while checking limits"
    );
    Ok(())
}

pub(super) fn verify_limits(dir: &Path, r: &RuntimeResources, cpus: &[i64]) -> Result<()> {
    let read = |file: &str| {
        std::fs::read_to_string(dir.join(file))
            .with_context(|| format!("missing cgroup control {file}"))
    };
    let cpu = read("cpu.max")?;
    let mut values = cpu.split_whitespace();
    let quota = values.next().context("missing CPU quota")?.parse::<u64>()?;
    let period = values
        .next()
        .context("missing CPU period")?
        .parse::<u64>()?;
    ensure!(
        period > 0
            && quota > 0
            && values.next().is_none()
            && u128::from(quota) * 1000 == u128::from(period) * u128::from(r.cpu_millis),
        "CPU quota drift"
    );
    if dir.join("cpu.max.burst").try_exists()? {
        ensure!(read("cpu.max.burst")?.trim() == "0", "CPU burst enabled");
    }
    let effective = super::parse_cpus(read("cpuset.cpus.effective")?.trim())?;
    ensure!(
        effective.len() * 1000 == r.cpu_millis as usize
            && effective
                .into_iter()
                .map(i64::from)
                .eq(cpus.iter().copied()),
        "effective CPU affinity drift"
    );
    ensure!(
        read("memory.max")?.trim().parse::<u64>()? == r.memory_bytes,
        "memory quota drift"
    );
    ensure!(read("memory.swap.max")?.trim() == "0", "swap enabled");
    ensure!(
        read("pids.max")?.trim().parse::<u32>()? == r.pids_limit,
        "PID quota drift"
    );
    Ok(())
}

/// Per-runtime cgroup v2 telemetry sample (M01) — no extra per-user daemon needed.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupUsageSample {
    pub cpu_usage_usec: u64,
    pub memory_current_bytes: u64,
    pub oom_kill_count: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn read_usage(dir: &Path) -> Result<CgroupUsageSample> {
    let mut sample = CgroupUsageSample::default();
    if let Ok(cpu_stat) = std::fs::read_to_string(dir.join("cpu.stat")) {
        for line in cpu_stat.lines() {
            if let Some(val) = line.strip_prefix("usage_usec ") {
                sample.cpu_usage_usec = val.trim().parse().unwrap_or(0);
            }
        }
    }
    if let Ok(mem) = std::fs::read_to_string(dir.join("memory.current")) {
        sample.memory_current_bytes = mem.trim().parse().unwrap_or(0);
    }
    if let Ok(events) = std::fs::read_to_string(dir.join("memory.events")) {
        for line in events.lines() {
            if let Some(val) = line.strip_prefix("oom_kill ") {
                sample.oom_kill_count = val.trim().parse().unwrap_or(0);
            }
        }
    }
    if let Ok(io_stat) = std::fs::read_to_string(dir.join("io.stat")) {
        for line in io_stat.lines() {
            for field in line.split_whitespace().skip(1) {
                if let Some(v) = field.strip_prefix("rbytes=") {
                    sample.io_read_bytes = sample
                        .io_read_bytes
                        .saturating_add(v.parse::<u64>().unwrap_or(0));
                } else if let Some(v) = field.strip_prefix("wbytes=") {
                    sample.io_write_bytes = sample
                        .io_write_bytes
                        .saturating_add(v.parse::<u64>().unwrap_or(0));
                }
            }
        }
    }
    Ok(sample)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_drift_and_missing_controllers() {
        let dir = std::env::temp_dir().join(format!("praxis-cgroup-{}", uuid::Uuid::now_v7()));
        crate::secure_file::prepare_private_directory(&dir, "test").unwrap();
        let resources = RuntimeResources {
            cpu_millis: 2000,
            memory_bytes: 4 << 30,
            volume_bytes: 20 << 30,
            pids_limit: 512,
        };
        let controls = [
            ("cpu.max", "200000 100000", "max 100000"),
            ("cpu.max.burst", "0", "1"),
            ("cpuset.cpus.effective", "3-4", "2,4"),
            ("memory.max", "4294967296", "4294967297"),
            ("memory.swap.max", "0", "max"),
            ("pids.max", "512", "1024"),
        ];
        for (file, ok, _) in controls {
            std::fs::write(dir.join(file), ok).unwrap();
        }
        let check = || verify_limits(&dir, &resources, &[3, 4]);
        check().unwrap();
        for (file, ok, bad) in controls {
            std::fs::write(dir.join(file), bad).unwrap();
            assert!(check().is_err(), "{file}");
            std::fs::write(dir.join(file), ok).unwrap();
        }
        std::fs::remove_file(dir.join("memory.max")).unwrap();
        assert!(check().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_per_runtime_cgroup_cpu_memory_oom_and_io_usage() {
        let dir = std::env::temp_dir().join(format!("praxis-cgroup-usage-{}", uuid::Uuid::now_v7()));
        crate::secure_file::prepare_private_directory(&dir, "test").unwrap();
        std::fs::write(dir.join("cpu.stat"), "usage_usec 1234567\nuser_usec 1000000\n").unwrap();
        std::fs::write(dir.join("memory.current"), "536870912\n").unwrap();
        std::fs::write(dir.join("memory.events"), "low 0\nhigh 0\noom_kill 2\n").unwrap();
        std::fs::write(
            dir.join("io.stat"),
            "259:0 rbytes=1024 wbytes=4096 rios=1 wios=2\n259:1 rbytes=2048 wbytes=1024 rios=1 wios=1\n",
        )
        .unwrap();
        let usage = read_usage(&dir).unwrap();
        assert_eq!(usage.cpu_usage_usec, 1_234_567);
        assert_eq!(usage.memory_current_bytes, 536_870_912);
        assert_eq!(usage.oom_kill_count, 2);
        assert_eq!(usage.io_read_bytes, 3072);
        assert_eq!(usage.io_write_bytes, 5120);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

use anyhow::{Result, ensure};
use praxis_protocol::{NodeResources, RuntimeResources};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Capacity {
    pub resources: NodeResources,
    pub cpus: BTreeSet<u32>,
}

impl Capacity {
    pub async fn observe(dir: &Path) -> Result<Self> {
        let dir = dir.to_owned();
        tokio::task::spawn_blocking(move || {
            let resources = crate::capabilities::collect(&dir, None, false).resources;
            #[cfg(target_os = "linux")]
            let cpus = {
                let status = std::fs::read_to_string("/proc/self/status")?;
                let list = status
                    .lines()
                    .find_map(|s| s.strip_prefix("Cpus_allowed_list:"))
                    .ok_or_else(|| anyhow::anyhow!("CPU affinity unavailable"))?;
                parse_cpus(list.trim())?
            };
            #[cfg(not(target_os = "linux"))]
            let cpus = (0..(resources.cpu_total_millis / 1000) as u32).collect();
            Ok(Self { resources, cpus })
        })
        .await?
    }

    pub fn check(
        &self,
        requested: &RuntimeResources,
        used: (i64, i64, i64),
        previous_disk: u64,
    ) -> Result<()> {
        let r = &self.resources;
        let fits = |total: u64, system: u64, used: i64, request: u64| {
            request > 0 && request <= total.saturating_sub(system).saturating_sub(used as u64)
        };
        ensure!(
            requested.cpu_millis.is_multiple_of(1000)
                && fits(
                    r.cpu_total_millis,
                    1000,
                    used.0,
                    requested.cpu_millis.into()
                ),
            "insufficient dedicated CPUs"
        );
        ensure!(
            fits(
                r.memory_total_bytes,
                (r.memory_total_bytes / 10).max(1 << 30),
                used.1,
                requested.memory_bytes
            ),
            "insufficient reserved memory"
        );
        ensure!(
            fits(
                r.disk_total_bytes,
                (r.disk_total_bytes / 10).max(5 << 30),
                used.2,
                requested.volume_bytes
            ),
            "insufficient reserved disk"
        );
        ensure!(
            requested.volume_bytes.saturating_sub(previous_disk) <= r.disk_available_bytes,
            "insufficient free disk"
        );
        Ok(())
    }
}

pub fn parse_cpus(value: &str) -> Result<BTreeSet<u32>> {
    let mut result = BTreeSet::new();
    for part in value.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b) = (a.parse::<u32>()?, b.parse::<u32>()?);
        ensure!(a <= b && b < 1_048_576, "invalid CPU range");
        for n in a..=b {
            ensure!(result.insert(n), "duplicate CPU")
        }
    }
    Ok(result)
}

//! Host-side readback for a member admitted by the XFS provisioner.
use super::{cgroup, parse_cpus};
use anyhow::{Context, Result, ensure};
use praxis_protocol::RuntimeResources;
use serde::Deserialize;
use std::{fs, os::unix::fs::MetadataExt, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    account: String,
    owner: String,
    uid: u32,
    gid: u32,
    uuid: String,
    cpus: Vec<u32>,
    memory: u64,
    bytes: u64,
    pids: u32,
    project: u32,
    subuid: [u32; 2],
    subgid: [u32; 2],
}

fn check_range(file: &str, user: &str, [low, high]: [u32; 2]) -> Result<()> {
    let mut found = false;
    ensure!(
        low >= 65536 && high.saturating_sub(low) >= 65536,
        "invalid subordinate range"
    );
    for line in fs::read_to_string(file)?
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut fields = line.split(':');
        let name = fields.next().context("missing account")?;
        let start: u32 = fields.next().context("missing start")?.parse()?;
        let count = fields.next().context("missing count")?.parse()?;
        let end = start
            .checked_add(count)
            .context("subordinate ID overflow")?;
        ensure!(fields.next().is_none(), "invalid range");
        if name == user {
            ensure!(
                !found && start == low && end == high,
                "changed subordinate ID range"
            );
            found = true;
        } else {
            ensure!(
                end <= low || start >= high,
                "overlapping subordinate ID range"
            );
        }
    }
    ensure!(found, "missing subordinate range");
    Ok(())
}

pub fn verify(digest: &str, expected: &RuntimeResources, cpu_list: &str) -> Result<()> {
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid owner digest"
    );
    let root = crate::data_mount::current()?.context("missing data mount")?;
    let base = root.join("members").join(digest);
    let data = base.join("data");
    let dev = fs::metadata(&root)?.dev();
    for dir in [&root, &root.join("members"), &base, &data] {
        let m = fs::symlink_metadata(dir)?;
        ensure!(
            m.is_dir() && m.dev() == dev && m.uid() == 0 && m.mode() & 0o022 == 0,
            "unsafe member directory"
        );
    }
    let b: Binding = serde_json::from_slice(&crate::secure_file::read_root_owned_public_bytes(
        &base.join("binding.json"),
        "member binding",
        16384,
    )?)?;
    let cpus = parse_cpus(cpu_list)?;
    ensure!(
        b.owner == digest
            && b.uuid == std::env::var("PRAXIS_VOLUME_DATA_UUID")?
            && b.account == format!("prx{}", &digest[..24])
            && b.uid >= 1000
            && b.gid >= 1000
            && b.uid.checked_add(1_000_000) == Some(b.project),
        "member ownership changed"
    );
    ensure!(
        b.cpus.iter().copied().eq(cpus.iter().copied())
            && !cpus.contains(&0)
            && cpus.len() * 1000 == expected.cpu_millis as usize
            && b.memory == expected.memory_bytes
            && b.pids == expected.pids_limit
            && b.bytes == expected.volume_bytes,
        "member entitlement mismatch"
    );
    ensure!(
        account_ids(&b.account, &fs::read_to_string("/etc/passwd")?)? == (b.uid, b.gid),
        "member account changed"
    );
    check_range("/etc/subuid", &b.account, b.subuid)?;
    check_range("/etc/subgid", &b.account, b.subgid)?;
    let slice = Path::new("/sys/fs/cgroup/user.slice").join(format!("user-{}.slice", b.uid));
    cgroup::verify_limits(
        &slice,
        expected,
        &cpus.into_iter().map(i64::from).collect::<Vec<_>>(),
    )?;
    let volume = fs::metadata(&data)?;
    ensure!(
        volume.gid() == b.gid && volume.mode() & 0o7777 == 0o750,
        "volume access drift"
    );
    let output = std::process::Command::new("/usr/bin/stat")
        .args(["-f", "-c", "%S %b %a %c %d"])
        .arg(&data)
        .output()?;
    ensure!(output.status.success(), "could not read XFS volume");
    let usage =
        super::VolumeSpace::parse(std::str::from_utf8(&output.stdout)?, expected.volume_bytes)?;
    ensure!(
        usage.bytes_total == expected.volume_bytes
            && usage.inodes_total == expected.volume_bytes / 4096
            && usage.level(0) < 100,
        "volume full or quota drift"
    );
    Ok(())
}

// Node cannot read the root-only binding. Resolve the provisioned local
// account and cross-check its primary group against the protected data dir.
fn account_ids(account: &str, passwd: &str) -> Result<(u32, u32)> {
    let mut entries = passwd
        .lines()
        .map(|line| line.split(':'))
        .filter(|f| f.clone().next() == Some(account));
    let fields: Vec<_> = entries.next().context("member account missing")?.collect();
    ensure!(
        entries.next().is_none() && fields.len() == 7 && fields[6] == "/usr/sbin/nologin",
        "invalid login account"
    );
    let uid = fields[2].parse::<u32>()?;
    let gid = fields[3].parse::<u32>()?;
    ensure!(
        uid >= 1000
            && gid >= 1000
            && !passwd.lines().any(|line| {
                let mut parts = line.split(':');
                parts.next() != Some(account)
                    && parts.nth(1).and_then(|n| n.parse::<u32>().ok()) == Some(uid)
            }),
        "ambiguous member identity"
    );
    Ok((uid, gid))
}

pub(crate) fn verify_active(
    root: &Path,
    owner: &str,
    resources: &RuntimeResources,
    cpus: &[i64],
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(owner.as_bytes()));
    let account = format!("prx{}", &digest[..24]);
    let (uid, gid) = account_ids(&account, &fs::read_to_string("/etc/passwd")?)?;
    let data = root.join("members").join(digest).join("data");
    ensure!(
        data.symlink_metadata()?.gid() == gid && uid != unsafe { libc::geteuid() },
        "member group or UID mismatch"
    );
    ensure!(
        !cpus.is_empty() && cpus[0] > 0,
        "invalid member CPU reservation"
    );
    let slice = Path::new("/sys/fs/cgroup/user.slice").join(format!("user-{uid}.slice"));
    cgroup::verify_limits(&slice, resources, cpus)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_unique_unprivileged_local_member() {
        let valid = "prx:x:1008:1010::/home/prx:/usr/sbin/nologin";
        assert_eq!(account_ids("prx", valid).unwrap(), (1008, 1010));
        for bad in [
            String::new(),
            valid.replace("1008", "0"),
            valid.replace("nologin", "bash"),
            format!("{valid}\n{valid}"),
            format!("{valid}\nother:x:1008:1011::/:/bin/sh"),
        ] {
            assert!(account_ids("prx", &bad).is_err());
        }
    }
}

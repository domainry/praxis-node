//! Pool storage is a pre-mounted filesystem managed by the operator.
//! An unmounted directory must never fall back to the host's root filesystem.
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};

pub fn current() -> Result<Option<PathBuf>> {
    let root = std::env::var_os("PRAXIS_VOLUME_DATA_DIR");
    let uuid = std::env::var_os("PRAXIS_VOLUME_DATA_UUID");
    if root.is_none() && uuid.is_none() {
        return Ok(None);
    }
    let path = PathBuf::from(root.context("missing data mount")?);
    let uuid = uuid
        .and_then(|s| s.into_string().ok())
        .context("missing data UUID")?;
    ensure!(
        path.is_absolute() && path != Path::new("/") && path.canonicalize()? == path,
        "expected a canonical dedicated data mount"
    );
    let output = std::process::Command::new("findmnt")
        .args(["-rn", "-o", "UUID,OPTIONS", "--mountpoint"])
        .arg(&path)
        .output()?;
    ensure!(output.status.success(), "data mount unavailable");
    validate(&uuid, std::str::from_utf8(&output.stdout)?)?;
    Ok(Some(path))
}

pub fn member_xfs() -> Result<PathBuf> {
    let root = current()?.context("missing data mount")?;
    let output = std::process::Command::new("findmnt")
        .args(["-rn", "-o", "FSTYPE,OPTIONS", "--mountpoint"])
        .arg(&root)
        .output()?;
    ensure!(output.status.success(), "data mount unavailable");
    let report = std::str::from_utf8(&output.stdout)?;
    let (fs, flags) = report
        .trim()
        .split_once(' ')
        .context("missing filesystem options")?;
    ensure!(
        fs == "xfs"
            && ["rw", "nosuid", "nodev", "prjquota"]
                .iter()
                .all(|key| flags.split(',').any(|f| f == *key)),
        "XFS project quota or mount protections missing"
    );
    Ok(root)
}

fn validate(uuid: &str, report: &str) -> Result<()> {
    let mut fields = report.split_whitespace();
    ensure!(
        !uuid.is_empty() && fields.next() == Some(uuid),
        "data filesystem changed"
    );
    let options = fields.next().context("missing mount flags")?;
    ensure!(
        fields.next().is_none()
            && options.split(',').any(|v| v == "rw")
            && !options.split(',').any(|v| v == "ro"),
        "ambiguous or read-only mount"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_one_writable_expected_filesystem() {
        assert!(validate("abc", "abc rw,nosuid,nodev\n").is_ok());
        for bad in [
            "",
            "other rw",
            "abc ro",
            "abc rw,ro",
            "abc rw\nabc rw",
            "abc errors=remount-ro",
        ] {
            assert!(validate("abc", bad).is_err());
        }
    }
}

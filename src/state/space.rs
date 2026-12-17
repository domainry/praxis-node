use anyhow::{Context, Result, ensure};

#[derive(Clone, Copy, Debug)]
pub struct VolumeSpace {
    pub bytes_free: u64,
    pub bytes_total: u64,
    pub inodes_free: u64,
    pub inodes_total: u64,
}

impl VolumeSpace {
    // stat -f reports filesystem blocks, not bytes. Reject a shared filesystem
    // advertising more space than the member's entitlement.
    pub fn parse(raw: &str, limit: u64) -> Result<Self> {
        let mut fields = raw.split_whitespace();
        let mut number =
            || -> Result<u64> { Ok(fields.next().context("missing volume statistic")?.parse()?) };
        let block = number()?;
        let total = number()?;
        let free = number()?;
        let inodes_total = number()?;
        let inodes_free = number()?;
        ensure!(
            fields.next().is_none()
                && block > 0
                && total > 0
                && free <= total
                && inodes_total > 0
                && inodes_free <= inodes_total,
            "invalid volume statistics"
        );
        let bytes_total = block.checked_mul(total).context("invalid volume size")?;
        ensure!(
            bytes_total <= limit,
            "filesystem exceeds approved volume limit"
        );
        Ok(Self {
            bytes_total,
            bytes_free: free * block,
            inodes_free,
            inodes_total,
        })
    }

    pub fn level(self, previous: i64) -> i64 {
        let reaches = |percent: u128| {
            u128::from(self.bytes_total - self.bytes_free) * 100
                >= u128::from(self.bytes_total) * percent
                || u128::from(self.inodes_total - self.inodes_free) * 100
                    >= u128::from(self.inodes_total) * percent
        };
        if reaches(100)
            || previous == 100
                && (reaches(95)
                    || self.bytes_free < (64 << 20).min(self.bytes_total / 2)
                    || self.inodes_free < 128.min(self.inodes_total / 2))
        {
            100
        } else if reaches(90) {
            90
        } else if reaches(80) {
            80
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn space_thresholds_and_recovery() {
        let space = |free: u64, inodes: u64| {
            VolumeSpace::parse(&format!("1048576 2000 {free} 10000 {inodes}"), 2000 << 20).unwrap()
        };
        assert_eq!(space(401, 10000).level(0), 0);
        assert_eq!(space(400, 10000).level(0), 80);
        assert_eq!(space(200, 10000).level(0), 90);
        assert_eq!(space(0, 10000).level(0), 100);
        assert_eq!(space(999, 0).level(0), 100);
        assert_eq!(space(100, 10000).level(100), 100);
        assert_eq!(space(101, 500).level(100), 100);
        assert_eq!(space(101, 501).level(100), 90);
        // Small volumes must be recoverable even when they contain user files.
        let small =
            |free| VolumeSpace::parse(&format!("1048576 64 {free} 16384 16380"), 64 << 20).unwrap();
        assert_eq!(small(31).level(100), 100);
        assert_eq!(small(32).level(100), 0);
        for invalid in [
            "4096 10000 10000 100 20",
            "1 100 101 20 10",
            "1 2 0 0 0",
            "1 2 3",
            "18446744073709551615 2 1 3 1",
        ] {
            assert!(VolumeSpace::parse(invalid, 4096).is_err());
        }
    }
}

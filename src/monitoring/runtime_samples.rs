// Only numeric Runtime owner samples may cross the workspace boundary.
pub(crate) fn runtime_samples(body: &str, slot: &str) -> Option<String> {
    use std::fmt::Write;
    let mut status = false;
    let mut out = String::new();
    for line in body
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty())
    {
        let (raw, value) = line.split_once("} ")?;
        let (name, labels) = raw.split_once('{')?;
        if !name.starts_with("domainry_owner_")
            || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            || !value.parse::<f64>().ok()?.is_finite()
        {
            return None;
        }
        let mut fields = labels.split(',');
        if fields.next()? != "owner=\"runtime\"" {
            return None;
        }
        for field in fields {
            let (key, encoded) = field.split_once('=')?;
            let label = encoded.strip_prefix('"')?.strip_suffix('"')?;
            if !matches!(key, "key" | "kind" | "signal_kind" | "module" | "topology")
                || label.len() > 100
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                return None;
            }
        }
        if name == "domainry_owner_status" {
            status = true;
        }
        writeln!(out, "{raw},runtime_slot=\"{slot}\"}} {value}").ok()?;
    }
    status.then_some(out)
}

#[test]
fn only_runtime_series_are_collected() {
    let sample =
        "domainry_owner_status{owner=\"runtime\",module=\"praxis_code\",topology=\"runtime\"} 0";
    assert!(
        runtime_samples(sample, "abc")
            .unwrap()
            .contains("runtime_slot=\"abc\"")
    );
    assert!(runtime_samples(&sample.replace("runtime", "identity"), "abc").is_none());
    assert!(runtime_samples(&sample.replace("module", "email"), "abc").is_none());
    assert!(runtime_samples("", "abc").is_none());
}

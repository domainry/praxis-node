use std::fs;
use std::path::Path;

#[test]
fn production_source_does_not_restore_retired_relay_hmac() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let forbidden = [
        "RelayAccess",
        "domainry-relay-v1",
        "relay_state",
        "RELAY_SHARED_SECRET",
        "RELAY_HMAC_SECRET",
    ];

    for entry in fs::read_dir(manifest_dir.join("src")).expect("read production source") {
        let path = entry.expect("read source entry").path();
        if path.extension().and_then(|value| value.to_str()) != Some("rs") {
            continue;
        }
        let source = fs::read_to_string(&path).expect("read production source file");
        for value in forbidden {
            assert!(
                !source.contains(value),
                "{} restores retired Relay primitive {value}",
                path.display()
            );
        }
    }

    let source = fs::read_to_string(manifest_dir.join("src/relay.rs")).expect("read Relay source");
    assert!(source.contains("connection_proof("));
    assert!(source.contains("Bearer {connection_ticket}"));
    assert!(source.contains("KEY_CONTEXT"));
}

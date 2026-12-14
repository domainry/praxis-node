use super::network::{canonical_hostname, denied_destination_ip};
use super::policy::{EgressPolicyStore, PolicyFileAccess, PolicySet, RuntimeEgressGrant};
use super::proxy::{
    RuntimeConnectionLimits, TunnelError, consume_byte_budget, copy_direction,
    parse_connect_request,
};
use super::{MAX_CAPABILITY_MILLIS, RESPONSE_TOO_MANY_REQUESTS};
use std::net::IpAddr;

const NOW: i64 = 1_800_000_000_000;

fn policy_json(extra: &str) -> String {
    format!(
        r#"{{
            "version":1,
            "runtimes":[{{
                "runtimeId":"runtime-a",
                "sourceIps":["172.19.0.2"],
                "issuedAtUnixMillis":{},
                "expiresAtUnixMillis":{},
                "maxTunnelSeconds":300,
                "maxTunnelBytes":1048576,
                "maxConcurrentTunnels":4,
                "destinations":[{{"host":"api.example.com","port":443}}]
                {extra}
            }}]
        }}"#,
        NOW - 1_000,
        NOW + 60_000,
    )
}

fn connect_request() -> Vec<u8> {
    b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n".to_vec()
}

#[test]
fn policy_authorizes_exact_runtime_source_destination_and_time() {
    let policies = PolicySet::parse(&policy_json("")).unwrap();
    let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
    let authorized = policies
        .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
        .unwrap();
    assert_eq!(authorized.runtime_id(), "runtime-a");
    assert_eq!(authorized.host(), "api.example.com");
    assert_eq!(authorized.port(), 443);
    assert_eq!(
        authorized.tunnel_timeout(),
        std::time::Duration::from_secs(60)
    );
}

#[test]
fn managed_policy_contains_no_runtime_secret_or_untrusted_tenant_label() {
    let directory = std::env::temp_dir().join(format!(
        "praxis-node-egress-policy-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = EgressPolicyStore::open(
        &directory,
        &[
            "API.Example.com.".to_string(),
            "git.example.com".to_string(),
        ],
    )
    .unwrap();
    let grant = RuntimeEgressGrant::new("runtime-a", "172.19.0.2".parse().unwrap()).unwrap();
    store.replace(&[grant]).unwrap();
    let raw = std::fs::read_to_string(store.path()).unwrap();
    let parsed = PolicySet::parse(&raw).unwrap();
    assert_eq!(parsed.runtime_count(), 1);
    assert!(!raw.contains("tenant"));
    assert!(!raw.contains("user"));
    assert!(!raw.contains("token"));
    assert!(raw.contains("api.example.com"));
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn public_policy_mode_accepts_read_only_config_map_file_only() {
    use std::os::unix::fs::PermissionsExt;

    let directory = std::env::temp_dir().join(format!(
        "praxis-node-egress-public-policy-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let policy = directory.join("policy.json");
    std::fs::write(&policy, policy_json("")).unwrap();
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o444)).unwrap();

    assert!(PolicySet::load(&policy, PolicyFileAccess::PublicReadOnly).is_ok());
    assert!(PolicySet::load(&policy, PolicyFileAccess::Private).is_err());

    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(PolicySet::load(&policy, PolicyFileAccess::PublicReadOnly).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn policy_rejects_unknown_duplicate_and_unsafe_configuration() {
    assert!(PolicySet::parse(&policy_json(",\"unknown\":true")).is_err());
    let duplicate_field = policy_json("").replace(
        "\"maxTunnelBytes\":1048576,",
        "\"maxTunnelBytes\":1048576,\"maxTunnelBytes\":1048576,",
    );
    assert!(PolicySet::parse(&duplicate_field).is_err());

    let mut duplicate_runtime: serde_json::Value = serde_json::from_str(&policy_json("")).unwrap();
    let duplicate = duplicate_runtime["runtimes"][0].clone();
    duplicate_runtime["runtimes"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    assert!(PolicySet::parse(&duplicate_runtime.to_string()).is_err());

    let excessive_ttl = policy_json("").replace(
        &(NOW + 60_000).to_string(),
        &(NOW - 1_000 + MAX_CAPABILITY_MILLIS + 1).to_string(),
    );
    assert!(PolicySet::parse(&excessive_ttl).is_err());

    let ip_destination = policy_json("").replace("api.example.com", "169.254.169.254");
    assert!(PolicySet::parse(&ip_destination).is_err());

    let invalid_source = policy_json("").replace("172.19.0.2", "127.0.0.1");
    assert!(PolicySet::parse(&invalid_source).is_err());
}

#[test]
fn stale_or_future_policy_does_not_disable_other_runtime_entries() {
    let expired = policy_json("").replace(&(NOW + 60_000).to_string(), &(NOW - 1).to_string());
    let expired_policies = PolicySet::parse(&expired).unwrap();
    let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
    assert!(
        expired_policies
            .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
            .is_err()
    );

    let future = policy_json("").replace(&(NOW - 1_000).to_string(), &(NOW + 1).to_string());
    let future_policies = PolicySet::parse(&future).unwrap();
    let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
    assert!(
        future_policies
            .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
            .is_err()
    );
}

#[test]
fn connect_parser_rejects_auth_and_destination_bypass() {
    for invalid in [
        "GET api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
        "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic forbidden\r\n\r\n",
        "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n",
        "CONNECT api.example.com:80 HTTP/1.1\r\nHost: api.example.com:80\r\n\r\n",
        "CONNECT api.example.com:443 HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n",
    ] {
        assert!(parse_connect_request(invalid.as_bytes(), Vec::new()).is_err());
    }
}

#[test]
fn authorization_scope_cannot_be_replayed_by_other_runtime_or_source() {
    let policies: PolicySet = PolicySet::parse(&policy_json("")).unwrap();
    let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
    assert!(
        policies
            .authorize(request, "172.19.0.3".parse().unwrap(), NOW)
            .is_err()
    );

    let suffix_target =
        "CONNECT api.example.com.evil:443 HTTP/1.1\r\nHost: api.example.com.evil:443\r\n\r\n";
    let request = parse_connect_request(suffix_target.as_bytes(), Vec::new()).unwrap();
    assert!(
        policies
            .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
            .is_err()
    );

    let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
    assert!(
        policies
            .authorize(request, "172.19.0.2".parse().unwrap(), NOW + 60_000)
            .is_err()
    );
}

#[test]
fn per_runtime_connection_and_byte_limits_are_enforced() {
    let limits = RuntimeConnectionLimits::default();
    let first = limits.acquire("runtime-a", 1).unwrap();
    let rejection = limits.acquire("runtime-a", 1).err().unwrap();
    assert_eq!(rejection.response(), RESPONSE_TOO_MANY_REQUESTS);
    drop(first);
    assert!(limits.acquire("runtime-a", 1).is_ok());

    let remaining = std::sync::atomic::AtomicU64::new(10);
    assert!(consume_byte_budget(&remaining, 6));
    assert!(!consume_byte_budget(&remaining, 5));
    assert_eq!(remaining.load(std::sync::atomic::Ordering::Acquire), 4);
    assert!(consume_byte_budget(&remaining, 4));
}

#[tokio::test]
async fn tunnel_copy_stops_before_forwarding_bytes_beyond_budget() {
    use std::sync::{Arc, atomic::AtomicU64};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut source, source_reader) = tokio::io::duplex(64);
    let (destination_writer, mut destination) = tokio::io::duplex(64);
    let copier = tokio::spawn(copy_direction(
        source_reader,
        destination_writer,
        Arc::new(AtomicU64::new(5)),
    ));
    source.write_all(b"123456").await.unwrap();
    source.shutdown().await.unwrap();
    assert!(matches!(copier.await.unwrap(), Err(TunnelError::ByteLimit)));
    let mut received = Vec::new();
    destination.read_to_end(&mut received).await.unwrap();
    assert!(received.is_empty());
}

#[test]
fn destination_ip_filter_rejects_metadata_private_and_reserved_networks() {
    for denied in [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "168.63.129.16",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.0.1",
        "198.18.0.1",
        "224.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
        "2001::1",
        "2002:a9fe:a9fe::1",
        "fec0::1",
    ] {
        assert!(denied_destination_ip(denied.parse::<IpAddr>().unwrap()));
    }
    for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
        assert!(!denied_destination_ip(allowed.parse::<IpAddr>().unwrap()));
    }
}

#[test]
fn hostname_canonicalization_is_exact_not_suffix_wildcard() {
    assert_eq!(
        canonical_hostname("API.Example.COM."),
        Some("api.example.com".to_string())
    );
    for invalid in [
        "",
        "localhost",
        "api.localhost",
        "internal",
        "-api.example",
        "api..example",
    ] {
        assert!(canonical_hostname(invalid).is_none());
    }
}

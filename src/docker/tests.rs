use super::cli::ensure_image_available_with;
use super::config::{RuntimeVolumeConfig, RuntimeVolumeInspection};
use super::inspect::{
    DockerNetworkInspection, RuntimeContainerExpectation, RuntimeImageDefaults,
    RuntimeNetworkExpectation,
};
use super::plans::{
    EgressBrokerCreatePlan, EgressOutboundNetworkPlan, RuntimeCreatePlan, RuntimeNetworkPlan,
    RuntimeResourceFlags, RuntimeWorkload,
};
use super::validation::{
    owner_volume_name, runtime_publish_argument, valid_docker_resource_id,
    validate_docker_security_options, validate_docker_version, validate_pinned_image,
    validate_runtime_bind_address, validate_runtime_container_networks,
    validate_runtime_container_security, validate_runtime_network,
    validate_runtime_policy_revisions, validate_runtime_resources,
};
use super::{
    DEVELOPMENT_GATEWAY_ALIAS, DEVELOPMENT_GIT_BROKER_ALIAS, EGRESS_BROKER_CONTAINER,
    EGRESS_OUTBOUND_NETWORK, RUNTIME_CORE_ULIMIT, RUNTIME_DNS_OPTION, RUNTIME_DNS_SEARCH,
    RUNTIME_DNS_SERVER, RUNTIME_NETWORK_POLICY_REVISION, RUNTIME_NOFILE_ULIMIT,
    RUNTIME_PRIVATE_STATE_TMPFS, RUNTIME_SECCOMP_PROFILE, RUNTIME_SECURITY_PROFILE_REVISION,
    RUNTIME_TMPFS, RUNTIME_UID_GID,
};
use praxis_protocol::{OciImage, RuntimeDriverKind, RuntimeResources, RuntimeSpec};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn runtime_volume_verifies_docker_options_and_owner() {
    let config = RuntimeVolumeConfig::from_args(
        Some("owner-storage".into()),
        Some("size={bytes}".into()),
        vec!["backend=runtime-storage".into()],
    )
    .unwrap()
    .unwrap();
    let fixture = serde_json::json!({
        "Driver": "owner-storage",
        "Labels": {
            "io.praxis.runtime-owner": "runtime-owner-a",
            "io.praxis.runtime.volume-bytes": "1024",
            "io.praxis.runtime.volume-quota": "hard"
        },
        "Options": {"size": "1024", "backend": "runtime-storage"}
    });
    let inspect = |value| serde_json::from_value::<RuntimeVolumeInspection>(value).unwrap();
    let valid = inspect(fixture.clone());
    assert!(valid.verify("runtime-owner-a", 1024, Some(&config)).is_ok());
    assert!(
        valid
            .verify("runtime-owner-b", 1024, Some(&config))
            .is_err()
    );
    assert!(valid.verify("runtime-owner-a", 1024, None).is_err());
    for options in [
        serde_json::Value::Null,
        serde_json::json!({"backend": "runtime-storage"}),
        serde_json::json!({"size": "512", "backend": "runtime-storage"}),
        serde_json::json!({"size": "1024", "backend": "other-storage"}),
        serde_json::json!({"size": "1024", "backend": "runtime-storage", "extra": "option"}),
    ] {
        let mut changed = fixture.clone();
        changed["Options"] = options;
        assert!(
            inspect(changed)
                .verify("runtime-owner-a", 1024, Some(&config))
                .is_err()
        );
    }
}

#[test]
fn runtime_volume_config_rejects_ambiguous_options() {
    for (quota_template, options) in [
        ("size={bytes}", vec!["size=1024"]),
        ("size={bytes}", vec!["backend=a", "backend=b"]),
        ("size{bytes}=1", vec![]),
    ] {
        assert!(
            RuntimeVolumeConfig::from_args(
                Some("owner-storage".into()),
                Some(quota_template.into()),
                options.into_iter().map(String::from).collect(),
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn available_image_is_not_pulled() {
    let pulls = Arc::new(AtomicUsize::new(0));
    let pull_count = pulls.clone();

    ensure_image_available_with(
        || async { Ok(true) },
        || async move {
            pull_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .await
    .unwrap();

    assert_eq!(pulls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn missing_image_is_pulled_once() {
    let pulls = Arc::new(AtomicUsize::new(0));
    let pull_count = pulls.clone();

    ensure_image_available_with(
        || async { Ok(false) },
        || async move {
            pull_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .await
    .unwrap();

    assert_eq!(pulls.load(Ordering::SeqCst), 1);
}

#[test]
fn owner_volume_identity_is_stable_and_does_not_expose_the_owner_key() {
    let first = owner_volume_name("owner-user-a").unwrap();
    let second = owner_volume_name("owner-user-a").unwrap();
    let other = owner_volume_name("owner-user-b").unwrap();

    assert_eq!(first, second);
    assert_ne!(first, other);
    assert!(first.starts_with("praxis-owner-") && first.ends_with("-data"));
    assert!(!first.contains("owner-user-a"));
}

#[test]
fn runtime_policy_revisions_are_code_owned() {
    let valid = RuntimeSpec {
        driver: RuntimeDriverKind::Docker,
        image: OciImage {
            reference: "registry.example/runtime".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
        },
        resources: RuntimeResources {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            volume_bytes: 10 << 30,
            pids_limit: 256,
        },
        security_profile_revision: RUNTIME_SECURITY_PROFILE_REVISION.into(),
        network_policy_revision: RUNTIME_NETWORK_POLICY_REVISION.into(),
    };
    validate_runtime_policy_revisions(&valid).unwrap();

    let mut changed = valid.clone();
    changed.security_profile_revision = "attacker-security".into();
    assert!(validate_runtime_policy_revisions(&changed).is_err());
    changed = valid;
    changed.network_policy_revision = "attacker-network".into();
    assert!(validate_runtime_policy_revisions(&changed).is_err());
}

#[test]
fn docker_resource_identity_is_canonical_lower_hex() {
    assert!(valid_docker_resource_id(&"a".repeat(64)));
    assert!(!valid_docker_resource_id(&"A".repeat(64)));
    assert!(!valid_docker_resource_id("short"));
}

#[test]
fn egress_broker_requires_an_immutable_image_and_minimal_container() {
    let digest = "a".repeat(64);
    validate_pinned_image(&format!("registry.example/praxis-node@sha256:{digest}")).unwrap();
    validate_pinned_image(&format!("sha256:{digest}")).unwrap();
    for invalid in [
        "registry.example/praxis-node:latest".to_string(),
        "registry.example/praxis-node@sha256:short".to_string(),
        format!("registry.example/bad image@sha256:{digest}"),
    ] {
        assert!(validate_pinned_image(&invalid).is_err());
    }

    let image = format!("sha256:{digest}");
    let arguments = EgressBrokerCreatePlan::new(
        &image,
        std::path::Path::new("/var/lib/praxis-node/egress"),
        std::path::Path::new("/var/lib/praxis-node/egress-security"),
        "1000:1000",
    )
    .arguments();
    assert!(has_pair(&arguments, "--name", EGRESS_BROKER_CONTAINER));
    assert!(has_pair(&arguments, "--network", EGRESS_OUTBOUND_NETWORK));
    assert!(has_pair(&arguments, "--user", "1000:1000"));
    assert!(has_pair(&arguments, "--cap-drop", "ALL"));
    assert!(has_pair(
        &arguments,
        "--security-opt",
        "no-new-privileges=true"
    ));
    assert!(arguments.iter().any(|argument| argument == "--read-only"));
    assert!(!arguments.iter().any(|argument| {
        argument == "--publish"
            || argument == "--privileged"
            || argument.contains("docker.sock")
            || argument.contains("host.docker.internal")
    }));

    let network = EgressOutboundNetworkPlan.arguments();
    assert!(has_pair(&network, "--driver", "bridge"));
    assert!(!network.iter().any(|argument| argument == "--internal"));
    assert!(has_pair(
        &network,
        "--opt",
        "com.docker.network.bridge.enable_icc=false"
    ));
}

#[test]
fn runtime_create_plan_keeps_host_and_privileged_controls_out() {
    let workload = RuntimeWorkload::new(
        "praxis-runtime-test",
        "praxis-network-test",
        "owner-test",
        "runtime-test",
        "test",
    );
    let arguments = RuntimeCreatePlan::new(
        workload,
        RuntimeResourceFlags::new("1.000", "3", "1073741824", "256"),
        "http://172.30.0.2:32100",
        "registry.example/runtime@sha256:digest",
    )
    .with_published_port(Some("127.0.0.1::3000"))
    .arguments();

    assert!(has_pair(&arguments, "--user", RUNTIME_UID_GID));
    assert!(has_pair(&arguments, "--network", "praxis-network-test"));
    assert!(has_pair(&arguments, "--cap-drop", "ALL"));
    assert!(has_pair(
        &arguments,
        "--security-opt",
        "no-new-privileges=true"
    ));
    assert!(has_pair(
        &arguments,
        "--security-opt",
        RUNTIME_SECCOMP_PROFILE
    ));
    assert!(has_pair(&arguments, "--ipc", "private"));
    assert!(has_pair(&arguments, "--cgroupns", "private"));
    assert!(has_pair(&arguments, "--restart", "no"));
    assert!(has_pair(&arguments, "--log-driver", "none"));
    assert!(arguments.iter().any(|argument| argument == "--init"));
    assert!(arguments.iter().any(|argument| argument == "--read-only"));
    assert!(has_pair(&arguments, "--tmpfs", RUNTIME_TMPFS));
    assert!(has_pair(&arguments, "--tmpfs", RUNTIME_PRIVATE_STATE_TMPFS));
    assert!(has_pair(&arguments, "--ulimit", RUNTIME_CORE_ULIMIT));
    assert!(has_pair(&arguments, "--ulimit", RUNTIME_NOFILE_ULIMIT));
    assert!(has_pair(&arguments, "--pids-limit", "256"));
    assert!(has_pair(&arguments, "--memory", "1073741824"));
    assert!(has_pair(&arguments, "--memory-swap", "1073741824"));
    assert!(has_pair(&arguments, "--cpus", "1.000"));
    assert!(has_pair(&arguments, "--cpuset-cpus", "3"));
    assert!(has_pair(
        &arguments,
        "--env",
        "HTTPS_PROXY=http://172.30.0.2:32100"
    ));
    assert!(has_pair(
        &arguments,
        "--env",
        "https_proxy=http://172.30.0.2:32100"
    ));
    assert!(has_pair(&arguments, "--dns", RUNTIME_DNS_SERVER));
    assert!(has_pair(&arguments, "--dns-search", RUNTIME_DNS_SEARCH));
    assert!(has_pair(&arguments, "--dns-opt", RUNTIME_DNS_OPTION));
    assert!(
        !arguments.iter().any(|argument| {
            argument.contains("praxis-egress:32100") || argument == "127.0.0.11"
        })
    );
    assert!(has_pair(
        &arguments,
        "--env",
        "NO_PROXY=127.0.0.1,localhost"
    ));
    assert!(has_pair(
        &arguments,
        "--env",
        "no_proxy=127.0.0.1,localhost"
    ));
    for expected in [
        "type=volume,src=test,dst=/workspaces,volume-subpath=workspaces",
        "type=volume,src=test,dst=/var/lib/praxis,volume-subpath=runtime",
        "type=volume,src=test,dst=/home/praxis,volume-subpath=home",
    ] {
        assert!(has_pair(&arguments, "--mount", expected));
    }
    for expected in [
        "HOME=/home/praxis",
        "XDG_CONFIG_HOME=/run/praxis-runtime/state/config",
        "XDG_DATA_HOME=/run/praxis-runtime/state/data",
    ] {
        assert!(has_pair(&arguments, "--env", expected));
    }
    assert!(!arguments.iter().any(|argument| {
        matches!(
            argument.as_str(),
            "--privileged" | "--pid" | "--uts" | "--device" | "--add-host"
        ) || argument.starts_with("GOOSE_PATH_ROOT=")
            || argument.contains("host.docker.internal")
            || argument.contains("/var/run/docker.sock")
    }));
}

#[test]
fn docker_preflight_requires_builtin_seccomp() {
    validate_docker_security_options(r#"["name=seccomp,profile=builtin","name=cgroupns"]"#)
        .unwrap();

    for unavailable in [
        r#"["name=cgroupns"]"#,
        r#"["name=seccomp,profile=unconfined"]"#,
        "not-json",
    ] {
        assert!(validate_docker_security_options(unavailable).is_err());
    }
}

#[test]
fn runtime_resources_must_create_real_limits() {
    let valid = RuntimeResources {
        cpu_millis: 1,
        memory_bytes: 1,
        volume_bytes: 0,
        pids_limit: 1,
    };
    validate_runtime_resources(&valid).unwrap();

    for invalid in [
        RuntimeResources {
            cpu_millis: 0,
            ..valid.clone()
        },
        RuntimeResources {
            memory_bytes: 0,
            ..valid.clone()
        },
        RuntimeResources {
            pids_limit: 0,
            ..valid
        },
    ] {
        assert!(validate_runtime_resources(&invalid).is_err());
    }
}

#[test]
fn runtime_create_plan_mounts_only_public_admission_trust() {
    let mount = "type=bind,src=/etc/praxis/admission-trust-bundle.json,dst=/run/praxis/admission-trust-bundle.json,readonly";
    let workload = RuntimeWorkload::new(
        "praxis-runtime-test",
        "praxis-network-test",
        "owner-test",
        "runtime-test",
        "test",
    );
    let arguments = RuntimeCreatePlan::new(
        workload,
        RuntimeResourceFlags::new("1.000", "3", "1073741824", "256"),
        "http://172.30.0.2:32100",
        "registry.example/runtime@sha256:digest",
    )
    .with_published_port(Some("127.0.0.1::3000"))
    .with_admission_trust_bundle_mount(Some(mount))
    .arguments();

    assert!(has_pair(&arguments, "--mount", mount));
    assert!(has_pair(
        &arguments,
        "--env",
        "PRAXIS_ADMISSION_TRUST_BUNDLE_FILE=/run/praxis/admission-trust-bundle.json"
    ));
    assert!(!arguments.iter().any(|argument| {
        argument.contains("GUARD_TOKEN")
            || argument.contains("SERVICE_TOKEN")
            || argument.contains("ADMISSION_ARTIFACT")
    }));
}

#[test]
fn runtime_create_plan_pins_development_service_aliases() {
    let workload = RuntimeWorkload::new(
        "praxis-runtime-test",
        "praxis-network-test",
        "owner-test",
        "runtime-test",
        "test",
    );
    let arguments = RuntimeCreatePlan::new(
        workload,
        RuntimeResourceFlags::new("1.000", "3", "1073741824", "256"),
        "http://172.30.0.2:32100",
        "registry.example/runtime@sha256:digest",
    )
    .with_published_port(Some("127.0.0.1::3000"))
    .with_development_gateway_host(Some(DEVELOPMENT_GATEWAY_ALIAS))
    .with_development_git_broker_host(Some(DEVELOPMENT_GIT_BROKER_ALIAS))
    .arguments();

    assert_eq!(
        arguments[arguments.len() - 5..],
        [
            "registry.example/runtime@sha256:digest",
            "--development-gateway-host",
            DEVELOPMENT_GATEWAY_ALIAS,
            "--development-git-broker-host",
            DEVELOPMENT_GIT_BROKER_ALIAS,
        ]
    );
    assert!(!arguments.iter().any(|argument| argument.contains("TOKEN")));
}

#[test]
fn runtime_network_plan_is_dedicated_and_owned() {
    let arguments = RuntimeNetworkPlan::new(
        "praxis-network-runtime-test",
        "prxrt-012345678",
        "owner-test",
        "runtime-test",
        "127.0.0.1".parse().unwrap(),
    )
    .arguments();

    assert!(has_pair(&arguments, "--driver", "bridge"));
    assert!(arguments.iter().any(|argument| argument == "--internal"));
    assert!(arguments.iter().any(|argument| argument == "--ipv6=false"));
    assert!(has_pair(
        &arguments,
        "--label",
        "io.praxis.runtime-owner=owner-test"
    ));
    assert!(has_pair(
        &arguments,
        "--label",
        "io.praxis.runtime=runtime-test"
    ));
    assert!(has_pair(
        &arguments,
        "--opt",
        "com.docker.network.bridge.enable_icc=true"
    ));
    assert!(has_pair(
        &arguments,
        "--opt",
        "com.docker.network.bridge.host_binding_ipv4=127.0.0.1"
    ));
    assert!(has_pair(
        &arguments,
        "--opt",
        "com.docker.network.bridge.name=prxrt-012345678"
    ));
    assert_eq!(
        arguments.last().map(String::as_str),
        Some("praxis-network-runtime-test")
    );
}

#[test]
fn runtime_egress_proxy_uses_only_the_attached_private_broker_address() {
    let network = |address: &str, name: &str| {
        serde_json::from_value::<DockerNetworkInspection>(serde_json::json!({
            "Id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "Name": "praxis-network-runtime-test",
            "Driver": "bridge",
            "Internal": true,
            "Attachable": false,
            "Ingress": false,
            "EnableIPv6": false,
            "Containers": {
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
                    "Name": name,
                    "IPv4Address": address
                }
            }
        }))
        .unwrap()
    };

    assert_eq!(
        network("172.30.0.2/24", EGRESS_BROKER_CONTAINER)
            .egress_proxy_url()
            .unwrap(),
        "http://172.30.0.2:32100"
    );
    for invalid in [
        network("8.8.8.8/24", EGRESS_BROKER_CONTAINER),
        network("172.30.0.2", EGRESS_BROKER_CONTAINER),
        network("172.30.0.2/0", EGRESS_BROKER_CONTAINER),
        network("172.30.0.2/24", "attacker-container"),
    ] {
        assert!(invalid.egress_proxy_url().is_err());
    }
}

#[test]
fn runtime_network_inspection_rejects_topology_drift() {
    let valid = r#"{
        "Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "Name":"praxis-network-runtime-test",
        "Driver":"bridge",
        "Internal":true,
        "Attachable":false,
        "Ingress":false,
        "EnableIPv6":false,
        "Labels":{"io.praxis.runtime-owner":"owner-test","io.praxis.runtime":"runtime-test"},
        "Options":{"com.docker.network.bridge.enable_icc":"true","com.docker.network.bridge.host_binding_ipv4":"127.0.0.1","com.docker.network.bridge.name":"prxrt-fb13a725a"},
        "Containers":{
            "broker-id":{"Name":"praxis-runtime-egress"},
            "container-id":{"Name":"praxis-runtime-runtime-test"}
        }
    }"#;
    let validate = |raw: &str| {
        let expectation = RuntimeNetworkExpectation::new(
            "praxis-network-runtime-test",
            "owner-test",
            "runtime-test",
            "127.0.0.1".parse().unwrap(),
            "praxis-runtime-runtime-test",
        );
        validate_runtime_network(raw, &expectation)
    };
    validate(valid).unwrap();

    for invalid in [
        valid.replace("\"Internal\":true", "\"Internal\":false"),
        valid.replace("\"Attachable\":false", "\"Attachable\":true"),
        valid.replace("\"EnableIPv6\":false", "\"EnableIPv6\":true"),
        valid.replace("enable_icc\":\"true", "enable_icc\":\"false"),
        valid.replace("prxrt-fb13a725a", "prxrt-012345678"),
        valid.replace("owner-test\"", "owner-other\""),
        valid.replace(
            "\"Name\":\"praxis-runtime-runtime-test\"",
            "\"Name\":\"praxis-runtime-other\"",
        ),
    ] {
        assert!(validate(&invalid).is_err());
    }
}

#[test]
fn configured_development_services_are_the_only_additional_runtime_network_peers() {
    let valid = r#"{
        "Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "Name":"praxis-network-runtime-test",
        "Driver":"bridge",
        "Internal":true,
        "Attachable":false,
        "Ingress":false,
        "EnableIPv6":false,
        "Labels":{"io.praxis.runtime-owner":"owner-test","io.praxis.runtime":"runtime-test"},
        "Options":{"com.docker.network.bridge.enable_icc":"true","com.docker.network.bridge.host_binding_ipv4":"127.0.0.1","com.docker.network.bridge.name":"prxrt-fb13a725a"},
        "Containers":{
            "broker-id":{"Name":"praxis-runtime-egress"},
            "container-id":{"Name":"praxis-runtime-runtime-test","IPv4Address":"172.19.0.8/24"},
            "gateway-id":{"Name":"praxis-model-development"}
        }
    }"#;
    let expectation = RuntimeNetworkExpectation::new(
        "praxis-network-runtime-test",
        "owner-test",
        "runtime-test",
        "127.0.0.1".parse().unwrap(),
        "praxis-runtime-runtime-test",
    )
    .with_development_gateway_container(Some("praxis-model-development"));
    let verified = validate_runtime_network(valid, &expectation).unwrap();
    assert_eq!(
        verified
            .container_ipv4("praxis-runtime-runtime-test")
            .unwrap()
            .to_string(),
        "172.19.0.8"
    );

    // A detached Compose service can be reconnected, but no grant can be
    // published until full validation succeeds. Foreign peers forbid repair.
    let mut missing: serde_json::Value = serde_json::from_str(valid).unwrap();
    missing["Containers"]
        .as_object_mut()
        .unwrap()
        .remove("gateway-id");
    let missing = missing.to_string();
    let topology = super::validation::validate_runtime_network_topology;
    let repairable = topology(&missing, &expectation).unwrap();
    assert!(!repairable.has_container("praxis-model-development"));
    assert!(validate_runtime_network(&missing, &expectation).is_err());
    let foreign = valid.replace("praxis-model-development", "attacker-container");
    let removal = super::validation::validate_network_removal;
    let mut detached: serde_json::Value = serde_json::from_str(&missing).unwrap();
    assert!(removal(&missing, &expectation).is_err());
    detached["Containers"]
        .as_object_mut()
        .unwrap()
        .remove("container-id");
    assert!(removal(&detached.to_string(), &expectation).is_ok());
    detached["Containers"] = serde_json::json!({});
    let empty = detached.to_string();
    assert!(removal(&empty, &expectation).is_ok());
    assert!(topology(&empty, &expectation).is_err());
    assert!(removal(&empty.replace("owner-test", "other-owner"), &expectation).is_err());
    detached["Containers"]["other"] = serde_json::json!({"Name":"unknown"});
    assert!(removal(&detached.to_string(), &expectation).is_err());
    assert!(topology(&foreign, &expectation).is_err());
    assert!(validate_runtime_network(&foreign, &expectation).is_err());
    let expectation_without_dev = RuntimeNetworkExpectation::new(
        "praxis-network-runtime-test",
        "owner-test",
        "runtime-test",
        "127.0.0.1".parse().unwrap(),
        "praxis-runtime-runtime-test",
    );
    assert!(validate_runtime_network(valid, &expectation_without_dev).is_err());
}

#[test]
fn runtime_container_must_have_exactly_one_dedicated_network() {
    validate_runtime_container_networks(
        r#"{"praxis-network-runtime-test":{"NetworkID":"network-id"}}"#,
        "praxis-network-runtime-test",
    )
    .unwrap();

    for invalid in [
        r#"{}"#,
        r#"{"bridge":{"NetworkID":"network-id"}}"#,
        r#"{"praxis-network-runtime-test":{},"bridge":{}}"#,
        "not-json",
    ] {
        assert!(
            validate_runtime_container_networks(invalid, "praxis-network-runtime-test").is_err()
        );
    }
}

#[test]
fn runtime_container_security_is_revalidated_from_docker_inspect() {
    let resources = RuntimeResources {
        cpu_millis: 1000,
        memory_bytes: 1_073_741_824,
        volume_bytes: 0,
        pids_limit: 256,
    };
    let image_environment = vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_string()];
    let image_entrypoint = vec!["/usr/local/bin/goose".to_string(), "runtime".to_string()];
    let workload = RuntimeWorkload::new(
        "praxis-runtime-runtime-test",
        "praxis-network-runtime-test",
        "owner-test",
        "runtime-test",
        "praxis-runtime-runtime-test-data",
    );
    let expected = RuntimeContainerExpectation::new(
        workload,
        "registry.example/runtime@sha256:digest",
        &resources,
        &[3],
        "127.0.0.1".parse().unwrap(),
        "http://172.30.0.2:32100",
        RuntimeImageDefaults::new(&image_environment, &image_entrypoint, &[]),
    );
    let config = serde_json::json!({
        "User": "10001:10001",
        "Image": "registry.example/runtime@sha256:digest",
        "WorkingDir": "/workspaces",
        "Entrypoint": ["/usr/local/bin/goose", "runtime"],
        "Cmd": null,
        "Env": [
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "HTTPS_PROXY=http://172.30.0.2:32100",
            "https_proxy=http://172.30.0.2:32100",
            "NO_PROXY=127.0.0.1,localhost",
            "no_proxy=127.0.0.1,localhost",
            "HOME=/home/praxis",
            "XDG_CONFIG_HOME=/run/praxis-runtime/state/config",
            "XDG_DATA_HOME=/run/praxis-runtime/state/data"
        ],
        "Labels": {
            "io.praxis.runtime-owner": "owner-test",
            "io.praxis.runtime": "runtime-test"
        }
    });
    let host_config = serde_json::json!({
        "Privileged": false,
        "ReadonlyRootfs": true,
        "AutoRemove": false,
        "Init": true,
        "PidMode": "",
        "IpcMode": "private",
        "UTSMode": "",
        "CgroupnsMode": "private",
        "NetworkMode": "praxis-network-runtime-test",
        "Dns": ["127.0.0.1"],
        "DnsSearch": ["."],
        "DnsOptions": ["ndots:0"],
        "CapAdd": null,
        "CapDrop": ["ALL"],
        "SecurityOpt": ["no-new-privileges:true", "seccomp=builtin"],
        "Devices": [],
        "DeviceRequests": null,
        "Binds": null,
        "Mounts": [
            {
                "Type": "volume",
                "Source": "praxis-runtime-runtime-test-data",
                "Target": "/workspaces",
                "VolumeOptions": {"Subpath": "workspaces"}
            },
            {
                "Type": "volume",
                "Source": "praxis-runtime-runtime-test-data",
                "Target": "/var/lib/praxis",
                "ReadOnly": false,
                "VolumeOptions": {"Subpath": "runtime"}
            },
            {
                "Type": "volume",
                "Source": "praxis-runtime-runtime-test-data",
                "Target": "/home/praxis",
                "ReadOnly": false,
                "VolumeOptions": {"Subpath": "home"}
            }
        ],
        "Links": null,
        "VolumesFrom": null,
        "ExtraHosts": null,
        "Sysctls": null,
        "Tmpfs": {
            "/tmp": "rw,noexec,nosuid,nodev,size=256m",
            "/run/praxis-runtime/state": "rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=0700"
        },
        "PortBindings": {
            "3000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}]
        },
        "RestartPolicy": {"Name": "no"},
        "LogConfig": {"Type": "none", "Config": {}},
        "Memory": 1073741824_i64,
        "MemorySwap": 1073741824_i64,
        "NanoCpus": 1000000000_i64,"CpusetCpus":"3",
        "PidsLimit": 256,
        "Ulimits": [
            {"Name": "core", "Soft": 0, "Hard": 0},
            {"Name": "nofile", "Soft": 4096, "Hard": 4096}
        ]
    });
    let valid = serde_json::json!({
        "Name": "/praxis-runtime-runtime-test",
        "Args": ["runtime"],
        "Config": config,
        "HostConfig": host_config,
        "Id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "State": {"Running": true, "StartedAt": "2026-12-10T01:02:03.123456789Z"},
        "NetworkSettings": {
            "Ports": {
                "3000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}]
            }
        },
        "Mounts": [
            {
                "Type": "volume",
                "Name": "praxis-runtime-runtime-test-data",
                "Source": "/var/lib/docker/volumes/praxis-runtime-runtime-test-data/_data/workspaces",
                "Destination": "/workspaces",
                "RW": true
            },
            {
                "Type": "volume",
                "Name": "praxis-runtime-runtime-test-data",
                "Source": "/var/lib/docker/volumes/praxis-runtime-runtime-test-data/_data/runtime",
                "Destination": "/var/lib/praxis",
                "RW": true
            },
            {
                "Type": "volume",
                "Name": "praxis-runtime-runtime-test-data",
                "Source": "/var/lib/docker/volumes/praxis-runtime-runtime-test-data/_data/home",
                "Destination": "/home/praxis",
                "RW": true
            }
        ]
    });
    validate_runtime_container_security(&valid.to_string(), &expected).unwrap();

    let changed = |pointer: &str, value: serde_json::Value| {
        let mut document = valid.clone();
        *document.pointer_mut(pointer).unwrap() = value;
        document.to_string()
    };
    let rejected = [
        changed("/Config/User", serde_json::json!("0:0")),
        changed("/Config/Entrypoint", serde_json::json!(["/bin/sh", "-c"])),
        changed(
            "/Config/Cmd",
            serde_json::json!(["--development-gateway-host", "attacker"]),
        ),
        changed("/Args", serde_json::json!(["runtime", "--extra"])),
        changed(
            "/Config/Env/1",
            serde_json::json!("HTTPS_PROXY=http://praxis-egress:32100"),
        ),
        changed(
            "/Config/Env",
            serde_json::json!([
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "HTTPS_PROXY=http://172.30.0.2:32100",
                "https_proxy=http://172.30.0.2:32100",
                "NO_PROXY=127.0.0.1,localhost",
                "no_proxy=127.0.0.1,localhost",
                "HOME=/home/praxis",
                "XDG_CONFIG_HOME=/run/praxis-runtime/state/config",
                "XDG_DATA_HOME=/run/praxis-runtime/state/data",
                "AWS_SECRET_ACCESS_KEY=attacker-controlled"
            ]),
        ),
        changed(
            "/Config/Image",
            serde_json::json!("registry.example/other:latest"),
        ),
        changed(
            "/Config/Labels/io.praxis.runtime",
            serde_json::json!("runtime-other"),
        ),
        changed("/HostConfig/Privileged", serde_json::json!(true)),
        changed("/HostConfig/ReadonlyRootfs", serde_json::json!(false)),
        changed("/HostConfig/Init", serde_json::json!(false)),
        changed("/HostConfig/PidMode", serde_json::json!("host")),
        changed("/HostConfig/IpcMode", serde_json::json!("host")),
        changed("/HostConfig/UTSMode", serde_json::json!("host")),
        changed("/HostConfig/CgroupnsMode", serde_json::json!("host")),
        changed("/HostConfig/NetworkMode", serde_json::json!("host")),
        changed("/HostConfig/Dns", serde_json::json!(["127.0.0.11"])),
        changed("/HostConfig/Dns", serde_json::Value::Null),
        changed("/HostConfig/DnsSearch", serde_json::json!(["example.com"])),
        changed("/HostConfig/DnsOptions", serde_json::json!([])),
        changed("/HostConfig/CapAdd", serde_json::json!(["SYS_ADMIN"])),
        changed("/HostConfig/CapDrop", serde_json::json!([])),
        changed(
            "/HostConfig/SecurityOpt",
            serde_json::json!(["seccomp=unconfined"]),
        ),
        changed(
            "/HostConfig/Devices",
            serde_json::json!([{"PathOnHost": "/dev/kvm"}]),
        ),
        changed(
            "/HostConfig/Binds",
            serde_json::json!(["/var/run/docker.sock:/var/run/docker.sock"]),
        ),
        changed(
            "/HostConfig/Mounts/0/VolumeOptions/Subpath",
            serde_json::json!("home"),
        ),
        changed(
            "/HostConfig/ExtraHosts",
            serde_json::json!(["host.docker.internal:host-gateway"]),
        ),
        changed("/HostConfig/CpusetCpus", serde_json::json!("2")),
        changed("/HostConfig/CpusetCpus", serde_json::json!("3-4")),
        changed("/HostConfig/MemorySwap", serde_json::json!(-1)),
        changed("/HostConfig/LogConfig/Type", serde_json::json!("json-file")),
        changed(
            "/HostConfig/Tmpfs/~1tmp",
            serde_json::json!("rw,size=268435456"),
        ),
        changed(
            "/HostConfig/Tmpfs/~1run~1praxis-runtime~1state",
            serde_json::json!("rw,noexec,nosuid,nodev,size=67108864,uid=0,gid=0,mode=0700"),
        ),
        changed("/HostConfig/Ulimits/1/Hard", serde_json::json!(65535)),
        changed(
            "/HostConfig/PortBindings/3000~1tcp/0/HostIp",
            serde_json::json!("0.0.0.0"),
        ),
        changed(
            "/NetworkSettings/Ports/3000~1tcp/0/HostIp",
            serde_json::json!("0.0.0.0"),
        ),
        changed(
            "/Mounts/0/Name",
            serde_json::json!("other-user-runtime-data"),
        ),
    ];
    for inspection in rejected {
        assert!(validate_runtime_container_security(&inspection, &expected).is_err());
    }

    let mut extra_mount = valid.clone();
    extra_mount["Mounts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "Type": "bind",
            "Name": "",
            "Source": "/var/run/docker.sock",
            "Destination": "/var/run/docker.sock",
            "RW": true
        }));
    assert!(validate_runtime_container_security(&extra_mount.to_string(), &expected).is_err());

    for host_credential_path in [
        "/home/platform/.codex",
        "/home/platform/.claude",
        "/home/platform/.aws",
        "/home/platform/.git-credentials",
    ] {
        let mut credential_mount = valid.clone();
        credential_mount["Mounts"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "Type": "bind",
                "Name": "",
                "Source": host_credential_path,
                "Destination": "/home/praxis/injected",
                "RW": false
            }));
        assert!(
            validate_runtime_container_security(&credential_mount.to_string(), &expected).is_err(),
            "accepted host credential bind mount {host_credential_path}"
        );
    }

    for shared_credential_env in [
        "OPENAI_API_KEY=shared-fixture",
        "ANTHROPIC_API_KEY=shared-fixture",
        "CODEX_HOME=/shared/codex",
        "CLAUDE_CODE_USE_BEDROCK=1",
        "CLAUDE_CODE_OAUTH_TOKEN=shared-fixture",
        "CLAUDE_CONFIG_DIR=/shared/claude",
        "GITHUB_TOKEN=shared-fixture",
        "GH_TOKEN=shared-fixture",
        "GIT_ASKPASS=/usr/local/bin/platform-askpass",
        "AWS_ACCESS_KEY_ID=shared-fixture",
        "AWS_SECRET_ACCESS_KEY=shared-fixture",
        "AWS_PROFILE=platform-prod",
        "GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/gcp.json",
    ] {
        let image_env = vec![
            "PATH=/usr/local/bin:/usr/bin:/bin".to_string(),
            shared_credential_env.to_string(),
        ];
        let image_expected = RuntimeContainerExpectation::new(
            workload,
            "registry.example/runtime@sha256:digest",
            &resources,
            &[3],
            "127.0.0.1".parse().unwrap(),
            "http://172.30.0.2:32100",
            RuntimeImageDefaults::new(&image_env, &image_entrypoint, &[]),
        );
        let mut injected = valid.clone();
        injected["Config"]["Env"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!(shared_credential_env));
        assert!(
            validate_runtime_container_security(&injected.to_string(), &image_expected).is_err(),
            "accepted Runtime image with shared credential env {shared_credential_env}"
        );
    }

    let mut unpublished = valid.clone();
    unpublished["HostConfig"]["PortBindings"] = serde_json::json!({});
    unpublished["NetworkSettings"]["Ports"] = serde_json::json!({"3000/tcp": null});
    validate_runtime_container_security(&unpublished.to_string(), &expected).unwrap();

    let mut unpublished_unexpected_active = unpublished.clone();
    unpublished_unexpected_active["NetworkSettings"]["Ports"] = serde_json::json!({
        "3000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "49152"}]
    });
    assert!(
        validate_runtime_container_security(&unpublished_unexpected_active.to_string(), &expected)
            .is_err()
    );
}

#[test]
fn docker_version_must_protect_loopback_published_ports() {
    for supported in ["28.0.0", "29.10.1", "100.0.0"] {
        validate_docker_version(supported).unwrap();
    }
    for unsupported in ["27.5.1", "", "not-a-version"] {
        assert!(validate_docker_version(unsupported).is_err());
    }
}

#[test]
fn runtime_publish_argument_handles_ipv4_and_ipv6_loopback() {
    assert_eq!(
        runtime_publish_argument("127.0.0.1".parse().unwrap()),
        "127.0.0.1::3000"
    );
    assert_eq!(
        runtime_publish_argument("::1".parse().unwrap()),
        "[::1]::3000"
    );
}

#[test]
fn runtime_ports_must_bind_only_to_loopback() {
    for allowed in ["127.0.0.1", "::1"] {
        validate_runtime_bind_address(allowed.parse().unwrap()).unwrap();
    }
    for rejected in ["0.0.0.0", "10.0.0.5", "169.254.169.254", "::"] {
        assert!(validate_runtime_bind_address(rejected.parse().unwrap()).is_err());
    }
}

fn has_pair(arguments: &[String], key: &str, value: &str) -> bool {
    arguments
        .windows(2)
        .any(|pair| pair[0] == key && pair[1] == value)
}

#[test]
fn podman_host_requires_rootless_seccomp_crun_and_delegation() {
    let info = serde_json::json!({
        "host": {
            "security": {"rootless":true, "seccompEnabled":true, "seccompProfilePath":super::PODMAN_SECCOMP_PATH},
            "ociRuntime": {"name":"crun"},
            "cgroupVersion":"v2", "cgroupManager":"systemd",
            "cgroupControllers":["cpu","memory","pids","cpuset"]
        }
    });
    let check = |v: &serde_json::Value| super::validation::validate_podman_host(&v.to_string());
    check(&info).unwrap();
    for field in [
        "/host/security/seccompProfilePath",
        "/host/security/rootless",
        "/host/security/seccompEnabled",
        "/host/ociRuntime/name",
        "/host/cgroupVersion",
        "/host/cgroupManager",
        "/host/cgroupControllers/3",
    ] {
        let mut changed = info.clone();
        *changed.pointer_mut(field).unwrap() = serde_json::Value::Null;
        assert!(check(&changed).is_err(), "{field}");
    }
}

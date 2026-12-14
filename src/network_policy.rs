use anyhow::{Result, ensure};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    error::Error,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use url::Url;

#[derive(Clone, Copy)]
struct AddressPolicy {
    allow_loopback: bool,
    require_private: bool,
}

#[derive(Clone, Copy)]
struct GuardedResolver {
    policy: AddressPolicy,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy;
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|_| resolver_error())?;
            let mut addresses = resolved.collect::<Vec<_>>();
            if addresses.is_empty()
                || addresses
                    .iter()
                    .any(|address| !allowed_address(address.ip(), policy))
            {
                return Err(resolver_error());
            }
            addresses.sort_unstable();
            addresses.dedup();
            let addresses: Addrs = Box::new(addresses.into_iter());
            Ok(addresses)
        })
    }
}

pub fn validate_control_endpoint(endpoint: &Url, development: bool) -> Result<()> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Control endpoint host is required"))?;
    let loopback = loopback_host(host);
    let policy = match endpoint.scheme() {
        "https" => AddressPolicy {
            allow_loopback: development && loopback,
            require_private: false,
        },
        "http" if development => AddressPolicy {
            allow_loopback: loopback,
            require_private: !loopback,
        },
        _ => anyhow::bail!("Control endpoint transport is forbidden"),
    };
    ensure!(
        !loopback || policy.allow_loopback,
        "Control endpoint address is forbidden"
    );
    validate_literal(endpoint, policy)
}

pub fn service_client_builder(endpoint: &Url) -> Result<reqwest::ClientBuilder> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("service endpoint host is required"))?;
    let loopback = loopback_host(host);
    let policy = AddressPolicy {
        allow_loopback: loopback,
        require_private: endpoint.scheme() == "http" && !loopback,
    };
    validate_literal(endpoint, policy)?;
    Ok(reqwest::Client::builder()
        .dns_resolver(GuardedResolver { policy })
        .no_proxy())
}

pub fn validate_private_endpoint(endpoint: &Url) -> Result<()> {
    ensure!(
        endpoint.scheme() == "http"
            && endpoint.host_str().is_some()
            && endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.query().is_none()
            && endpoint.fragment().is_none()
            && matches!(endpoint.path(), "" | "/"),
        "private service endpoint is invalid"
    );
    validate_literal(endpoint, private_policy())
}

pub fn private_service_client_builder() -> reqwest::ClientBuilder {
    let policy = private_policy();
    reqwest::Client::builder()
        .dns_resolver(GuardedResolver { policy })
        .no_proxy()
}

pub fn validate_relay_endpoint_address(endpoint: &Url, allow_loopback: bool) -> Result<()> {
    validate_literal(
        endpoint,
        AddressPolicy {
            allow_loopback,
            require_private: false,
        },
    )
}

pub fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn private_policy() -> AddressPolicy {
    AddressPolicy {
        allow_loopback: true,
        require_private: true,
    }
}

fn validate_literal(endpoint: &Url, policy: AddressPolicy) -> Result<()> {
    let host = endpoint
        .host()
        .ok_or_else(|| anyhow::anyhow!("endpoint host is required"))?;
    let address = match host {
        url::Host::Ipv4(address) => Some(IpAddr::V4(address)),
        url::Host::Ipv6(address) => Some(IpAddr::V6(address)),
        url::Host::Domain(_) => None,
    };
    if let Some(address) = address {
        ensure!(
            allowed_address(address, policy),
            "endpoint address is forbidden"
        );
    }
    Ok(())
}

fn allowed_address(address: IpAddr, policy: AddressPolicy) -> bool {
    let address = normalize(address);
    if always_forbidden(address) {
        return false;
    }
    if address.is_loopback() {
        return policy.allow_loopback;
    }
    !policy.require_private || private_address(address)
}

fn always_forbidden(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let octets = address.octets();
            address.is_unspecified()
                || address.is_multicast()
                || address.is_link_local()
                || address.is_broadcast()
                || octets[0] == 0
                || octets[0] == 100 && (64..=127).contains(&octets[1])
                || address == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(address) => {
            let segments = address.segments();
            address.is_unspecified()
                || address.is_multicast()
                || address.is_unicast_link_local()
                || segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                || segments[..3] == [0x0064, 0xff9b, 1]
                || address == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || address == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn private_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => address.segments()[0] & 0xfe00 == 0xfc00,
    }
}

fn normalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

fn resolver_error() -> Box<dyn Error + Send + Sync> {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "destination is not allowed",
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infrastructure_and_translation_addresses_are_always_forbidden() {
        let policy = AddressPolicy {
            allow_loopback: true,
            require_private: false,
        };
        for value in [
            "0.0.0.0",
            "168.63.129.16",
            "169.254.169.254",
            "100.100.100.200",
            "255.255.255.255",
            "ff02::1",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "fd00:ec2::254",
            "fd20:ce::254",
            "::ffff:169.254.169.254",
        ] {
            assert!(!allowed_address(value.parse().unwrap(), policy), "{value}");
        }
    }

    #[test]
    fn private_policy_rejects_public_and_accepts_private_or_loopback() {
        let policy = private_policy();
        assert!(allowed_address("127.0.0.1".parse().unwrap(), policy));
        assert!(allowed_address("10.0.0.8".parse().unwrap(), policy));
        assert!(allowed_address("fd12::8".parse().unwrap(), policy));
        assert!(!allowed_address("8.8.8.8".parse().unwrap(), policy));
    }
}

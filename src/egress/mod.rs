#[cfg(target_os = "linux")]
mod ingress;
#[cfg(target_os = "linux")]
pub mod member;
mod network;
mod policy;
mod proxy;

#[cfg(test)]
mod tests;

pub use policy::{EgressPolicyStore, RuntimeEgressGrant};
pub use proxy::{EgressArgs, run};

use std::time::Duration;

const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_RUNTIME_POLICIES: usize = 4096;
const MAX_DESTINATIONS: usize = 128;
const MAX_RESOLVED_ADDRESSES: usize = 16;
const MAX_CONNECT_HEAD_BYTES: usize = 16 * 1024;
const MAX_CAPABILITY_MILLIS: i64 = 60 * 60 * 1000;
const MAX_TUNNEL_SECONDS: u64 = 60 * 60;
const MAX_TUNNEL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_RUNTIME_TUNNELS: usize = 256;
const CONNECT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MANAGED_POLICY_MILLIS: i64 = 10 * 60 * 1000;
const MANAGED_TUNNEL_SECONDS: u64 = 5 * 60;
const MANAGED_TUNNEL_BYTES: u64 = 256 * 1024 * 1024;
const MANAGED_RUNTIME_TUNNELS: usize = 64;

const RESPONSE_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_TOO_MANY_REQUESTS: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_ESTABLISHED: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: praxis-egress\r\n\r\n";

fn now_unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

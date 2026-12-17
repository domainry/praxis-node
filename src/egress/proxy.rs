use super::network::{canonical_hostname, denied_destination_ip};
use super::policy::{AuthorizedConnect, ConnectRequest, PolicyFileAccess, PolicySet, Rejection};
use super::{
    CONNECT_HEAD_TIMEOUT, DNS_TIMEOUT, MAX_CONNECT_HEAD_BYTES, MAX_RESOLVED_ADDRESSES,
    OUTBOUND_CONNECT_TIMEOUT, RESPONSE_ESTABLISHED, RESPONSE_UNAVAILABLE, now_unix_millis,
};
use crate::egress_security::{BrokerEventSpool, EgressDenialReason, EgressSecurityEvent};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Args)]
pub struct EgressArgs {
    #[arg(long)]
    policy_file: PathBuf,
    #[arg(long)]
    security_event_spool: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    public_policy_file: bool,
    #[arg(long, default_value = "0.0.0.0:32100")]
    listen: SocketAddr,
    #[arg(long, default_value_t = 1024)]
    max_connections: usize,
}

#[derive(Default)]
pub(super) struct RuntimeConnectionLimits {
    active: Mutex<HashMap<String, usize>>,
}

pub(super) struct RuntimeConnectionPermit<'a> {
    limits: &'a RuntimeConnectionLimits,
    runtime_id: String,
}

impl RuntimeConnectionLimits {
    pub(super) fn acquire(
        &self,
        runtime_id: &str,
        maximum: usize,
    ) -> std::result::Result<RuntimeConnectionPermit<'_>, Rejection> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| Rejection::unavailable(EgressDenialReason::RuntimeLimitUnavailable))?;
        let count = active.entry(runtime_id.to_string()).or_default();
        if *count >= maximum {
            return Err(Rejection::too_many_requests(
                EgressDenialReason::RuntimeConnectionLimitReached,
            ));
        }
        *count += 1;
        Ok(RuntimeConnectionPermit {
            limits: self,
            runtime_id: runtime_id.to_string(),
        })
    }
}

impl Drop for RuntimeConnectionPermit<'_> {
    fn drop(&mut self) {
        let Ok(mut active) = self.limits.active.lock() else {
            return;
        };
        let Some(count) = active.get_mut(&self.runtime_id) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            active.remove(&self.runtime_id);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum TunnelError {
    ByteLimit,
    Io,
}

struct TunnelBuffer([u8; 16 * 1024]);

impl Drop for TunnelBuffer {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub async fn run(args: EgressArgs) -> Result<()> {
    ensure!(
        args.max_connections > 0 && args.max_connections <= 65_536,
        "Egress max connections must be between 1 and 65536"
    );
    let policy_access = if args.public_policy_file {
        PolicyFileAccess::PublicReadOnly
    } else {
        PolicyFileAccess::Private
    };
    PolicySet::load(&args.policy_file, policy_access)?;
    let security_journal = args
        .security_event_spool
        .map(BrokerEventSpool::open)
        .transpose()?
        .map(Arc::new);
    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("bind Praxis Runtime Egress Broker to {}", args.listen))?;
    let limit = Arc::new(Semaphore::new(args.max_connections));
    let runtime_connections = Arc::new(RuntimeConnectionLimits::default());
    tracing::info!(address = %args.listen, "Praxis Runtime Egress Broker started");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let permit = match limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _ = stream.write_all(RESPONSE_UNAVAILABLE).await;
                if let Some(journal) = &security_journal
                    && journal
                        .record(EgressSecurityEvent::denied(
                            EgressDenialReason::BrokerCapacityExceeded,
                        ))
                        .await
                        .is_err()
                {
                    tracing::error!("Runtime egress security event persistence failed");
                }
                continue;
            }
        };
        let policy_file = args.policy_file.clone();
        let runtime_connections = runtime_connections.clone();
        let security_journal = security_journal.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(rejection) = serve_connection(
                &mut stream,
                peer,
                &policy_file,
                policy_access,
                &runtime_connections,
            )
            .await
            {
                let (response, event) = rejection.into_parts();
                let _ = stream.write_all(response).await;
                let reason = event.reason().code();
                if let Some(journal) = security_journal
                    && journal.record(event).await.is_err()
                {
                    tracing::error!("Runtime egress security event persistence failed");
                }
                tracing::warn!(reason, "Runtime egress connection rejected");
            }
        });
    }
}

async fn serve_connection(
    inbound: &mut TcpStream,
    peer: SocketAddr,
    policy_file: &Path,
    policy_access: PolicyFileAccess,
    runtime_connections: &RuntimeConnectionLimits,
) -> std::result::Result<(), Rejection> {
    let request = read_connect_request(inbound).await?;
    let now = now_unix_millis();
    let policies = PolicySet::load(policy_file, policy_access)
        .map_err(|_| Rejection::unavailable(EgressDenialReason::PolicyUnavailable))?;
    let authorized = policies.authorize(request, peer.ip(), now)?;
    tunnel(inbound, authorized, runtime_connections).await
}

pub(super) async fn tunnel(
    inbound: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    authorized: AuthorizedConnect,
    runtime_connections: &RuntimeConnectionLimits,
) -> std::result::Result<(), Rejection> {
    let _runtime_permit = runtime_connections
        .acquire(authorized.runtime_id(), authorized.max_concurrent_tunnels())
        .map_err(|rejection| {
            rejection
                .with_runtime(authorized.runtime_id())
                .with_destination(authorized.host(), authorized.port())
        })?;
    let buffered_bytes = u64::try_from(authorized.buffered_tunnel_bytes().len()).map_err(|_| {
        Rejection::forbidden(EgressDenialReason::TunnelByteLimitExceeded)
            .with_runtime(authorized.runtime_id())
            .with_destination(authorized.host(), authorized.port())
    })?;
    if buffered_bytes > authorized.max_tunnel_bytes() {
        return Err(
            Rejection::forbidden(EgressDenialReason::TunnelByteLimitExceeded)
                .with_runtime(authorized.runtime_id())
                .with_destination(authorized.host(), authorized.port()),
        );
    }
    let mut outbound = connect_destination(authorized.host(), authorized.port())
        .await
        .map_err(|rejection| {
            rejection
                .with_runtime(authorized.runtime_id())
                .with_destination(authorized.host(), authorized.port())
        })?;
    if !authorized.buffered_tunnel_bytes().is_empty() {
        outbound
            .write_all(authorized.buffered_tunnel_bytes())
            .await
            .map_err(|_| {
                Rejection::bad_gateway(EgressDenialReason::DestinationWriteFailed)
                    .with_runtime(authorized.runtime_id())
                    .with_destination(authorized.host(), authorized.port())
            })?;
    }
    inbound.write_all(RESPONSE_ESTABLISHED).await.map_err(|_| {
        Rejection::bad_gateway(EgressDenialReason::ClientResponseFailed)
            .with_runtime(authorized.runtime_id())
            .with_destination(authorized.host(), authorized.port())
    })?;
    let remaining_bytes = authorized.max_tunnel_bytes() - buffered_bytes;
    let tunnel = copy_tunnel(inbound, &mut outbound, remaining_bytes);
    let end_reason = match tokio::time::timeout(authorized.tunnel_timeout(), tunnel).await {
        Err(_) => "capability lifetime reached",
        Ok(Err(TunnelError::ByteLimit)) => "byte limit reached",
        Ok(Err(TunnelError::Io)) => "transport closed with error",
        Ok(Ok(())) => "peer closed",
    };
    tracing::info!(reason = end_reason, "Runtime egress tunnel closed");
    Ok(())
}

pub(super) async fn read_connect_request(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::result::Result<ConnectRequest, Rejection> {
    let mut bytes = Vec::with_capacity(2048);
    let header_end = tokio::time::timeout(CONNECT_HEAD_TIMEOUT, async {
        loop {
            if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                return Ok(index + 4);
            }
            if bytes.len() >= MAX_CONNECT_HEAD_BYTES {
                return Err(Rejection::bad_request(
                    EgressDenialReason::ConnectHeadersExceeded,
                ));
            }
            let remaining = MAX_CONNECT_HEAD_BYTES - bytes.len();
            let mut buffer = [0_u8; 2048];
            let read_limit = remaining.min(buffer.len());
            let read = stream
                .read(&mut buffer[..read_limit])
                .await
                .map_err(|_| Rejection::bad_request(EgressDenialReason::ConnectReadFailed))?;
            if read == 0 {
                return Err(Rejection::bad_request(EgressDenialReason::ConnectTruncated));
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
    })
    .await
    .map_err(|_| Rejection::bad_request(EgressDenialReason::ConnectTimedOut));
    let result = match header_end {
        Ok(Ok(header_end)) => {
            parse_connect_request(&bytes[..header_end], bytes[header_end..].to_vec())
        }
        Ok(Err(rejection)) | Err(rejection) => Err(rejection),
    };
    bytes.fill(0);
    result
}

pub(super) fn parse_connect_request(
    head: &[u8],
    buffered_tunnel_bytes: Vec<u8>,
) -> std::result::Result<ConnectRequest, Rejection> {
    let head = std::str::from_utf8(head)
        .map_err(|_| Rejection::bad_request(EgressDenialReason::ConnectEncodingInvalid))?;
    let mut lines = head.strip_suffix("\r\n\r\n").unwrap_or(head).split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| Rejection::bad_request(EgressDenialReason::ConnectRequestInvalid))?;
    let mut request_parts = request_line.split(' ');
    let method = request_parts.next().unwrap_or_default();
    let authority = request_parts.next().unwrap_or_default();
    let version = request_parts.next().unwrap_or_default();
    if method != "CONNECT" || version != "HTTP/1.1" || request_parts.next().is_some() {
        return Err(Rejection::bad_request(
            EgressDenialReason::ConnectRequestInvalid,
        ));
    }
    let (host, port) = parse_authority(authority)?;
    let mut request_host = None;
    let mut header_count = 0_usize;
    for line in lines {
        header_count += 1;
        if header_count > 64 || line.starts_with([' ', '\t']) {
            return Err(Rejection::bad_request(
                EgressDenialReason::ConnectHeadersInvalid,
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Rejection::bad_request(EgressDenialReason::ConnectHeadersInvalid))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("proxy-authorization") {
            return Err(Rejection::bad_request(
                EgressDenialReason::ProxyAuthenticationForbidden,
            ));
        }
        if name.eq_ignore_ascii_case("host") && request_host.replace(value).is_some() {
            return Err(Rejection::bad_request(
                EgressDenialReason::HostHeaderDuplicated,
            ));
        }
    }
    if request_host != Some(authority) {
        return Err(Rejection::bad_request(
            EgressDenialReason::HostTargetMismatch,
        ));
    }
    Ok(ConnectRequest::new(host, port, buffered_tunnel_bytes))
}

fn parse_authority(authority: &str) -> std::result::Result<(String, u16), Rejection> {
    if authority.contains(['[', ']']) {
        return Err(Rejection::forbidden(
            EgressDenialReason::DestinationIpLiteralForbidden,
        ));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| Rejection::bad_request(EgressDenialReason::DestinationTargetInvalid))?;
    if host.contains(':') {
        return Err(Rejection::forbidden(
            EgressDenialReason::DestinationIpLiteralForbidden,
        ));
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        let reason = if denied_destination_ip(address) {
            EgressDenialReason::DestinationNetworkForbidden
        } else {
            EgressDenialReason::DestinationIpLiteralForbidden
        };
        return Err(Rejection::forbidden(reason));
    }
    let host = canonical_hostname(host)
        .ok_or_else(|| Rejection::bad_request(EgressDenialReason::DestinationHostnameInvalid))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| Rejection::bad_request(EgressDenialReason::DestinationPortInvalid))?;
    if port != 443 {
        return Err(Rejection::forbidden(
            EgressDenialReason::DestinationPortForbidden,
        ));
    }
    Ok((host, port))
}

async fn copy_tunnel(
    inbound: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    outbound: &mut TcpStream,
    byte_budget: u64,
) -> std::result::Result<(), TunnelError> {
    let remaining = Arc::new(AtomicU64::new(byte_budget));
    let (inbound_reader, inbound_writer) = tokio::io::split(inbound);
    let (outbound_reader, outbound_writer) = outbound.split();
    tokio::try_join!(
        copy_direction(inbound_reader, outbound_writer, remaining.clone()),
        copy_direction(outbound_reader, inbound_writer, remaining),
    )?;
    Ok(())
}

pub(super) async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    remaining: Arc<AtomicU64>,
) -> std::result::Result<(), TunnelError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = TunnelBuffer([0_u8; 16 * 1024]);
    loop {
        let read = reader
            .read(&mut buffer.0)
            .await
            .map_err(|_| TunnelError::Io)?;
        if read == 0 {
            writer.shutdown().await.map_err(|_| TunnelError::Io)?;
            return Ok(());
        }
        if !consume_byte_budget(&remaining, read as u64) {
            buffer.0.fill(0);
            return Err(TunnelError::ByteLimit);
        }
        let result = writer.write_all(&buffer.0[..read]).await;
        buffer.0[..read].fill(0);
        result.map_err(|_| TunnelError::Io)?;
    }
}

pub(super) fn consume_byte_budget(remaining: &AtomicU64, amount: u64) -> bool {
    let mut available = remaining.load(Ordering::Acquire);
    loop {
        if amount > available {
            return false;
        }
        match remaining.compare_exchange_weak(
            available,
            available - amount,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(current) => available = current,
        }
    }
}

async fn connect_destination(host: &str, port: u16) -> std::result::Result<TcpStream, Rejection> {
    let resolved = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| Rejection::bad_gateway(EgressDenialReason::DestinationDnsTimedOut))?
        .map_err(|_| Rejection::bad_gateway(EgressDenialReason::DestinationDnsFailed))?;
    let addresses: Vec<SocketAddr> = resolved.take(MAX_RESOLVED_ADDRESSES + 1).collect();
    if addresses.is_empty()
        || addresses.len() > MAX_RESOLVED_ADDRESSES
        || addresses
            .iter()
            .any(|address| denied_destination_ip(address.ip()))
    {
        return Err(Rejection::forbidden(
            EgressDenialReason::DestinationNetworkForbidden,
        ));
    }
    for address in addresses {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(OUTBOUND_CONNECT_TIMEOUT, TcpStream::connect(address)).await
        {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    Err(Rejection::bad_gateway(
        EgressDenialReason::DestinationConnectionFailed,
    ))
}

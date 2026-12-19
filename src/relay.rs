use crate::docker::RuntimeDriver;
use crate::identity::NodeSigningIdentity;
use crate::monitoring::{DependencyKind, NodeMonitoring};
use crate::network_policy;
use crate::state::NodeStateRepository;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use praxis_protocol::{
    ConnectRelayCommand, DisconnectRelayCommand, RelayRouteScope, RelayTunnelMessage,
    RuntimeAccess, RuntimeId, RuntimeStatus,
};
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use zeroize::Zeroizing;

const KEY_CONTEXT: &[u8] = b"praxis-relay-http-v1\0";
const CLIENT_HTTP_DIRECTION: &str = "client-http";
const NODE_HTTP_START_DIRECTION: &str = "node-http-start";
const NODE_HTTP_CHUNK_DIRECTION: &str = "node-http-chunk";
const MAX_TUNNEL_MESSAGE_BYTES: usize = 6 << 20;
const MAX_HTTP_BODY_BYTES: usize = 4 << 20;
const MAX_HTTP_PATH_BYTES: usize = 4096;
const MAX_RESPONSE_CHUNK_BYTES: usize = 256 << 10;
const MAX_ACTIVE_REQUESTS: usize = 32;

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpEnvelope {
    access: praxis_protocol::WorkspaceAccess,
    method: String,
    path: String,
    content_type: Option<String>,
    body: Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpResponseHead {
    status: u16,
    content_type: Option<String>,
}

#[derive(PartialEq, Eq)]
struct PrincipalBinding {
    tenant: String,
    user: String,
    revision: String,
    key: String,
    fence: String,
    node: praxis_protocol::NodeId,
}

struct Grants {
    binding: PrincipalBinding,
    valid_until: i64,
    tokens: Vec<RuntimeAccess>,
    lifetime: tokio::sync::watch::Sender<i64>,
}

#[derive(Default)]
struct AccessRegistry {
    values: RwLock<HashMap<RuntimeId, Grants>>,
}

impl AccessRegistry {
    async fn replace(
        &self,
        current: impl Iterator<Item = (RuntimeId, PrincipalBinding, i64, RuntimeAccess)>,
    ) {
        let now = unix_millis();
        let mut previous = self.values.write().await;
        let mut next = HashMap::new();
        for (id, binding, valid_until, access) in current {
            if valid_until <= now || access.expires_at.0 <= now {
                continue;
            }
            // Keep in-flight client grants only across uninterrupted renewals
            // for the same tenant, user, authorization, launch key and fence.
            let (mut tokens, lifetime) = previous
                .remove(&id)
                .filter(|old| old.binding == binding && old.valid_until > now)
                .map(|old| (old.tokens, old.lifetime))
                .unwrap_or_else(|| (Vec::new(), tokio::sync::watch::channel(valid_until).0));
            lifetime.send_replace(valid_until);
            tokens.retain(|old| old.expires_at.0 > now && old.token != access.token);
            tokens.push(access);
            tokens.sort_by_key(|token| token.expires_at.0);
            if tokens.len() > 8 {
                tokens.drain(..tokens.len() - 8);
            }
            next.insert(
                id,
                Grants {
                    binding,
                    valid_until,
                    tokens,
                    lifetime,
                },
            );
        }
        *previous = next;
    }

    async fn authorized(
        &self,
        scope: &RelayRouteScope,
    ) -> Option<(Vec<RuntimeAccess>, tokio::sync::watch::Receiver<i64>)> {
        let values = self.values.read().await;
        let now = unix_millis();
        let grants = values.get(&scope.runtime_id)?;
        let b = &grants.binding;
        if grants.valid_until <= now
            || b.tenant != scope.tenant_id
            || b.user != scope.user_id
            || b.revision != scope.authorization_revision
            || b.node != scope.node_id
        {
            return None;
        }
        let tokens: Vec<_> = grants
            .tokens
            .iter()
            .filter(|token| token.expires_at.0 > now)
            .cloned()
            .collect();
        if tokens.is_empty() {
            return None;
        }
        Some((tokens, grants.lifetime.subscribe()))
    }

    async fn candidates(&self, scope: &RelayRouteScope) -> Vec<RuntimeAccess> {
        self.authorized(scope)
            .await
            .map(|(tokens, _)| tokens)
            .unwrap_or_default()
    }
}

// Closing the sender revokes already-open streams, including idle SSE reads.
// An uninterrupted heartbeat may extend or shorten the current lease.
async fn grant_ended(mut lifetime: tokio::sync::watch::Receiver<i64>) {
    loop {
        let remaining = (*lifetime.borrow_and_update()).saturating_sub(unix_millis());
        if remaining <= 0 {
            return;
        }
        tokio::select! {
            result=lifetime.changed()=> if result.is_err(){return;},
            _=tokio::time::sleep(std::time::Duration::from_millis(remaining as u64))=>{}
        }
    }
}

pub struct RelayManager {
    access: Arc<AccessRegistry>,
    tunnels: Mutex<HashMap<String, JoinHandle<()>>>,
    monitoring: Arc<NodeMonitoring>,
}

impl Default for RelayManager {
    fn default() -> Self {
        Self::new(Arc::new(NodeMonitoring::new(false)))
    }
}

#[derive(Clone)]
struct RelayTunnelServices {
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
    identity: Arc<NodeSigningIdentity>,
    monitoring: Arc<NodeMonitoring>,
}

impl RelayManager {
    pub fn new(monitoring: Arc<NodeMonitoring>) -> Self {
        Self {
            access: Arc::new(AccessRegistry::default()),
            tunnels: Mutex::new(HashMap::new()),
            monitoring,
        }
    }

    pub async fn replace_access(&self, observations: &[praxis_protocol::RuntimeObservation]) {
        self.access
            .replace(observations.iter().filter_map(|observation| {
                let runtime = &observation.runtime;
                let principal = observation.principal_access.as_ref()?;
                let access = observation.access.as_ref()?;
                if runtime.status != RuntimeStatus::Ready
                    || principal.runtime_id != runtime.runtime_id
                {
                    return None;
                }
                let binding = PrincipalBinding {
                    tenant: principal.tenant_id.clone(),
                    user: principal.user_id.clone(),
                    revision: principal.authorization_revision.clone(),
                    key: principal.public_key_thumbprint.clone(),
                    fence: principal.fencing_revision.clone(),
                    node: runtime.node_id.clone(),
                };
                Some((
                    runtime.runtime_id.clone(),
                    binding,
                    principal.expires_at.0.min(runtime.lease.expires_at.0),
                    access.clone(),
                ))
            }))
            .await;
    }

    pub async fn connect(
        &self,
        command: ConnectRelayCommand,
        store: Arc<dyn NodeStateRepository>,
        driver: Arc<dyn RuntimeDriver>,
        identity: Arc<NodeSigningIdentity>,
    ) -> Result<()> {
        validate_scope(&command.access.scope)?;
        let node_id = store.node_id().await?;
        ensure!(
            command.access.scope.node_id == node_id,
            "Relay command targets another Node"
        );
        let stored = store
            .runtime(&command.access.scope.runtime_id)
            .await?
            .context("Relay command Runtime does not exist")?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready
                && stored.runtime.node_id == node_id
                && stored.runtime.runtime_id == command.access.scope.runtime_id,
            "Relay command Runtime is not ready on this Node"
        );
        let (_, lifetime) = self
            .access
            .authorized(&command.access.scope)
            .await
            .context("Relay scope has no current grant")?;
        let expires_at = command.access.expires_at.0;
        let now = unix_millis();
        ensure!(
            expires_at > now && expires_at <= now.saturating_add(120_000),
            "Relay command lifetime is invalid"
        );
        let (endpoint, proof_target) =
            validate_tunnel_endpoint(&command.access.endpoint, &command.access.scope)?;
        let connection_ticket = Zeroizing::new(command.access.connection_ticket);
        validate_connection_ticket(&connection_ticket)?;
        let route_id = command.access.scope.route_id.clone();
        let mut tunnels = self.tunnels.lock().await;
        tunnels.retain(|_, task| !task.is_finished());
        if tunnels.contains_key(&route_id) {
            return Ok(());
        }
        let monitoring = self.monitoring.clone();
        let services = RelayTunnelServices {
            access: self.access.clone(),
            driver,
            identity,
            monitoring: monitoring.clone(),
        };
        let scope = command.access.scope;
        let handle = tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _=grant_ended(lifetime)=>return,
                result=run_tunnel(endpoint, proof_target, connection_ticket, expires_at, scope, services)=>result,
            };
            if result.is_err() {
                monitoring.record_dependency(DependencyKind::Relay, false, Instant::now());
                tracing::warn!("Relay tunnel stopped");
            }
        });
        tunnels.insert(route_id, handle);
        Ok(())
    }

    pub async fn disconnect(&self, command: DisconnectRelayCommand) -> Result<()> {
        validate_scope(&command.scope)?;
        ensure!(
            !command.reason.is_empty()
                && command.reason.len() <= 128
                && !command.reason.bytes().any(|byte| byte.is_ascii_control()),
            "Relay disconnect reason is invalid"
        );
        let mut tunnels = self.tunnels.lock().await;
        if let Some(handle) = tunnels.remove(&command.scope.route_id) {
            handle.abort();
        }
        if tunnels.is_empty() {
            self.monitoring.clear_dependency(DependencyKind::Relay);
        }
        Ok(())
    }
}

async fn run_tunnel(
    endpoint: String,
    proof_target: String,
    connection_ticket: Zeroizing<String>,
    expires_at: i64,
    scope: RelayRouteScope,
    services: RelayTunnelServices,
) -> Result<()> {
    let lifetime = expires_at.saturating_sub(unix_millis());
    ensure!(lifetime > 0, "Relay command expired before connection");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(lifetime as u64);
    let connection_ticket = connection_ticket.as_str();
    let mut request = endpoint.into_client_request()?;
    request.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {connection_ticket}"))
            .context("Connection Ticket cannot be encoded as an HTTP header")?,
    );
    request.headers_mut().insert(
        "dpop",
        HeaderValue::from_str(&services.identity.connection_proof(
            connection_ticket,
            "GET",
            &proof_target,
            unix_seconds(),
        )?)
        .context("Connection proof cannot be encoded as an HTTP header")?,
    );
    let config = WebSocketConfig::default()
        .read_buffer_size(32 << 10)
        .write_buffer_size(32 << 10)
        .max_write_buffer_size(8 << 20)
        .max_message_size(Some(MAX_TUNNEL_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_TUNNEL_MESSAGE_BYTES));
    let started_at = Instant::now();
    let connected = tokio::time::timeout_at(
        deadline,
        tokio_tungstenite::connect_async_with_config(request, Some(config), true),
    )
    .await
    .context("Relay ticket expired during handshake")?;
    services
        .monitoring
        .record_dependency(DependencyKind::Relay, connected.is_ok(), started_at);
    let (socket, _) = connected.context("connect Relay tunnel")?;
    // Only expiry after a successful handshake is a normal credential rotation.
    match tokio::time::timeout_at(
        deadline,
        serve(socket, scope, services.access, services.driver),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            tracing::debug!("Relay tunnel credential expired");
            Ok(())
        }
    }
}

async fn serve<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    scope: RelayRouteScope,
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut stream) = socket.split();
    let checks = Arc::new(EndpointChecks::default());
    let (outgoing, mut outbound) = mpsc::channel::<RelayTunnelMessage>(128);
    // Dropping the tunnel on expiry must also close its writer and any open SSE requests.
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(message) = outbound.recv().await {
            let text = serde_json::to_string(&message)?;
            ensure!(
                text.len() <= MAX_TUNNEL_MESSAGE_BYTES,
                "Relay response frame is too large"
            );
            sink.send(Message::Text(text.into())).await?;
        }
        Result::<()>::Ok(())
    });
    let requests = Arc::new(Mutex::new(HashMap::<String, oneshot::Sender<()>>::new()));
    let request_slots = Arc::new(Semaphore::new(MAX_ACTIVE_REQUESTS));
    loop {
        let message = tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(result) = result {
                    result??;
                }
                continue;
            }
            message = stream.next() => match message {
                Some(message) => message?,
                None => break,
            }
        };
        let Message::Text(text) = message else {
            if message.is_close() {
                break;
            }
            if message.is_ping() || message.is_pong() {
                continue;
            }
            bail!("Relay sent a non-text data frame")
        };
        ensure!(
            text.len() <= MAX_TUNNEL_MESSAGE_BYTES,
            "Relay request frame is too large"
        );
        match serde_json::from_str::<RelayTunnelMessage>(&text)? {
            RelayTunnelMessage::HttpRequest {
                request_id,
                runtime_id,
                payload,
            } => {
                ensure!(
                    runtime_id == scope.runtime_id && valid_request_id(&request_id),
                    "Relay request scope is invalid"
                );
                let permit = request_slots
                    .clone()
                    .try_acquire_owned()
                    .context("Relay request concurrency limit reached")?;
                let (cancel_sender, cancel_receiver) = oneshot::channel();
                {
                    let mut active = requests.lock().await;
                    ensure!(
                        !active.contains_key(&request_id),
                        "Relay request ID is already active"
                    );
                    active.insert(request_id.clone(), cancel_sender);
                }
                let access = access.clone();
                let driver = driver.clone();
                let checks = checks.clone();
                let outgoing = outgoing.clone();
                let requests = requests.clone();
                let scope = scope.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = proxy_http(
                        access,
                        driver,
                        checks,
                        &scope,
                        &runtime_id,
                        &request_id,
                        &payload,
                        &outgoing,
                        cancel_receiver,
                    )
                    .await
                    {
                        // Do not expose request data or grant validation details to Relay.
                        tracing::warn!(stage = failure_stage(&error), "Relay request failed");
                        let _ = outgoing
                            .send(RelayTunnelMessage::HttpResponseError {
                                request_id: request_id.clone(),
                                reason: "runtime_request_failed".to_owned(),
                            })
                            .await;
                    }
                    requests.lock().await.remove(&request_id);
                    Ok(())
                });
            }
            RelayTunnelMessage::HttpCancel { request_id } => {
                if let Some(cancel) = requests.lock().await.remove(&request_id) {
                    let _ = cancel.send(());
                }
            }
            RelayTunnelMessage::HttpResponseStart { .. }
            | RelayTunnelMessage::HttpResponseChunk { .. }
            | RelayTunnelMessage::HttpResponseEnd { .. }
            | RelayTunnelMessage::HttpResponseError { .. } => {
                bail!("Relay sent a response message to Node")
            }
        }
    }
    for (_, cancel) in requests.lock().await.drain() {
        let _ = cancel.send(());
    }
    drop(outgoing);
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}

// A tunnel is bound to one runtime. Only concurrent requests can join a check.
#[derive(Default)]
struct EndpointChecks {
    current: Mutex<Arc<tokio::sync::OnceCell<Option<String>>>>,
}

impl EndpointChecks {
    async fn resolve(&self, check: impl Future<Output = Result<String>>) -> Result<String> {
        let pending = {
            let mut current = self.current.lock().await;
            if current.initialized() {
                *current = Arc::default();
            }
            current.clone()
        };
        pending
            .get_or_init(|| async { check.await.ok() })
            .await
            .clone()
            .context("Runtime endpoint validation failed")
    }
}

#[derive(Debug)]
struct RelayStage(&'static str);

impl std::fmt::Display for RelayStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

// Never format the underlying error: it may include URLs, headers or payloads.
fn failure_stage(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<RelayStage>()
        .map_or("other", |stage| stage.0)
}

#[allow(clippy::too_many_arguments)]
async fn proxy_http(
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
    checks: Arc<EndpointChecks>,
    scope: &RelayRouteScope,
    runtime_id: &RuntimeId,
    request_id: &str,
    payload: &str,
    outgoing: &mpsc::Sender<RelayTunnelMessage>,
    mut cancel: oneshot::Receiver<()>,
) -> Result<()> {
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .context("Relay request payload is not base64")?;
    ensure!(
        sealed.len() <= MAX_HTTP_BODY_BYTES + 4096,
        "Relay request payload is too large"
    );
    let candidates = access.candidates(scope).await;
    if candidates.is_empty() {
        bail!(RelayStage("no_active_grant"));
    }
    let (candidate, frame_key, plaintext) =
        open_with_candidates(candidates, scope, CLIENT_HTTP_DIRECTION, 0, &sealed)
            .context(RelayStage("frame_authentication"))?;
    let request: HttpEnvelope =
        serde_json::from_slice(&plaintext).context(RelayStage("request_format"))?;
    validate_http_envelope(&request).context(RelayStage("request_format"))?;
    authorize_workspace(&candidate, &request).context(RelayStage("workspace_grant"))?;
    let method = reqwest::Method::from_bytes(request.method.as_bytes())?;
    ensure!(
        matches!(
            method,
            reqwest::Method::GET
                | reqwest::Method::POST
                | reqwest::Method::PUT
                | reqwest::Method::DELETE
        ),
        "Relay HTTP method is not allowed"
    );
    let endpoint = checks
        .resolve(driver.control_endpoint(runtime_id))
        .await
        .context(RelayStage("runtime_endpoint"))?;
    let base = reqwest::Url::parse(&endpoint).context("Runtime Control endpoint is invalid")?;
    network_policy::validate_private_endpoint(&base)
        .context(RelayStage("runtime_network_policy"))?;
    let target = base.join(&request.path)?;
    ensure!(
        target.origin() == base.origin(),
        "Runtime Control endpoint escaped its origin"
    );
    let client = network_policy::private_service_client_builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(Policy::none())
        .build()?;
    let mut outbound = client
        .request(method, target)
        .header("X-Secret-Key", &request.access.token);
    if let Some(content_type) = request.content_type {
        outbound = outbound.header(reqwest::header::CONTENT_TYPE, content_type);
    }
    if let Some(body) = request.body {
        let decoded = base64::engine::general_purpose::STANDARD.decode(body)?;
        ensure!(
            decoded.len() <= MAX_HTTP_BODY_BYTES,
            "Relay HTTP body is too large"
        );
        outbound = outbound.body(decoded);
    }
    let mut response = tokio::select! {
        _ = &mut cancel => return Ok(()),
        response = outbound.send() => response.context(RelayStage("runtime_connect"))?,
    };
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 256 && !value.bytes().any(|byte| byte.is_ascii_control()))
        .map(str::to_owned);
    let head = serde_json::to_vec(&HttpResponseHead {
        status,
        content_type,
    })?;
    outgoing
        .send(RelayTunnelMessage::HttpResponseStart {
            request_id: request_id.to_owned(),
            payload: seal(&frame_key, NODE_HTTP_START_DIRECTION, 0, &head)?,
        })
        .await?;
    let mut sequence = 0_u64;
    loop {
        let chunk = tokio::select! {
            _ = &mut cancel => {
                outgoing.send(RelayTunnelMessage::HttpResponseEnd { request_id: request_id.to_owned() }).await?;
                return Ok(());
            }
            chunk = response.chunk() => chunk.context(RelayStage("runtime_stream"))?,
        };
        let Some(chunk) = chunk else {
            outgoing
                .send(RelayTunnelMessage::HttpResponseEnd {
                    request_id: request_id.to_owned(),
                })
                .await?;
            return Ok(());
        };
        for part in chunk.chunks(MAX_RESPONSE_CHUNK_BYTES) {
            outgoing
                .send(RelayTunnelMessage::HttpResponseChunk {
                    request_id: request_id.to_owned(),
                    sequence,
                    payload: seal(&frame_key, NODE_HTTP_CHUNK_DIRECTION, sequence, part)?,
                })
                .await?;
            sequence = sequence
                .checked_add(1)
                .context("Relay response sequence exhausted")?;
        }
    }
}

fn validate_scope(scope: &RelayRouteScope) -> Result<()> {
    ensure!(
        valid_identifier(&scope.tenant_id)
            && valid_identifier(&scope.user_id)
            && valid_identifier(&scope.runtime_id.0)
            && valid_identifier(&scope.node_id.0)
            && valid_identifier(&scope.route_id)
            && valid_identifier(&scope.authorization_revision),
        "Relay route scope is invalid"
    );
    Ok(())
}

fn validate_tunnel_endpoint(endpoint: &str, scope: &RelayRouteScope) -> Result<(String, String)> {
    ensure!(
        endpoint.len() <= 4096 && endpoint == endpoint.trim(),
        "Relay endpoint is invalid"
    );
    let parsed = url::Url::parse(endpoint)?;
    ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.host_str().is_some(),
        "Relay endpoint is invalid"
    );
    let expected_path = format!(
        "/v1/nodes/{}/runtimes/{}/routes/{}/tunnel",
        scope.node_id.0, scope.runtime_id.0, scope.route_id
    );
    ensure!(
        parsed.path() == expected_path,
        "Relay endpoint scope is invalid"
    );
    let mut proof_target = parsed.clone();
    let loopback = is_loopback_host(parsed.host_str().unwrap_or_default());
    match parsed.scheme() {
        "wss" => proof_target
            .set_scheme("https")
            .map_err(|_| anyhow::anyhow!("Relay endpoint scheme is invalid"))?,
        "ws" if loopback => proof_target
            .set_scheme("http")
            .map_err(|_| anyhow::anyhow!("Relay endpoint scheme is invalid"))?,
        _ => bail!("Relay endpoint must use WSS"),
    }
    network_policy::validate_relay_endpoint_address(&parsed, loopback)?;
    Ok((parsed.to_string(), proof_target.to_string()))
}

fn validate_connection_ticket(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 16 * 1024
            && value == value.trim()
            && !value.bytes().any(|byte| byte.is_ascii_whitespace()),
        "Relay Connection Ticket is invalid"
    );
    Ok(())
}

// The frame key authenticates the route, not an individual workspace.
// The runtime verifies the scoped credential again and checks the operation.
fn authorize_workspace(parent: &RuntimeAccess, request: &HttpEnvelope) -> Result<()> {
    use subtle::ConstantTimeEq;
    let access = &request.access;
    let expected = praxis_protocol::attenuate_workspace_access(
        parent,
        access.workspace_id.clone(),
        access.profile,
    )
    .map_err(|_| anyhow::anyhow!("invalid workspace grant"))?;
    ensure!(
        access.expires_at == parent.expires_at
            && parent.expires_at.0 > unix_millis()
            && bool::from(expected.token.as_bytes().ct_eq(access.token.as_bytes())),
        "invalid workspace grant"
    );
    let path = request.path.split('?').next().unwrap_or_default();
    ensure!(
        path.starts_with(&format!("/praxis/v1/workspaces/{}/", access.workspace_id.0))
            || (request.method == "POST" && path == "/praxis/v1/runtime/session-directory"),
        "request outside workspace grant"
    );
    Ok(())
}

fn validate_http_envelope(request: &HttpEnvelope) -> Result<()> {
    ensure!(
        request.path.len() <= MAX_HTTP_PATH_BYTES
            && request.path.starts_with("/praxis/v1/")
            && !request.path.starts_with("//")
            && !request.path.contains('\\')
            && !request.path.contains('\r')
            && !request.path.contains('\n')
            && !request.path.contains('\0')
            && !request.path.contains('#'),
        "Relay request path is invalid"
    );
    let normalized = request.path.to_ascii_lowercase();
    let path_only = request.path.split('?').next().unwrap_or_default();
    ensure!(
        !normalized.contains("%2e")
            && !normalized.contains("%2f")
            && !normalized.contains("%5c")
            && !path_only
                .split('/')
                .any(|segment| matches!(segment, "." | "..")),
        "Relay request path encoding is invalid"
    );
    if let Some(content_type) = &request.content_type {
        ensure!(
            !content_type.is_empty()
                && content_type.len() <= 256
                && !content_type.bytes().any(|byte| byte.is_ascii_control()),
            "Relay request content type is invalid"
        );
    }
    if let Some(body) = &request.body {
        ensure!(
            body.len() <= (MAX_HTTP_BODY_BYTES * 4 / 3) + 4,
            "Relay request body is too large"
        );
    }
    Ok(())
}

fn open_with_candidates(
    candidates: Vec<RuntimeAccess>,
    scope: &RelayRouteScope,
    direction: &str,
    sequence: u64,
    sealed: &[u8],
) -> Result<(RuntimeAccess, String, Vec<u8>)> {
    for candidate in candidates {
        if let Ok(frame_key) = praxis_protocol::derive_relay_frame_key(&candidate, scope)
            && let Ok(plaintext) = open(&frame_key, direction, sequence, sealed)
        {
            return Ok((candidate, frame_key, plaintext));
        }
    }
    bail!("Relay payload does not match an active Runtime access token")
}

fn seal(token: &str, direction: &str, sequence: u64, plaintext: &[u8]) -> Result<String> {
    let cipher = cipher(token)?;
    let mut nonce = Zeroizing::new([0_u8; 12]);
    getrandom::fill(&mut nonce[..]).context("secure randomness unavailable")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce[..]),
            Payload {
                msg: plaintext,
                aad: &additional_data(direction, sequence),
            },
        )
        .map_err(|_| anyhow::anyhow!("Relay response encryption failed"))?;
    let mut output = Vec::with_capacity(20 + ciphertext.len());
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(&nonce[..]);
    output.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(output))
}

fn open(token: &str, direction: &str, sequence: u64, sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(sealed.len() >= 36, "Relay payload is truncated");
    ensure!(
        sealed[..8] == sequence.to_be_bytes(),
        "Relay payload sequence is invalid"
    );
    cipher(token)?
        .decrypt(
            Nonce::from_slice(&sealed[8..20]),
            Payload {
                msg: &sealed[20..],
                aad: &additional_data(direction, sequence),
            },
        )
        .map_err(|_| anyhow::anyhow!("Relay payload authentication failed"))
}

fn cipher(token: &str) -> Result<Aes256Gcm> {
    validate_connection_ticket(token)?;
    let mut hasher = Sha256::new();
    hasher.update(KEY_CONTEXT);
    hasher.update(token.as_bytes());
    let mut digest = hasher.finalize();
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&digest);
    digest.fill(0);
    Aes256Gcm::new_from_slice(&key[..]).context("initialize Relay cipher")
}

fn additional_data(direction: &str, sequence: u64) -> Vec<u8> {
    format!("praxis-relay-http-v1:{direction}:{sequence}").into_bytes()
}

fn valid_request_id(value: &str) -> bool {
    valid_identifier(value) && value.len() <= 128
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn is_loopback_host(value: &str) -> bool {
    matches!(value, "localhost" | "127.0.0.1" | "::1")
}

fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_endpoint_checks_share_only_in_flight_results() {
        let checks = EndpointChecks::default();
        for result in [Ok("first".to_owned()), Err(anyhow::anyhow!("denied"))] {
            let (a, b) = tokio::join!(biased;
                checks.resolve(async { tokio::task::yield_now().await; result }),
                checks.resolve(async { panic!("duplicate inspection") }),
            );
            assert_eq!(a.ok(), b.ok());
        }
        assert_eq!(
            checks
                .resolve(async { Ok("new".to_owned()) })
                .await
                .unwrap(),
            "new"
        );
    }

    use praxis_protocol::{NodeId, RuntimeLifecycleCommand, Snapshot, SnapshotCommand};
    struct TestDriver(String);
    #[async_trait::async_trait]
    impl RuntimeDriver for TestDriver {
        async fn execute(
            &self,
            _: RuntimeLifecycleCommand,
        ) -> Result<crate::docker::RuntimeCommandOutput> {
            unreachable!()
        }
        async fn execute_snapshot(&self, _: SnapshotCommand) -> Result<Snapshot> {
            unreachable!()
        }
        async fn is_idle_unpublished_runtime(&self, _: &RuntimeId) -> bool {
            unreachable!()
        }
        async fn active_runs(&self, _: &RuntimeId) -> Result<u32> {
            unreachable!()
        }
        async fn heartbeat_snapshot(
            &self,
            _: &RuntimeId,
        ) -> Result<crate::docker::HeartbeatSnapshot> {
            unreachable!()
        }
        async fn control_endpoint(&self, _: &RuntimeId) -> Result<String> {
            Ok(self.0.clone())
        }
    }

    fn test_scope() -> RelayRouteScope {
        RelayRouteScope {
            tenant_id: "tenant".into(),
            user_id: "user".into(),
            runtime_id: RuntimeId("runtime".into()),
            node_id: NodeId("node".into()),
            route_id: "route".into(),
            authorization_revision: "revision".into(),
        }
    }

    fn test_entry(
        scope: &RelayRouteScope,
        token: RuntimeAccess,
    ) -> (RuntimeId, PrincipalBinding, i64, RuntimeAccess) {
        (
            scope.runtime_id.clone(),
            PrincipalBinding {
                tenant: scope.tenant_id.clone(),
                user: scope.user_id.clone(),
                revision: scope.authorization_revision.clone(),
                node: scope.node_id.clone(),
                key: "key".into(),
                fence: "fence".into(),
            },
            unix_millis() + 60000,
            token,
        )
    }

    #[tokio::test]
    async fn relay_drops_grants_across_principal_changes_and_missing_heartbeats() {
        let registry = AccessRegistry::default();
        let scope = test_scope();
        let (first, _) = grant_fixture();
        registry
            .replace(std::iter::once(test_entry(&scope, first.clone())))
            .await;
        assert_eq!(registry.candidates(&scope).await.len(), 1);
        for field in ["tenant", "user", "revision", "node"] {
            let mut other = scope.clone();
            match field {
                "tenant" => other.tenant_id.push('x'),
                "user" => other.user_id.push('x'),
                "revision" => other.authorization_revision.push('x'),
                _ => other.node_id.0.push('x'),
            }
            assert!(registry.candidates(&other).await.is_empty());
        }
        let (_, mut lifetime) = registry.authorized(&scope).await.unwrap();
        registry
            .replace(std::iter::once(test_entry(&scope, first.clone())))
            .await;
        lifetime.changed().await.unwrap();
        let second =
            praxis_protocol::issue_runtime_access("another-key", first.expires_at).unwrap();
        let mut entry = test_entry(&scope, second.clone());
        entry.1.key.push('x');
        registry.replace(std::iter::once(entry)).await;
        assert_eq!(registry.candidates(&scope).await, vec![second]);
        tokio::time::timeout(std::time::Duration::from_secs(1), grant_ended(lifetime))
            .await
            .unwrap();
        registry.replace(std::iter::empty()).await;
        assert!(registry.candidates(&scope).await.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires the SDK member wire runner and a loopback Relay"]
    async fn member_relay_wire() -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Input {
            dir: std::path::PathBuf,
            scope: RelayRouteScope,
            parent: RuntimeAccess,
            endpoint: String,
            ticket: String,
            runtime: String,
        }
        let input: Input = serde_json::from_reader(std::io::stdin())?;
        let (endpoint, target) = validate_tunnel_endpoint(&input.endpoint, &input.scope)?;
        ensure!(
            endpoint.starts_with("ws://127.0.0.1:")
                && input.runtime.starts_with("http://127.0.0.1:"),
            "loopback fixtures required"
        );
        let access = Arc::new(AccessRegistry::default());
        let expires = input.parent.expires_at.0;
        access
            .replace(std::iter::once(test_entry(&input.scope, input.parent)))
            .await;
        let services = RelayTunnelServices {
            access,
            driver: Arc::new(TestDriver(input.runtime)),
            identity: Arc::new(NodeSigningIdentity::load(&input.dir)?),
            monitoring: Arc::new(NodeMonitoring::new(true)),
        };
        run_tunnel(
            endpoint,
            target,
            Zeroizing::new(input.ticket),
            expires,
            input.scope,
            services,
        )
        .await
    }

    #[tokio::test]
    async fn ticket_expiry_is_normal_only_after_websocket_handshake() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("praxis-relay-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir)?;
        let identity = NodeSigningIdentity::load(&dir);
        std::fs::remove_dir_all(&dir)?;
        let identity = Arc::new(identity?);
        for handshake in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let services = RelayTunnelServices {
                access: Arc::default(),
                driver: Arc::new(TestDriver(String::new())),
                identity: identity.clone(),
                monitoring: Arc::new(NodeMonitoring::new(true)),
            };
            let client = run_tunnel(
                format!("ws://{addr}/tunnel"),
                format!("http://{addr}/tunnel"),
                Zeroizing::new("test-ticket".into()),
                unix_millis() + 500,
                test_scope(),
                services,
            );
            let peer = async {
                let (socket, _) = listener.accept().await.unwrap();
                if handshake {
                    let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
                    assert!(!matches!(ws.next().await, Some(Ok(_))));
                } else {
                    use tokio::io::AsyncReadExt;
                    let mut socket = socket;
                    let mut request = Vec::new();
                    socket.read_to_end(&mut request).await.unwrap();
                    assert!(!request.is_empty());
                }
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                tokio::join!(client, peer)
            })
            .await?;
            if handshake {
                result?;
            } else {
                assert!(result.unwrap_err().is::<tokio::time::error::Elapsed>());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn encrypted_relay_forwards_only_workspace_access() -> Result<()> {
        let (parent, grant) = grant_fixture();
        let expected = grant.token.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let driver = Arc::new(TestDriver(format!("http://{}", listener.local_addr()?)));
        let server = tokio::spawn(async move {
            let app = axum::Router::new().route(
                "/praxis/v1/workspaces/one/events",
                axum::routing::get(move |headers: axum::http::HeaderMap| async move {
                    if headers["x-secret-key"] == expected {
                        "authorized"
                    } else {
                        "wrong grant"
                    }
                }),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let scope = test_scope();
        let registry = Arc::new(AccessRegistry::default());
        registry
            .replace(std::iter::once(test_entry(&scope, parent.clone())))
            .await;
        let key = praxis_protocol::derive_relay_frame_key(&parent, &scope).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        for (path, frame_key, failure) in [
            ("one", &key, None),
            ("two", &key, Some("workspace_grant")),
            ("one", &parent.token, Some("frame_authentication")),
            ("one", &key, Some("no_active_grant")),
        ] {
            if failure == Some("no_active_grant") {
                registry.replace(std::iter::empty()).await;
            }
            let data = serde_json::to_vec(&serde_json::json!({
                "access":grant, "method":"GET","path":format!("/praxis/v1/workspaces/{path}/events?limit=1")
            }))?;
            let payload = seal(frame_key, CLIENT_HTTP_DIRECTION, 0, &data)?;
            let (_cancel, stop) = oneshot::channel();
            let result = proxy_http(
                registry.clone(),
                driver.clone(),
                Arc::default(),
                &scope,
                &scope.runtime_id,
                "req",
                &payload,
                &tx,
                stop,
            )
            .await;
            if let Some(stage) = failure {
                assert_eq!(failure_stage(&result.unwrap_err()), stage);
                assert!(rx.is_empty());
                continue;
            }
            result?;
            assert!(matches!(
                rx.try_recv()?,
                RelayTunnelMessage::HttpResponseStart { .. }
            ));
            let RelayTunnelMessage::HttpResponseChunk { payload, .. } = rx.try_recv()? else {
                panic!("missing response")
            };
            let sealed = base64::engine::general_purpose::STANDARD.decode(payload)?;
            assert_eq!(
                open(&key, NODE_HTTP_CHUNK_DIRECTION, 0, &sealed)?,
                b"authorized"
            );
            assert!(matches!(
                rx.try_recv()?,
                RelayTunnelMessage::HttpResponseEnd { .. }
            ));
        }
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_expiry_drops_blocked_requests_and_closes_the_writer() {
        use tokio::time::{Duration, timeout};
        use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

        let (a, b) = tokio::io::duplex(4096);
        let socket = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut peer = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let scope = test_scope();
        let frame = RelayTunnelMessage::HttpRequest {
            request_id: "req".into(),
            runtime_id: scope.runtime_id.clone(),
            payload: "AA==".into(),
        };
        let access = Arc::new(AccessRegistry::default());
        let _blocked = access.values.write().await;
        let task = tokio::spawn(serve(
            socket,
            scope,
            access.clone(),
            Arc::new(TestDriver(String::new())),
        ));
        peer.send(Message::Text(serde_json::to_string(&frame).unwrap().into()))
            .await
            .unwrap();
        timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&access) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&access) > 1 {
                tokio::task::yield_now().await;
            }
            assert!(!matches!(peer.next().await, Some(Ok(_))));
        })
        .await
        .unwrap();
    }

    fn grant_fixture() -> (RuntimeAccess, praxis_protocol::WorkspaceAccess) {
        use praxis_protocol::*;
        let parent =
            issue_runtime_access("test-secret", UnixMillis(unix_millis() + 60000)).unwrap();
        let access = attenuate_workspace_access(
            &parent,
            WorkspaceId("one".into()),
            WorkspaceAccessProfile::WorkspaceClientV1,
        )
        .unwrap();
        (parent, access)
    }

    #[test]
    fn relay_requires_a_matching_scoped_grant() {
        let (parent, access) = grant_fixture();
        let mut request = HttpEnvelope {
            access,
            method: "GET".into(),
            path: "/praxis/v1/workspaces/one/events?limit=1".into(),
            content_type: None,
            body: None,
        };
        authorize_workspace(&parent, &request).unwrap();
        for path in [
            "/praxis/v1/workspaces/one-extra/events",
            "/praxis/v1/workspaces/two/sessions",
            "/praxis/v1/runtime/identity",
            "/praxis/v1/runtime/session-directory",
        ] {
            request.path = path.into();
            assert!(authorize_workspace(&parent, &request).is_err());
        }
        request.method = "POST".into();
        authorize_workspace(&parent, &request).unwrap();
        request.access.token = parent.token.clone();
        assert!(authorize_workspace(&parent, &request).is_err());
    }

    #[test]
    fn relay_ciphertext_is_direction_and_sequence_bound() {
        let token = "v1.1800000000000.signature";
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(seal(token, CLIENT_HTTP_DIRECTION, 0, b"secret").unwrap())
            .unwrap();
        assert_eq!(
            open(token, CLIENT_HTTP_DIRECTION, 0, &sealed).unwrap(),
            b"secret"
        );
        assert!(open(token, NODE_HTTP_START_DIRECTION, 0, &sealed).is_err());
        assert!(open(token, CLIENT_HTTP_DIRECTION, 1, &sealed).is_err());
        assert!(!String::from_utf8_lossy(&sealed).contains("secret"));
    }

    #[test]
    fn relay_path_rejects_traversal_and_non_runtime_routes() {
        for path in [
            "/praxis/v1/../admin",
            "/praxis/v1/%2e%2e/admin",
            "//attacker.example/praxis/v1/files",
            "/internal/secrets",
        ] {
            let request = HttpEnvelope {
                access: grant_fixture().1,
                method: "GET".into(),
                path: path.into(),
                content_type: None,
                body: None,
            };
            assert!(validate_http_envelope(&request).is_err(), "accepted {path}");
        }
    }
}

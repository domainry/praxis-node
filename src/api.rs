use crate::capabilities;
use crate::docker::{RuntimeCommandOutput, RuntimeDriver, RuntimeVolumeConfig};
use crate::monitoring::{self, NodeMonitoring};
use crate::state::{NodeOperationRecord, NodeStateRepository, OperationOutcome};
use axum::extract::Request;
use axum::extract::State;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use praxis_protocol::{
    CommandId, NodeCapabilities, NodeId, NodeStatus, Runtime, RuntimeCommandResult,
    RuntimeLifecycleCommand,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const LOCAL_API_TOKEN_HEADER: &str = "x-praxis-node-token";

#[derive(Clone)]
struct LocalApiTokenDigest([u8; 32]);

impl LocalApiTokenDigest {
    fn new(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    fn matches(&self, token: &str) -> bool {
        let supplied: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        bool::from(self.0.ct_eq(&supplied))
    }
}

#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn NodeStateRepository>,
    driver: Arc<dyn RuntimeDriver>,
    data_dir: PathBuf,
    runtime_volume: Option<RuntimeVolumeConfig>,
    signed_message_admission: bool,
    monitoring: Arc<NodeMonitoring>,
    command_lock: Arc<Mutex<()>>,
}

impl AppState {
    pub fn new(
        store: Arc<dyn NodeStateRepository>,
        driver: Arc<dyn RuntimeDriver>,
        data_dir: PathBuf,
        runtime_volume: Option<RuntimeVolumeConfig>,
        signed_message_admission: bool,
        monitoring: Arc<NodeMonitoring>,
    ) -> Self {
        Self {
            store,
            driver,
            data_dir,
            runtime_volume,
            signed_message_admission,
            monitoring,
            command_lock: Arc::new(Mutex::new(())),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NodeSnapshot {
    node_id: NodeId,
    status: NodeStatus,
    capabilities: NodeCapabilities,
    runtimes: Vec<Runtime>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeCommandResponse {
    result: RuntimeCommandResult,
    endpoint: Option<String>,
}

pub fn router(state: AppState, local_api_token: Zeroizing<String>) -> Router {
    let token_digest = LocalApiTokenDigest::new(&local_api_token);
    let protected_routes = Router::new()
        .route("/v1/node", get(node))
        .route("/v1/runtime/command", post(runtime_command))
        .route_layer(axum::middleware::from_fn_with_state(
            token_digest.clone(),
            authorize_local_api,
        ));
    let monitoring_routes = Router::new()
        .route(monitoring::METRICS_PATH, get(monitoring_metrics))
        .route(monitoring::DESCRIPTOR_PATH, get(monitoring_descriptor))
        .route(monitoring::SNAPSHOT_PATH, get(monitoring_snapshot))
        .route_layer(axum::middleware::from_fn_with_state(
            token_digest,
            authorize_local_api,
        ))
        .route_layer(axum::middleware::from_fn(validate_monitoring_request));
    Router::new()
        .route("/health", get(health))
        .merge(protected_routes)
        .merge(monitoring_routes)
        .with_state(state)
}

async fn authorize_local_api(
    State(expected): State<LocalApiTokenDigest>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let mut values = request.headers().get_all(LOCAL_API_TOKEN_HEADER).iter();
    let supplied = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_none() && supplied.is_some_and(|token| expected.matches(token)) {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn validate_monitoring_request(request: Request, next: Next) -> Response {
    let invalid = request.uri().query().is_some()
        || [
            "authorization",
            "cookie",
            "origin",
            "referer",
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-tenant-id",
            "x-domainry-tenant-id",
            "x-praxis-tenant-id",
            "x-user-id",
            "x-domainry-user-id",
            "x-principal-id",
            "x-authorization-revision",
            "dpop",
            "idempotency-key",
            "content-type",
            "content-encoding",
            "content-length",
            "transfer-encoding",
        ]
        .iter()
        .any(|name| request.headers().contains_key(*name));
    let mut response = if invalid {
        StatusCode::BAD_REQUEST.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn monitoring_descriptor(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<monitoring::ProtocolDescriptor>, StatusCode> {
    require_json_accept(&headers)?;
    Ok(Json(state.monitoring.descriptor()))
}

async fn monitoring_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<monitoring::ObservationEnvelope>, StatusCode> {
    require_json_accept(&headers)?;
    state
        .monitoring
        .snapshot(
            state.store.as_ref(),
            &state.data_dir,
            state.runtime_volume.as_ref(),
            state.signed_message_admission,
        )
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn monitoring_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    if headers.get_all(ACCEPT).iter().count() > 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let snapshot = state
        .monitoring
        .snapshot(
            state.store.as_ref(),
            &state.data_dir,
            state.runtime_volume.as_ref(),
            state.signed_message_admission,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok((
        [(
            CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        monitoring::write_openmetrics(&snapshot),
    ))
}

fn require_json_accept(headers: &HeaderMap) -> Result<(), StatusCode> {
    let mut values = headers.get_all(ACCEPT).iter();
    let value = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_none()
        && value.is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        Ok(())
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}

async fn node(State(state): State<AppState>) -> Result<Json<NodeSnapshot>, (StatusCode, String)> {
    let node_id = state.store.node_id().await.map_err(internal_error)?;
    let stored = state.store.list_runtimes().await.map_err(internal_error)?;
    let status = if stored.iter().any(|item| {
        matches!(
            item.runtime.status,
            praxis_protocol::RuntimeStatus::Starting
                | praxis_protocol::RuntimeStatus::Ready
                | praxis_protocol::RuntimeStatus::Stopping
        )
    }) {
        NodeStatus::Busy
    } else {
        NodeStatus::Online
    };
    Ok(Json(NodeSnapshot {
        node_id,
        status,
        capabilities: capabilities::collect(
            &state.data_dir,
            state.runtime_volume.as_ref(),
            state.signed_message_admission,
        ),
        runtimes: stored.into_iter().map(|item| item.runtime).collect(),
    }))
}

async fn runtime_command(
    State(state): State<AppState>,
    Json(command): Json<RuntimeLifecycleCommand>,
) -> Result<Json<RuntimeCommandResponse>, (StatusCode, String)> {
    let _guard = state.command_lock.lock().await;
    let command_id = command_id(&command).clone();
    let kind = lifecycle_command_kind(&command);
    let result = state.driver.execute(command).await;
    let now = praxis_protocol::UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    );
    match result {
        Ok(RuntimeCommandOutput { runtime, endpoint }) => {
            let _ = state
                .store
                .record_operation(&NodeOperationRecord {
                    operation_id: format!("op_{}", uuid::Uuid::now_v7().simple()),
                    command_id: Some(command_id.clone()),
                    runtime_id: Some(runtime.runtime_id.clone()),
                    runtime_owner_key: Some(runtime.runtime_owner_key.clone()),
                    operation_kind: kind.to_owned(),
                    outcome: OperationOutcome::Succeeded,
                    recorded_at: now,
                })
                .await;
            Ok(Json(RuntimeCommandResponse {
                result: RuntimeCommandResult {
                    command_id,
                    runtime,
                },
                endpoint,
            }))
        }
        Err(error) => {
            let _ = state
                .store
                .record_operation(&NodeOperationRecord {
                    operation_id: format!("op_{}", uuid::Uuid::now_v7().simple()),
                    command_id: Some(command_id),
                    runtime_id: None,
                    runtime_owner_key: None,
                    operation_kind: kind.to_owned(),
                    outcome: OperationOutcome::Failed,
                    recorded_at: now,
                })
                .await;
            Err(bad_request(error))
        }
    }
}

fn lifecycle_command_kind(command: &RuntimeLifecycleCommand) -> &'static str {
    match command {
        RuntimeLifecycleCommand::Create(_) => "runtime.create",
        RuntimeLifecycleCommand::Start(_) => "runtime.start",
        RuntimeLifecycleCommand::Renew(_) => "runtime.renew",
        RuntimeLifecycleCommand::Stop(_) => "runtime.stop",
        RuntimeLifecycleCommand::Delete(_) => "runtime.delete",
        RuntimeLifecycleCommand::Inspect(_) => "runtime.inspect",
    }
}

fn command_id(command: &RuntimeLifecycleCommand) -> &CommandId {
    match command {
        RuntimeLifecycleCommand::Create(command) => &command.command_id,
        RuntimeLifecycleCommand::Start(command) => &command.command_id,
        RuntimeLifecycleCommand::Renew(command) => &command.command_id,
        RuntimeLifecycleCommand::Stop(command) => &command.command_id,
        RuntimeLifecycleCommand::Delete(command) => &command.command_id,
        RuntimeLifecycleCommand::Inspect(command) => &command.command_id,
    }
}

fn bad_request(_error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, "node_request_invalid".to_owned())
}

fn internal_error(_error: impl std::fmt::Display) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "node_unavailable".to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::LocalApiTokenDigest;
    use super::{LOCAL_API_TOKEN_HEADER, authorize_local_api, validate_monitoring_request};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    fn protected_router() -> Router {
        Router::new()
            .route("/protected", get(|| async { "protected" }))
            .route_layer(axum::middleware::from_fn_with_state(
                LocalApiTokenDigest::new("local-secret"),
                authorize_local_api,
            ))
    }

    fn monitoring_router() -> Router {
        Router::new()
            .route("/metrics", get(|| async { "safe" }))
            .route_layer(axum::middleware::from_fn_with_state(
                LocalApiTokenDigest::new("local-secret"),
                authorize_local_api,
            ))
            .route_layer(axum::middleware::from_fn(validate_monitoring_request))
    }

    #[tokio::test]
    async fn local_api_requires_exact_praxis_token_header() {
        let missing = protected_router()
            .oneshot(Request::get("/protected").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let legacy = protected_router()
            .oneshot(
                Request::get("/protected")
                    .header("x-domainry-node-token", "local-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::UNAUTHORIZED);

        let wrong = protected_router()
            .oneshot(
                Request::get("/protected")
                    .header(LOCAL_API_TOKEN_HEADER, "wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let mut duplicate_request = Request::get("/protected")
            .header(LOCAL_API_TOKEN_HEADER, "local-secret")
            .body(Body::empty())
            .unwrap();
        duplicate_request
            .headers_mut()
            .append(LOCAL_API_TOKEN_HEADER, "local-secret".parse().unwrap());
        let duplicate = protected_router().oneshot(duplicate_request).await.unwrap();
        assert_eq!(duplicate.status(), StatusCode::UNAUTHORIZED);

        let authorized = protected_router()
            .oneshot(
                Request::get("/protected")
                    .header(LOCAL_API_TOKEN_HEADER, "local-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn monitoring_route_rejects_caller_authored_scope_and_sets_security_headers() {
        for (name, value) in [
            ("x-praxis-tenant-id", "tenant-attacker"),
            ("x-user-id", "user-attacker"),
            ("authorization", "Bearer attacker"),
            ("origin", "https://attacker.example"),
        ] {
            let response = monitoring_router()
                .oneshot(
                    Request::get("/metrics")
                        .header(LOCAL_API_TOKEN_HEADER, "local-secret")
                        .header(name, value)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        }

        let query = monitoring_router()
            .oneshot(
                Request::get("/metrics?tenant_id=tenant-attacker")
                    .header(LOCAL_API_TOKEN_HEADER, "local-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(query.status(), StatusCode::BAD_REQUEST);

        let authorized = monitoring_router()
            .oneshot(
                Request::get("/metrics")
                    .header(LOCAL_API_TOKEN_HEADER, "local-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::OK);
        assert_eq!(
            authorized.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
    }
}

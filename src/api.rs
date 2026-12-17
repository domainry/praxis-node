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
use serde::{Deserialize, Serialize};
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
    cleanup: crate::cleanup::HostCleanupCoordinator,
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
            cleanup: crate::cleanup::HostCleanupCoordinator::default(),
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
        .route("/v1/cleanup/preview", get(cleanup_preview))
        .route("/v1/volume/pressure-events", get(volume_pressure_events))
        .route(
            "/v1/volume/pressure-events/ack",
            post(ack_volume_pressure_event),
        )
        .route("/v1/runtime/space-cleanup", post(runtime_space_cleanup))
        .route("/v1/runtime/command", post(runtime_command))
        .route("/v1/members/export", post(member_export_files))
        .route("/v1/members/recycle/verify", post(member_verify_recycle))
        .route_layer(axum::middleware::from_fn_with_state(
            token_digest.clone(),
            authorize_local_api,
        ));
    let monitoring_routes = Router::new()
        .route(monitoring::METRICS_PATH, get(monitoring_metrics))
        .route(
            "/internal/monitoring/v2/runtime-metrics",
            get(runtime_metrics),
        )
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemberExportRequest {
    member_root: String,
    relative_paths: Vec<String>,
    #[serde(default = "default_member_export_max_bytes")]
    max_total_bytes: u64,
}

fn default_member_export_max_bytes() -> u64 {
    4 * 1024 * 1024
}

async fn member_export_files(
    Json(req): Json<MemberExportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let root = std::path::PathBuf::from(req.member_root.trim());
    let rel_bufs: Vec<std::path::PathBuf> = req
        .relative_paths
        .iter()
        .map(|s| std::path::PathBuf::from(s.trim()))
        .collect();
    let rel_refs: Vec<&std::path::Path> = rel_bufs.iter().map(|p| p.as_path()).collect();
    let exported = crate::cleanup::export_member_files_safely(&root, &rel_refs, req.max_total_bytes)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let files: Vec<serde_json::Value> = exported
        .into_iter()
        .map(|(path, bytes)| {
            serde_json::json!({
                "path": path.to_string_lossy(),
                "bytes": bytes.len(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "exported": files })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemberRecycleVerifyRequest {
    username: String,
    uid: u32,
    gid: u32,
    active_process_count: usize,
    residual_paths: Vec<String>,
}

async fn member_verify_recycle(
    Json(req): Json<MemberRecycleVerifyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let account = crate::state::member_accounts::MemberLinuxAccount {
        runtime_owner_key: req.username.clone(),
        username: req.username,
        uid: req.uid,
        gid: req.gid,
        subuid_start: 100_000,
        subuid_count: 65_536,
        xfs_project_id: 10_000,
    };
    let path_bufs: Vec<std::path::PathBuf> = req
        .residual_paths
        .iter()
        .map(|s| std::path::PathBuf::from(s.trim()))
        .collect();
    let path_refs: Vec<&std::path::Path> = path_bufs.iter().map(|p| p.as_path()).collect();
    account
        .verify_safe_recycle(req.active_process_count, &path_refs)
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(serde_json::json!({ "safeToRecycle": true })))
}

async fn cleanup_preview(
    State(state): State<AppState>,
) -> Json<crate::cleanup::CleanupReport> {
    let policy = crate::cleanup::CleanupPolicy::for_node_data_dir(&state.data_dir);
    let report = state
        .cleanup
        .run(
            &policy,
            crate::cleanup::CleanupTrigger::Manual,
            true,
            std::time::SystemTime::now(),
        )
        .await;
    Json(report)
}

async fn volume_pressure_events(
    State(state): State<AppState>,
) -> Result<Json<Vec<crate::state::VolumePressureEvent>>, StatusCode> {
    let events = state
        .store
        .pending_volume_pressure_events()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(events))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AckPressureEventRequest {
    event_id: String,
}

async fn ack_volume_pressure_event(
    State(state): State<AppState>,
    Json(req): Json<AckPressureEventRequest>,
) -> Result<StatusCode, StatusCode> {
    if req.event_id.trim().is_empty() || req.event_id.len() > 128 {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .store
        .mark_volume_pressure_event_delivered(req.event_id.trim())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSpaceCleanupRequest {
    runtime_id: praxis_protocol::RuntimeId,
    #[serde(default)]
    dry_run: bool,
}

async fn runtime_space_cleanup(
    State(state): State<AppState>,
    Json(req): Json<RuntimeSpaceCleanupRequest>,
) -> Result<Json<crate::docker::VolumeCleanupOutcome>, (StatusCode, String)> {
    let _guard = state.command_lock.lock().await;
    state
        .driver
        .clean_locked_volume(&req.runtime_id, req.dry_run)
        .await
        .map(Json)
        .map_err(|err| (StatusCode::CONFLICT, err.to_string()))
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

async fn runtime_metrics(State(state): State<AppState>) -> Result<impl IntoResponse, StatusCode> {
    use futures_util::{StreamExt, stream};
    let runtimes = state
        .store
        .list_runtimes()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let ready = runtimes
        .into_iter()
        .filter(|item| matches!(item.runtime.status, praxis_protocol::RuntimeStatus::Ready));
    let driver = state.driver.as_ref();
    let samples = stream::iter(ready)
        .map(|item| async move {
            let slot = format!("{:x}", Sha256::digest(item.container_name.as_bytes()));
            let metrics = crate::docker::runtime_metrics(driver, &item)
                .await
                .ok()
                .and_then(|text| monitoring::runtime_samples(&text, &slot[..16]));
            (slot, metrics)
        })
        .buffer_unordered(4)
        .collect::<Vec<_>>()
        .await;
    let mut output = format!("praxis_runtime_expected {}\n", samples.len());
    for (slot, metrics) in samples {
        output.push_str(&format!(
            "praxis_runtime_scrape_success{{runtime_slot=\"{}\"}} {}\n",
            &slot[..16],
            u8::from(metrics.is_some())
        ));
        if let Some(text) = metrics {
            output.push_str(&text);
        }
    }
    Ok((
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        output,
    ))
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

    #[tokio::test]
    async fn cleanup_preview_and_volume_pressure_event_routes_enforce_auth_and_ack() {
        use super::{
            AppState, CONTENT_TYPE, NodeMonitoring, NodeStateRepository, RuntimeCommandOutput,
            RuntimeLifecycleCommand, Zeroizing, router,
        };
        use crate::docker::{HeartbeatSnapshot, RuntimeDriver};
        use crate::state::{SqliteNodeStateRepository, StoredRuntime, VolumeSpace};
        use http_body_util::BodyExt;
        use std::sync::Arc;
        use praxis_protocol::{
            LeaseId, NodeId, OciImage, Runtime, RuntimeDriverKind, RuntimeId, RuntimeLease,
            RuntimeOwnerKey, RuntimeResources, RuntimeSpec, RuntimeStatus, Snapshot,
            SnapshotCommand, UnixMillis,
        };

        struct StubDriver;
        #[async_trait::async_trait]
        impl RuntimeDriver for StubDriver {
            async fn execute(&self, _: RuntimeLifecycleCommand) -> anyhow::Result<RuntimeCommandOutput> {
                anyhow::bail!("unused")
            }
            async fn execute_snapshot(&self, _: SnapshotCommand) -> anyhow::Result<Snapshot> {
                anyhow::bail!("unused")
            }
            async fn is_idle_unpublished_runtime(&self, _: &RuntimeId) -> bool {
                false
            }
            async fn active_runs(&self, _: &RuntimeId) -> anyhow::Result<u32> {
                Ok(0)
            }
            async fn heartbeat_snapshot(&self, _: &RuntimeId) -> anyhow::Result<HeartbeatSnapshot> {
                anyhow::bail!("unused")
            }
            async fn control_endpoint(&self, _: &RuntimeId) -> anyhow::Result<String> {
                anyhow::bail!("unused")
            }
        }

        let dir = std::env::temp_dir().join(format!("praxis-api-test-{}", uuid::Uuid::now_v7()));
        let pool = crate::database::open(&dir).await.unwrap();
        let store: Arc<dyn NodeStateRepository> =
            Arc::new(SqliteNodeStateRepository::open(&dir, pool).await.unwrap());
        let state = AppState::new(
            store.clone(),
            Arc::new(StubDriver),
            dir.clone(),
            None,
            true,
            Arc::new(NodeMonitoring::new(true)),
        );
        let app = router(state, Zeroizing::new("api-secret".to_owned()));

        // 1. Unauthorized preview rejected.
        let unauth = app
            .clone()
            .oneshot(Request::get("/v1/cleanup/preview").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Authorized preview returns dry-run CleanupReport.
        let preview = app
            .clone()
            .oneshot(
                Request::get("/v1/cleanup/preview")
                    .header(LOCAL_API_TOKEN_HEADER, "api-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preview.status(), StatusCode::OK);
        let bytes = preview.into_body().collect().await.unwrap().to_bytes();
        let report: crate::cleanup::CleanupReport = serde_json::from_slice(&bytes).unwrap();
        assert!(report.dry_run);
        assert_eq!(report.freed_bytes, 0);

        // 3. Record 100% space exhaustion -> visible on GET /v1/volume/pressure-events -> ack clears it.
        let rt = StoredRuntime {
            runtime: Runtime {
                runtime_id: RuntimeId("rt-1".into()),
                runtime_owner_key: RuntimeOwnerKey("owner-1".into()),
                node_id: NodeId("node-1".into()),
                spec: RuntimeSpec {
                    driver: RuntimeDriverKind::Docker,
                    image: OciImage {
                        reference: "registry.example/runtime".into(),
                        digest: "sha256:abc".into(),
                    },
                    resources: RuntimeResources {
                        cpu_millis: 1000,
                        memory_bytes: 1 << 30,
                        volume_bytes: 2000 << 20,
                        pids_limit: 256,
                    },
                    security_profile_revision: "v1".into(),
                    network_policy_revision: "v1".into(),
                },
                status: RuntimeStatus::Ready,
                lease: RuntimeLease {
                    lease_id: LeaseId("lease-1".into()),
                    runtime_owner_key: RuntimeOwnerKey("owner-1".into()),
                    runtime_id: RuntimeId("rt-1".into()),
                    node_id: NodeId("node-1".into()),
                    fencing_token: 1,
                    issued_at: UnixMillis(1),
                    expires_at: UnixMillis(1000),
                },
                created_at: UnixMillis(1),
                updated_at: UnixMillis(1),
            },
            container_name: "praxis-rt-1".into(),
            volume_name: "vol-owner-1".into(),
            secret_key: crate::access::RuntimeAccessSecret::generate().unwrap(),
            endpoint: None,
            last_checkpoint: None,
        };
        let full = VolumeSpace::parse("1048576 2000 0 10000 10000", 2000 << 20).unwrap();
        assert_eq!(store.record_space(&rt, full).await.unwrap(), 100);

        let list_res = app
            .clone()
            .oneshot(
                Request::get("/v1/volume/pressure-events")
                    .header(LOCAL_API_TOKEN_HEADER, "api-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_bytes = list_res.into_body().collect().await.unwrap().to_bytes();
        let events: serde_json::Value = serde_json::from_slice(&list_bytes).unwrap();
        let event_id = events[0]["eventId"].as_str().unwrap().to_string();
        assert_eq!(events[0]["level"].as_i64(), Some(100));

        let ack_res = app
            .clone()
            .oneshot(
                Request::post("/v1/volume/pressure-events/ack")
                    .header(LOCAL_API_TOKEN_HEADER, "api-secret")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"eventId":"{event_id}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ack_res.status(), StatusCode::NO_CONTENT);

        let after_ack = app
            .oneshot(
                Request::get("/v1/volume/pressure-events")
                    .header(LOCAL_API_TOKEN_HEADER, "api-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let after_bytes = after_ack.into_body().collect().await.unwrap().to_bytes();
        let after_events: serde_json::Value = serde_json::from_slice(&after_bytes).unwrap();
        assert_eq!(after_events.as_array().unwrap().len(), 0);

        std::fs::remove_dir_all(dir).unwrap();
    }
}

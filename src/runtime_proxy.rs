use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::process::{ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, Semaphore, oneshot};
use tokio::time::{Instant, timeout_at};
use tower_service::Service;

const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_RESPONSE_HEADERS: usize = 128;

struct ActiveRuntimeProxy {
    port: u16,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for ActiveRuntimeProxy {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

#[derive(Default)]
pub struct InternalRuntimeProxyRegistry {
    proxies: Mutex<HashMap<String, ActiveRuntimeProxy>>,
}

#[derive(Clone)]
struct ProxyState {
    client: Client<ContainerConnector, Full<axum::body::Bytes>>,
    permits: Arc<Semaphore>,
}

impl InternalRuntimeProxyRegistry {
    pub async fn ensure_port(&self, container_name: &str, bind_address: IpAddr) -> Result<u16> {
        let mut proxies = self.proxies.lock().await;
        if let Some(active) = proxies.get(container_name) {
            return Ok(active.port);
        }
        let listener = TcpListener::bind((bind_address, 0))
            .await
            .context("failed to bind loopback Runtime proxy")?;
        let port = listener
            .local_addr()
            .context("failed to read loopback Runtime proxy address")?
            .port();
        let state = ProxyState {
            client: container_client(container_name),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
        };
        let app = Router::new().fallback(proxy_request).with_state(state);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        proxies.insert(
            container_name.to_string(),
            ActiveRuntimeProxy {
                port,
                shutdown: Some(shutdown_tx),
            },
        );
        Ok(port)
    }

    pub async fn remove(&self, container_name: &str) {
        self.proxies.lock().await.remove(container_name);
    }
}

async fn proxy_request(State(state): State<ProxyState>, request: Request) -> Response {
    let Ok(_permit) = state.permits.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let path = request.uri().path().to_owned();
    match forward_to_container(&state.client, request).await {
        Ok(response) => {
            if !response.status().is_success() {
                tracing::warn!(%path, status = response.status().as_u16(), "Runtime loopback proxy upstream returned error status");
            }
            response
        }
        Err(ProxyError::BadRequest) => StatusCode::BAD_REQUEST.into_response(),
        Err(ProxyError::PayloadTooLarge) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(ProxyError::BadGateway(stage)) => {
            tracing::warn!(%path, stage, "Runtime loopback proxy upstream failed");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

enum ProxyError {
    BadRequest,
    PayloadTooLarge,
    BadGateway(&'static str),
}

async fn forward_to_container(
    client: &Client<ContainerConnector, Full<axum::body::Bytes>>,
    request: Request,
) -> Result<Response, ProxyError> {
    let method = request.method().clone();
    if !matches!(
        method,
        Method::GET | Method::POST | Method::PUT | Method::DELETE
    ) {
        return Err(ProxyError::BadRequest);
    }
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| "/".to_string());
    if !allowed_runtime_path(&path_and_query) {
        return Err(ProxyError::BadRequest);
    }
    let (mut parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, MAX_PROXY_BODY_BYTES)
        .await
        .map_err(|_| ProxyError::PayloadTooLarge)?;
    std::str::from_utf8(&bytes).map_err(|_| ProxyError::BadRequest)?;
    strip_connection_headers(&mut parts.headers);
    parts.uri = format!("http://127.0.0.1:3000{path_and_query}")
        .parse()
        .map_err(|_| ProxyError::BadRequest)?;
    parts.version = axum::http::Version::HTTP_11;
    parts.extensions.clear();
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let response = timeout_at(
        deadline,
        client.request(Request::from_parts(parts, Full::new(bytes))),
    )
    .await
    .map_err(|_| ProxyError::BadGateway("timeout"))?
    .map_err(|_| ProxyError::BadGateway("request"))?;
    let (mut parts, body) = response.into_parts();
    strip_connection_headers(&mut parts.headers);
    let stream =
        futures_util::stream::try_unfold(body.into_data_stream(), move |mut stream| async move {
            let item = timeout_at(deadline, stream.next())
                .await
                .map_err(io::Error::other)?;
            item.transpose()
                .map_err(io::Error::other)
                .map(|chunk| chunk.map(|bytes| (bytes, stream)))
        });
    Ok(Response::from_parts(parts, Body::from_stream(stream)))
}

fn strip_connection_headers(headers: &mut HeaderMap) {
    for name in [
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "content-length",
        "expect",
        "upgrade",
        "te",
        "trailer",
    ] {
        headers.remove(name);
    }
}

// Keep the loopback-only Runtime unreachable from the Docker network. Each registry
// entry owns a separate pool, even though the upstream URI is identical.
fn container_client(name: &str) -> Client<ContainerConnector, Full<axum::body::Bytes>> {
    Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(8)
        .http1_max_headers(MAX_RESPONSE_HEADERS)
        .build(ContainerConnector(Arc::from(name)))
}

#[derive(Clone)]
struct ContainerConnector(Arc<str>);

const LOOPBACK_PIPE: &str = r#"
const socket = require('node:net').connect(3000, '127.0.0.1');
socket.setNoDelay(true);
process.stdin.pipe(socket).pipe(process.stdout);
process.stdin.on('end', () => socket.destroy());
socket.on('error', () => process.exit(1));
socket.on('close', () => process.stdin.destroy());
"#;

impl Service<axum::http::Uri> for ContainerConnector {
    type Response = TokioIo<ContainerPipe>;
    type Error = io::Error;
    type Future = std::future::Ready<io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: axum::http::Uri) -> Self::Future {
        std::future::ready(self.open().map(TokioIo::new))
    }
}

impl ContainerConnector {
    fn open(&self) -> io::Result<ContainerPipe> {
        let mut child = Command::new(crate::docker::container_cli())
            .args([
                "exec",
                "--interactive",
                &self.0,
                "/usr/bin/node",
                "-e",
                LOOPBACK_PIPE,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let reader = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        let writer = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing stdin"))?;
        #[cfg(test)]
        let reader_id = child.id().unwrap();
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
        Ok(ContainerPipe {
            #[cfg(test)]
            reader_id,
            reader,
            writer,
        })
    }
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Debug)]
struct PipeId(u32);

struct ContainerPipe {
    #[cfg(test)]
    reader_id: u32,
    reader: ChildStdout,
    writer: ChildStdin,
}

impl Connection for ContainerPipe {
    fn connected(&self) -> Connected {
        #[cfg(test)]
        return Connected::new().extra(PipeId(self.reader_id));
        #[cfg(not(test))]
        Connected::new()
    }
}
impl AsyncRead for ContainerPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}
impl AsyncWrite for ContainerPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

fn allowed_runtime_path(path_and_query: &str) -> bool {
    if path_and_query.is_empty()
        || path_and_query.len() > 4096
        || path_and_query.contains("..")
        || path_and_query
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'#' || byte == b'\\')
    {
        return false;
    }
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    path == "/health" || path.starts_with("/praxis/v1/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_runtime_path_restricts_to_praxis_v1_and_health() {
        assert!(allowed_runtime_path("/health"));
        assert!(allowed_runtime_path("/praxis/v1/runtime/identity"));
        assert!(allowed_runtime_path(
            "/praxis/v1/runtime/workspaces/command?foo=bar"
        ));
        assert!(!allowed_runtime_path("/"));
        assert!(!allowed_runtime_path("/praxis/v1/../etc/passwd"));
        assert!(!allowed_runtime_path("/praxis/v1/test\r\nInjected: 1"));
        assert!(!allowed_runtime_path("/praxis/v1/test#frag"));
    }

    #[test]
    fn preserves_per_request_credentials_and_removes_framing() {
        let mut headers = HeaderMap::new();
        for name in [
            "host",
            "connection",
            "transfer-encoding",
            "content-length",
            "x-secret-key",
        ] {
            headers.insert(name, "test".parse().unwrap());
        }
        strip_connection_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["x-secret-key"], "test");
    }

    #[tokio::test]
    #[ignore = "requires a running local test Runtime"]
    async fn repeated_health_requests_reuse_loopback_pipe() {
        let name = std::env::var("PRAXIS_TEST_CONTAINER").unwrap();
        let client = container_client(&name);
        let mut first = None;
        for _ in 0..5 {
            let start = Instant::now();
            let request = Request::get("/health").body(Body::empty()).unwrap();
            let response = forward_to_container(&client, request).await.ok().unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let pipe = *response.extensions().get::<PipeId>().unwrap();
            assert_eq!(*first.get_or_insert(pipe), pipe);
            assert!(
                !axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap()
                    .is_empty()
            );
            eprintln!("health {:?}", start.elapsed());
        }
    }
}

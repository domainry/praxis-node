use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore, oneshot};
use tokio_util::io::ReaderStream;
use zeroize::Zeroizing;

const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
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
    container_name: Arc<str>,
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
            container_name: Arc::from(container_name),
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
    match forward_to_container(&state.container_name, request).await {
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
    container_name: &str,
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
    let headers = request.headers().clone();
    let body_bytes = axum::body::to_bytes(request.into_body(), MAX_PROXY_BODY_BYTES)
        .await
        .map_err(|_| ProxyError::PayloadTooLarge)?;
    let body_text = if body_bytes.is_empty() {
        None
    } else {
        Some(std::str::from_utf8(&body_bytes).map_err(|_| ProxyError::BadRequest)?)
    };
    let curl_config = build_curl_config(&method, &path_and_query, &headers, body_text)
        .map_err(|_| ProxyError::BadRequest)?;

    let mut child = Command::new("docker")
        .args([
            "exec",
            "--interactive",
            container_name,
            "curl",
            "--silent",
            "--show-error",
            "--no-buffer",
            "--include",
            "--http1.1",
            "--noproxy",
            "*",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ProxyError::BadGateway("spawn"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or(ProxyError::BadGateway("stdin_take"))?;
    stdin
        .write_all(curl_config.as_bytes())
        .await
        .map_err(|_| ProxyError::BadGateway("stdin_write"))?;
    drop(curl_config);
    drop(stdin);

    let stdout = child
        .stdout
        .take()
        .ok_or(ProxyError::BadGateway("stdout_take"))?;
    let mut reader = BufReader::new(stdout);
    let (status, response_headers) = read_http_head(&mut reader)
        .await
        .map_err(|_| ProxyError::BadGateway("read_head"))?;

    let mut builder = Response::builder().status(status);
    for (name, value) in response_headers {
        builder = builder.header(name, value);
    }
    let stream = ReaderStream::new(reader);
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    builder
        .body(Body::from_stream(stream))
        .map_err(|_| ProxyError::BadGateway("build_response"))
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

fn build_curl_config(
    method: &Method,
    path_and_query: &str,
    headers: &axum::http::HeaderMap,
    body: Option<&str>,
) -> Result<Zeroizing<String>> {
    let mut config = Zeroizing::new(String::new());
    config.push_str("max-time = 300\n");
    config.push_str(&format!("request = \"{}\"\n", method.as_str()));
    config.push_str(&format!(
        "url = \"http://127.0.0.1:3000{}\"\n",
        escape_curl_string(path_and_query)?
    ));
    for (name, value) in headers {
        let lower = name.as_str();
        if matches!(
            lower,
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "content-length"
                | "expect"
                | "upgrade"
        ) {
            continue;
        }
        let value_str = value.to_str().context("header value is not ASCII")?;
        ensure!(
            !value_str.contains(['\r', '\n', '\0']),
            "header contains control characters"
        );
        config.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_string(name.as_str())?,
            escape_curl_string(value_str)?
        ));
    }
    if let Some(body_text) = body {
        config.push_str("header = \"Expect:\"\n");
        config.push_str(&format!(
            "data-raw = \"{}\"\n",
            escape_curl_string(body_text)?
        ));
    }
    Ok(config)
}

fn escape_curl_string(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => anyhow::bail!("null byte is forbidden"),
            other => out.push(other),
        }
    }
    Ok(out)
}

async fn read_http_head<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(StatusCode, Vec<(HeaderName, HeaderValue)>)> {
    loop {
        let mut status_line = String::new();
        let read = reader.read_line(&mut status_line).await?;
        ensure!(
            read > 0 && status_line.len() <= MAX_HEADER_LINE_BYTES,
            "upstream status line is invalid"
        );
        let trimmed = status_line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split_whitespace();
        let version = parts.next().context("missing HTTP version")?;
        ensure!(version.starts_with("HTTP/1."), "unexpected HTTP version");
        let code: u16 = parts
            .next()
            .context("missing HTTP status")?
            .parse()
            .context("invalid HTTP status")?;
        let status = StatusCode::from_u16(code)?;

        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).await?;
            ensure!(
                read > 0 && line.len() <= MAX_HEADER_LINE_BYTES,
                "upstream header line is invalid"
            );
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            ensure!(headers.len() < MAX_RESPONSE_HEADERS, "too many headers");
            let (raw_name, raw_value) = trimmed.split_once(':').context("malformed header")?;
            let name = HeaderName::from_bytes(raw_name.trim().as_bytes())?;
            if matches!(
                name.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "upgrade"
            ) {
                continue;
            }
            let value = HeaderValue::from_str(raw_value.trim())?;
            headers.push((name, value));
        }

        if status == StatusCode::CONTINUE {
            continue;
        }
        return Ok((status, headers));
    }
}

#[cfg(test)]
mod tests {
    use super::{allowed_runtime_path, build_curl_config, read_http_head};
    use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
    use tokio::io::BufReader;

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
    fn curl_config_escapes_json_and_strips_hop_by_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("evil.example"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let config = build_curl_config(
            &Method::POST,
            "/praxis/v1/runtime/workspaces/command",
            &headers,
            Some("{\"a\":\"b\\c\"}"),
        )
        .unwrap();
        assert!(
            config.contains("url = \"http://127.0.0.1:3000/praxis/v1/runtime/workspaces/command\"")
        );
        assert!(!config.contains("evil.example"));
        assert!(config.contains("data-raw = \"{\\\"a\\\":\\\"b\\\\c\\\"}\""));
    }

    #[tokio::test]
    async fn read_http_head_skips_100_continue_and_hop_headers() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{\"ok\":true}";
        let mut reader = BufReader::new(&raw[..]);
        let (status, headers) = read_http_head(&mut reader).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0.as_str(), "content-type");
        assert_eq!(headers[0].1.to_str().unwrap(), "application/json");
    }
}

//! Node-initiated control traffic for isolated member runtimes. Never accept a
//! destination, raw header, or credential from a remote caller.
use super::{
    ControlCommandVerifier, NodeSigningIdentity, NodeStateRepository, RuntimeDriver, RuntimeStatus,
    now,
};
use crate::{access::RuntimeAccessSecret, network_policy};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use praxis_protocol::{RuntimeId, UnixMillis};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub(super) const URI: &str = "praxis-node://member";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    id: String,
    runtime: String,
    fence: u64,
    expires: i64,
    method: String,
    path: String,
    control: bool,
    token_expires: i64,
    token_digest: String,
    body: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    id: String,
    status: u16,
    content_type: String,
    body: String,
}

struct Channel {
    client: Client,
    url: String,
    node: String,
    identity: Arc<NodeSigningIdentity>,
    verifier: Arc<ControlCommandVerifier>,
}

impl Channel {
    async fn poll(&self, reply: Option<Reply>) -> Result<Option<Request>> {
        let mut random = [0u8; 24];
        getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("nonce unavailable"))?;
        let nonce = URL_SAFE_NO_PAD.encode(random);
        let data = serde_json::to_vec(
            &serde_json::json!({"node":self.node,"nonce":nonce,"at":now().0,"reply":reply}),
        )?;
        let signed =
            Zeroizing::new([b"praxis-member-poll-v1\n".as_slice(), data.as_slice()].concat());
        let response = self
            .client
            .post(&self.url)
            .timeout(Duration::from_secs(12))
            .header("Content-Type", "application/json")
            .header("X-Praxis-Node-Signature", self.identity.sign(&signed))
            .body(data)
            .send()
            .await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        ensure!(
            response.status() == StatusCode::OK,
            "member exchange refused"
        );
        let headers = response.headers().clone();
        let body = bounded(response, 3 << 20).await?;
        self.verifier.verify_member(
            &self.node,
            &nonce,
            headers.get("X-Praxis-Key-Id").context("no key")?.to_str()?,
            headers
                .get("X-Praxis-Control-Signature")
                .context("no signature")?
                .to_str()?,
            &body,
        )?;
        Ok(Some(serde_json::from_slice(&body)?))
    }
}

async fn bounded(mut response: reqwest::Response, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        !response.headers().contains_key("content-encoding"),
        "unexpected encoding"
    );
    let mut data = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            data.len() + chunk.len() <= limit,
            "oversized member response"
        );
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

impl Request {
    async fn send(
        &self,
        endpoint: &str,
        secret: &RuntimeAccessSecret,
        fence: u64,
        lease_end: i64,
    ) -> Result<Reply> {
        let now = now().0;
        ensure!(
            self.fence == fence
                && fence > 0
                && lease_end > now
                && self.expires > now
                && self.expires <= now + 15000
                && self.token_expires >= self.expires
                && self.token_expires <= now + 65000,
            "stale member request"
        );
        let path = self.path.split('?').next().unwrap_or_default();
        ensure!(
            matches!(self.method.as_str(), "GET" | "POST")
                && self.path.len() <= 4096
                && path.starts_with("/praxis/v1/")
                && !self.path.contains(['#', '\\', '\r', '\n', '\0'])
                && !path.contains('%')
                && !path.contains("//")
                && !path.split('/').any(|v| matches!(v, "." | "..")),
            "invalid member operation"
        );
        let base = Url::parse(endpoint)?;
        network_policy::validate_private_endpoint(&base)?;
        let url = base.join(&self.path)?;
        ensure!(
            base.host_str() == Some("127.0.0.1")
                && url.origin() == base.origin()
                && url.path() == path,
            "invalid member origin"
        );
        let token = Zeroizing::new(crate::access::member_token(
            secret,
            self.control,
            UnixMillis(self.token_expires),
        )?);
        ensure!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())) == self.token_digest,
            "credential binding changed"
        );
        let mut header = reqwest::header::HeaderValue::from_str(&token)?;
        header.set_sensitive(true);
        let mut req = network_policy::private_service_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(
                (lease_end.min(self.expires) - now) as u64,
            ))
            .build()?
            .request(self.method.parse()?, url)
            .header("Accept", "application/json")
            .header(
                if self.control {
                    "X-Praxis-Control-Token"
                } else {
                    "X-Secret-Key"
                },
                header,
            );
        if !self.body.is_empty() {
            let body = STANDARD.decode(&self.body)?;
            ensure!(
                self.method == "POST" && body.len() <= 2 << 20,
                "invalid member body"
            );
            req = req.header("Content-Type", "application/json").body(body);
        }
        let response = req.send().await?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get("content-type")
            .map(|v| v.to_str())
            .transpose()?
            .unwrap_or_default()
            .to_owned();
        let body = bounded(response, 256 << 10).await?;
        Ok(Reply {
            id: self.id.clone(),
            status,
            content_type,
            body: STANDARD.encode(&*body),
        })
    }

    async fn execute(
        &self,
        node: &str,
        store: &dyn NodeStateRepository,
        driver: &dyn RuntimeDriver,
    ) -> Result<Reply> {
        let id = RuntimeId(self.runtime.clone());
        let stored = store.runtime(&id).await?.context("unknown member")?;
        let runtime = &stored.runtime;
        ensure!(
            runtime.node_id.0 == node
                && runtime.runtime_id == id
                && runtime.status == RuntimeStatus::Ready,
            "wrong member"
        );
        let endpoint = driver.control_endpoint(&id).await?;
        self.send(
            &endpoint,
            &stored.secret_key,
            runtime.lease.fencing_token,
            runtime.lease.expires_at.0,
        )
        .await
    }
}

pub(super) async fn run(
    client: Client,
    base: String,
    node: String,
    identity: Arc<NodeSigningIdentity>,
    verifier: Arc<ControlCommandVerifier>,
    store: Arc<dyn NodeStateRepository>,
    driver: Arc<dyn RuntimeDriver>,
) {
    let channel = Channel {
        client,
        url: format!("{base}/v1/nodes/member-exchange"),
        node,
        identity,
        verifier,
    };
    let mut reply = None;
    loop {
        match channel.poll(reply.take()).await {
            Ok(Some(job)) => {
                reply = Some(
                    job.execute(&channel.node, store.as_ref(), driver.as_ref())
                        .await
                        .unwrap_or_else(|_| Reply {
                            id: job.id,
                            status: 502,
                            content_type: String::new(),
                            body: String::new(),
                        }),
                );
            }
            Ok(None) => {}
            Err(_) => {
                tracing::warn!("Member Control exchange failed");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn member_request_rejects_stale_or_changed_bindings() -> Result<()> {
        let secret = RuntimeAccessSecret::generate()?;
        let at = now();
        let token = crate::access::issue(&secret, at)?;
        let mut job = Request {
            id: "id".into(),
            runtime: "runtime-a".into(),
            fence: 3,
            expires: at.0 + 5000,
            method: "GET".into(),
            path: "/praxis/v1/runtime/identity".into(),
            control: false,
            token_expires: token.expires_at.0,
            token_digest: URL_SAFE_NO_PAD.encode(Sha256::digest(token.token.as_bytes())),
            body: String::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let end = at.0 + 60000;
        assert!(job.send(&url, &secret, 4, end).await.is_err());
        assert!(job.send(&url, &secret, 3, at.0).await.is_err());
        assert!(
            job.send(&url, &RuntimeAccessSecret::generate()?, 3, end)
                .await
                .is_err()
        );
        job.control = true;
        assert!(job.send(&url, &secret, 3, end).await.is_err());
        job.control = false;
        for path in [
            "/praxis/v1/../v1/activity",
            "/praxis/v1/%2e%2e/service",
            "//elsewhere",
        ] {
            job.path = path.into();
            assert!(job.send(&url, &secret, 3, end).await.is_err());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "started by TestMemberNodeWire in praxis-control"]
    async fn member_node_wire() -> Result<()> {
        #[derive(Deserialize)]
        struct Fixture {
            dir: std::path::PathBuf,
            secret: String,
            origin: String,
            ca: String,
            live: Option<String>,
        }
        let input: Fixture = serde_json::from_reader(std::io::stdin())?;
        let secret = RuntimeAccessSecret::from_encoded(input.secret)?;
        let channel = Channel {
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .https_only(true)
                .tls_certs_only([reqwest::Certificate::from_der(&STANDARD.decode(input.ca)?)?])
                .build()?,
            node: "pool-wire".into(),
            identity: Arc::new(NodeSigningIdentity::load(&input.dir)?),
            verifier: Arc::new(ControlCommandVerifier::load(&input.dir.join("trust.json"))?),
            url: format!("{}/v1/nodes/member-exchange", input.origin),
        };
        if let Some(endpoint) = input.live {
            let mut reply = None;
            // Ensure resolves identity first, then submits the control command.
            // Both subsequent workspace connection attempts resolve identity.
            for control in [false, true, false, false] {
                let job = channel.poll(reply).await?.context("missing live job")?;
                let (method, path) = if control {
                    ("POST", "/praxis/v1/runtime/workspaces/command")
                } else {
                    ("GET", "/praxis/v1/runtime/identity")
                };
                ensure!(
                    job.runtime == "runtime-a"
                        && job.control == control
                        && job.method == method
                        && job.path == path,
                    "unexpected live member request"
                );
                let response = job.send(&endpoint, &secret, 1, now().0 + 60000).await?;
                ensure!(response.status == 200, "live member request rejected");
                reply = Some(response);
            }
            ensure!(channel.poll(reply).await?.is_none(), "unexpected live job");
            return Ok(());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let app = axum::Router::new()
            .route(
                "/praxis/v1/runtime/identity",
                axum::routing::get(|h: reqwest::header::HeaderMap| async move {
                    assert!(
                        h.contains_key("x-secret-key") && !h.contains_key("x-praxis-control-token")
                    );
                    axum::Json(serde_json::json!({"runtimeId":"runtime-a"}))
                }),
            )
            .route(
                "/praxis/v1/runtime/workspaces/command",
                axum::routing::post(
                    |h: reqwest::header::HeaderMap,
                     axum::Json(value): axum::Json<serde_json::Value>| async move {
                        assert!(
                            !h.contains_key("x-secret-key")
                                && h.contains_key("x-praxis-control-token")
                        );
                        assert_eq!(value["workspaceId"], "workspace-a");
                        axum::Json(serde_json::json!({"accepted":true}))
                    },
                ),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut reply = None;
        for _ in 0..2 {
            let job = channel.poll(reply).await?.context("missing member job")?;
            ensure!(job.runtime == "runtime-a", "wrong runtime");
            reply = Some(job.send(&endpoint, &secret, 3, now().0 + 60000).await?);
        }
        ensure!(channel.poll(reply).await?.is_none(), "unexpected job");
        server.abort();
        Ok(())
    }
}

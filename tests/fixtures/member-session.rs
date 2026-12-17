// Disposable Alpine fixture. Use the Goose transport, simulate only the HTTP application.
#[path = "../../../praxis-code/crates/goose/src/runtime/member_ingress.rs"]
mod ingress;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::Mac;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub async fn serve() {
    let file = "/tmp/praxis-runtime-bootstrap";
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    std::fs::remove_file(file).unwrap();
    let key = ingress::derive_key(data["accessSecret"].as_str().unwrap()).unwrap();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 3000))
        .await
        .unwrap();
    // An impostor under the same UID must never receive a request.
    let mut bad = tokio::net::UnixStream::connect("/run/praxis-egress/ingress.sock")
        .await
        .unwrap();
    bad.read_exact(&mut [0; 32]).await.unwrap();
    bad.write_all(&[0; 32]).await.unwrap();
    assert_eq!(bad.read(&mut [0]).await.unwrap(), 0);
    println!("Rejected incorrect proof on same UID");
    let _bridge = ingress::start(key.clone(), 3000);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    std::fs::write("/tmp/praxis-runtime-bootstrap-consumed", "consumed").unwrap();
    loop {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            head.push(client.read_u8().await.unwrap());
        }
        let text = String::from_utf8(head).unwrap();
        let path = text.split_ascii_whitespace().nth(1).unwrap();
        if path == "/health" {
            client
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            // Do not tear down the bridge until the HTTP client has drained the reply.
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            break;
        }
        let token = text
            .lines()
            .filter_map(|s| s.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("x-praxis-activity-token"))
            .unwrap()
            .1
            .trim();
        let mut fields = token.split('.');
        assert_eq!(fields.next(), Some("v1"));
        let expires = fields.next().unwrap().parse::<u64>().unwrap();
        assert!(expires > now());
        let mut mac = key.clone();
        mac.update(format!("praxis-runtime-activity-v1:v1:{expires}").as_bytes());
        mac.verify_slice(&URL_SAFE_NO_PAD.decode(fields.next().unwrap()).unwrap())
            .unwrap();
        if path == "/metrics" {
            client
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nactive 2\n",
                )
                .await
                .unwrap();
            continue;
        }
        let body=match path{
            "/praxis/v1/principal"=>json!({"dpopAccessToken":"test-only","runtimeId":data["runtimeId"],"expiresAt":now()+30000,"audience":"praxis-runtime","tenantId":"test","userId":"alice","executionProfile":"test","publicKeyThumbprint":"test","authorizationRevision":"1","fencingRevision":"1"}),
            "/praxis/v1/activity"=>json!({"activeRuns":2,"lastActivityAt":now()}),
            _=>panic!("unknown path")
        }.to_string();
        client
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    }
}

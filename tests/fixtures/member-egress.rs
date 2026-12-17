// Linux smoke binary compiled with the actual Goose bridge module in a sibling checkout.
#[path = "../../../praxis-code/crates/goose/src/runtime/member_egress.rs"]
mod bridge;
#[path = "member-session.rs"]
mod session;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

async fn connect(host: &str, expected: &str) -> TcpStream {
    let mut stream = TcpStream::connect("127.0.0.1:32100").await.unwrap();
    let query = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(query.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(stream.read_u8().await.unwrap());
        assert!(response.len() < 2048);
    }
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with(expected), "{host}: {response}");
    stream
}

fn main() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            if std::env::args().nth(1).as_deref() == Some("session") {
                session::serve().await;
                return;
            }
            let _bridge = bridge::start().await.unwrap().unwrap();
            connect("not-approved.example", "HTTP/1.1 403").await;
            connect("169.254.169.254", "HTTP/1.1 403").await;
            let socket = connect("example.com", "HTTP/1.1 200").await;
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect("example.com".try_into().unwrap(), socket)
                .await
                .unwrap();
            tls.write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut header = [0; 12];
            tls.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, b"HTTP/1.1 200");
            println!(
                "Member proxy TLS example.com verified, non-allowlisted host and metadata rejected"
            );
        });
}

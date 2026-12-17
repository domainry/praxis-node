//! Reverse HTTP transport for an isolated Runtime. Never forward a request
//! (including an activity token) until this exact Runtime proves its identity.
use crate::access::RuntimeAccessSecret;
use anyhow::{Result, ensure};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    task::JoinSet,
};

pub(super) struct Ingress {
    local: TcpListener,
    socket: UnixListener,
    uid: u32,
    secret: RuntimeAccessSecret,
    ready: Arc<AtomicBool>,
}

pub(super) struct Endpoint {
    port: u16,
    ready: Arc<AtomicBool>,
}

impl Endpoint {
    pub(super) fn url(&self) -> Option<String> {
        self.ready
            .load(Ordering::Acquire)
            .then(|| format!("http://127.0.0.1:{}", self.port))
    }
}

impl Ingress {
    pub(super) fn bind(
        dir: &Path,
        uid: u32,
        secret: &RuntimeAccessSecret,
    ) -> Result<(Self, Endpoint)> {
        let socket = super::member::bind_socket(&dir.join("ingress.sock"))?;
        let local = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        local.set_nonblocking(true)?;
        let port = local.local_addr()?.port();
        let ready = Arc::new(AtomicBool::new(false));
        Ok((
            Self {
                local: TcpListener::from_std(local)?,
                socket,
                uid,
                secret: secret.clone(),
                ready: ready.clone(),
            },
            Endpoint { port, ready },
        ))
    }

    async fn authenticate(&self, stream: &mut UnixStream) -> Result<()> {
        ensure!(stream.peer_cred()?.uid() == self.uid, "wrong ingress UID");
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce)?;
        stream.write_all(&nonce).await?;
        let mut proof = [0; 32];
        stream.read_exact(&mut proof).await?;
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.expose().as_bytes())?;
        mac.update(b"praxis-member-ingress-v1\0");
        mac.update(&nonce);
        mac.verify_slice(&proof)
            .map_err(|_| anyhow::anyhow!("invalid ingress proof"))
    }

    pub(super) async fn serve(self) {
        let mut active = JoinSet::new();
        loop {
            if active.len() >= 64 {
                active.join_next().await;
            }
            let Ok((mut runtime, _)) = self.socket.accept().await else {
                break;
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(3), self.authenticate(&mut runtime)).await,
                Ok(Ok(()))
            ) {
                continue;
            }
            self.ready.store(true, Ordering::Release);
            // Goose keeps one authenticated connection in reserve. If it goes
            // away, do not hand the next local request to a stale channel.
            let incoming = loop {
                tokio::select! {
                    biased;
                    _ = runtime.read_u8() => break None,
                    Some(_)=active.join_next(), if !active.is_empty()=>{},
                    result=self.local.accept()=>break Some(result),
                }
            };
            let Some(Ok((mut client, _))) = incoming else {
                self.ready.store(false, Ordering::Release);
                if incoming.is_some() {
                    break;
                }
                continue;
            };
            active.spawn(async move {
                if runtime.write_all(&[1]).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut runtime).await;
                }
            });
        }
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "run from the Linux Identity/Goose container test"]
async fn member_container_wire() -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Input {
        directory: std::path::PathBuf,
        secret: String,
    }
    let input: Input = serde_json::from_reader(std::io::stdin())?;
    let secret = RuntimeAccessSecret::from_encoded(input.secret)?;
    let (ingress, endpoint) = Ingress::bind(&input.directory, unsafe { libc::geteuid() }, &secret)?;
    let listener = tokio::spawn(ingress.serve());
    tokio::time::timeout(Duration::from_secs(30), async {
        while endpoint.url().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await?;
    std::fs::write(input.directory.join("ready"), endpoint.url().unwrap())?;
    tokio::time::timeout(Duration::from_secs(60), listener).await??;
    Ok(())
}

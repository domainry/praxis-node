//! One socket per admitted owner. Only the member's mapped host UID can use it.
//! The network namespace has no interfaces except loopback.
use super::ingress::{Endpoint, Ingress};
use super::{
    EgressPolicyStore, MANAGED_RUNTIME_TUNNELS, now_unix_millis,
    policy::{Rejection, RuntimePolicy},
    proxy::{self, RuntimeConnectionLimits},
};
use crate::egress_security::{BrokerEventSpool, EgressDenialReason};
use crate::state::StoredRuntime;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
};

pub(super) fn bind_socket(socket: &Path) -> Result<UnixListener> {
    if let Ok(m) = socket.symlink_metadata() {
        ensure!(
            m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() },
            "unexpected member socket"
        );
        fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

struct Active {
    endpoint: Endpoint,
    owner: String,
    fence: u64,
    policy: watch::Sender<(i64, Arc<RuntimePolicy>)>,
    task: JoinHandle<()>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Brokers {
    active: std::sync::Mutex<HashMap<String, Active>>,
    capacity: Arc<Semaphore>,
}

impl Default for Brokers {
    fn default() -> Self {
        Self {
            active: Default::default(),
            capacity: Arc::new(Semaphore::new(1024)),
        }
    }
}

impl Brokers {
    pub fn revoke(&self, id: &str) {
        self.active.lock().unwrap().remove(id);
    }
    pub fn clear(&self) {
        self.active.lock().unwrap().clear();
    }

    pub fn endpoint(&self, stored: &StoredRuntime) -> Option<String> {
        let lease = &stored.runtime.lease;
        let active = self.active.lock().unwrap();
        let item = active.get(&lease.runtime_id.0)?;
        if item.task.is_finished()
            || item.fence != lease.fencing_token
            || item.owner != format!("{:x}", Sha256::digest(lease.runtime_owner_key.0.as_bytes()))
            || item.policy.borrow().0.min(lease.expires_at.0) <= now_unix_millis()
        {
            return None;
        }
        item.endpoint.url()
    }

    pub fn grant(
        &self,
        stored: &StoredRuntime,
        store: &EgressPolicyStore,
        spool: &Path,
    ) -> Result<()> {
        let lease = &stored.runtime.lease;
        let id = &lease.runtime_id.0;
        let digest = format!("{:x}", Sha256::digest(lease.runtime_owner_key.0.as_bytes()));
        let path = std::path::PathBuf::from(format!("/run/praxis-egress-{digest}"));
        let meta = path.symlink_metadata()?;
        let account = format!("prx{}", &digest[..24]);
        let passwd = fs::read_to_string("/etc/passwd")?;
        let mut fields = passwd
            .lines()
            .map(|l| l.split(':'))
            .find(|f| f.clone().next() == Some(account.as_str()))
            .context("member account missing")?;
        let uid = fields.nth(2).context("member uid")?.parse::<u32>()?;
        let gid = fields.next().context("member gid")?.parse::<u32>()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.gid() == gid
                && meta.mode() & 0o7777 == 0o710
                && uid >= 1000
                && uid != meta.uid(),
            "unsafe member broker binding"
        );
        let expires = lease.expires_at.0;
        let policy = (expires, Arc::new(store.member_policy(id, expires)?));
        let mut active = self.active.lock().unwrap();
        active.retain(|_, v| !v.task.is_finished());
        if let Some(old) = active.get(id) {
            ensure!(
                old.owner == digest && old.fence <= lease.fencing_token,
                "stale member grant"
            );
            if old.fence == lease.fencing_token && old.policy.send(policy.clone()).is_ok() {
                return Ok(());
            }
        }
        active.remove(id);
        ensure!(
            !active.values().any(|v| v.owner == digest),
            "member already in use"
        );
        let journal = Arc::new(BrokerEventSpool::open(spool.to_owned())?);
        let listener = bind_socket(&path.join("proxy.sock"))?;
        let (ingress, endpoint) = Ingress::bind(&path, uid, &stored.secret_key)?;
        let (sender, receiver) = watch::channel(policy);
        let capacity = self.capacity.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _=serve(listener,uid,receiver,journal,capacity)=>{},
                _=ingress.serve()=>{},
            }
        });
        active.insert(
            id.clone(),
            Active {
                endpoint,
                owner: digest,
                fence: lease.fencing_token,
                policy: sender,
                task,
            },
        );
        Ok(())
    }
}

async fn serve(
    listener: UnixListener,
    uid: u32,
    mut policies: watch::Receiver<(i64, Arc<RuntimePolicy>)>,
    journal: Arc<BrokerEventSpool>,
    capacity: Arc<Semaphore>,
) {
    let limits = Arc::new(RuntimeConnectionLimits::default());
    let mut tasks = JoinSet::new();
    loop {
        let (expires, policy) = policies.borrow_and_update().clone();
        let remaining = expires.saturating_sub(now_unix_millis());
        if remaining <= 0 {
            break;
        }
        tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(remaining as u64)) => break,
            changed=policies.changed()=> { if changed.is_err() { break } },
            Some(_)=tasks.join_next(), if !tasks.is_empty()=>{},
            accepted=listener.accept(), if tasks.len()<MANAGED_RUNTIME_TUNNELS=>{
                let Ok((mut stream,_))=accepted else {break};
                let Ok(slot)=capacity.clone().try_acquire_owned() else {continue};
                let limits=limits.clone();
                let journal=journal.clone();
                tasks.spawn(async move {
                    let _permit=slot;
                    if let Err(e)=handle(&mut stream,uid,&policy,&limits).await {
                        let (response,event)=e.into_parts();
                        let _=stream.try_write(response);
                        if journal.record(event).await.is_err(){tracing::error!("Could not record member egress denial");}
                    }
                });
            }
        }
    }
    // Dropping the JoinSet closes established tunnels too.
}

async fn handle(
    stream: &mut UnixStream,
    uid: u32,
    policy: &RuntimePolicy,
    limits: &RuntimeConnectionLimits,
) -> Result<(), Rejection> {
    if !stream.peer_cred().is_ok_and(|cred| cred.uid() == uid) {
        return Err(Rejection::forbidden(
            EgressDenialReason::RuntimeIdentityUnknown,
        ));
    }
    let request = proxy::read_connect_request(stream).await?;
    let authorized = policy.authorize(request, now_unix_millis())?;
    proxy::tunnel(stream, authorized, limits).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    #[ignore = "requires disposable Linux host with HTTPS access to example.com"]
    async fn peer_identity_and_lease_cutoff() -> Result<()> {
        ensure!(
            std::env::var("PRAXIS_DISPOSABLE_VM")? == "yes",
            "test VM required"
        );
        let dir = std::env::temp_dir().join(format!("eg-{}", uuid::Uuid::now_v7().simple()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = EgressPolicyStore::open(&dir, &["example.com".to_owned()])?;
        let expires = now_unix_millis() + 20000;
        let policy = Arc::new(store.member_policy("test-runtime", expires)?);
        let uid = unsafe { libc::geteuid() };
        let (_peer, mut stream) = UnixStream::pair()?;
        let rejection = handle(
            &mut stream,
            uid + 1,
            &policy,
            &RuntimeConnectionLimits::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(rejection.response(), super::super::RESPONSE_FORBIDDEN);
        println!("Wrong kernel peer UID rejected before CONNECT");
        let socket = dir.join("proxy.sock");
        let (tx, rx) = watch::channel((expires, policy));
        let task = tokio::spawn(serve(
            UnixListener::bind(&socket)?,
            uid,
            rx,
            Arc::new(BrokerEventSpool::open(dir.join("events"))?),
            Arc::new(Semaphore::new(5)),
        ));
        let mut client = UnixStream::connect(&socket).await?;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await?;
        let mut response = vec![0; super::super::RESPONSE_ESTABLISHED.len()];
        client.read_exact(&mut response).await?;
        assert_eq!(response, super::super::RESPONSE_ESTABLISHED);
        let end = now_unix_millis() + 350;
        tx.send_replace((end, Arc::new(store.member_policy("test-runtime", end)?)));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client.read_u8())
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), task).await??;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client.read(&mut response)).await??,
            0
        );
        assert!(UnixStream::connect(&socket).await.is_err());
        println!(
            "Established CONNECT closed at shortened lease deadline; listener refused new connections"
        );
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}

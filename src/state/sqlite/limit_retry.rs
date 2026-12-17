//! A protective stop ends active sampling. Retry independently of the workload,
//! including after a Node restart when SQLite could not accept an event.
use super::SqliteNodeStateRepository;
use crate::secure_file;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

const LABEL: &str = "member limit retry";
const MAX_BYTES: usize = 8192;
const RESERVE: &str = "limit-retry.reserve";
const RESERVE_BYTES: usize = 16 * 1024;
const RESERVE_SLOTS: usize = 16;

// Release a small, already allocated file if the state filesystem itself fills.
// This buys room for a retry record, not a guarantee against competing writers.
fn arm_reserve(data_dir: &Path) -> Result<()> {
    use crate::cleanup::{FilesystemRole, probe_one_filesystem};
    if probe_one_filesystem(FilesystemRole::NodeState, data_dir)?.bytes_available < 1024 * 1024 {
        return Ok(());
    }
    for index in 0..RESERVE_SLOTS {
        let path = data_dir.join(format!("{RESERVE}.{index}"));
        if !path.try_exists()? {
            secure_file::replace_private_file(&path, LABEL, &[0u8; RESERVE_BYTES], RESERVE_BYTES)?;
        }
    }
    Ok(())
}

fn save_file(path: &Path, data: &[u8]) -> Result<()> {
    let save = || secure_file::replace_private_file(path, LABEL, data, MAX_BYTES);
    let Err(error) = save() else { return Ok(()) };
    let code = error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error);
    if !matches!(code, Some(libc::ENOSPC | libc::EDQUOT)) {
        return Err(error);
    }
    // Release only one slot per exhausted write. SQLite WAL growth can
    // consume the rest of a single large reserve before the next member.
    let dir = path.parent().unwrap().parent().unwrap();
    for index in 0..RESERVE_SLOTS {
        match fs::remove_file(dir.join(format!("{RESERVE}.{index}"))) {
            Ok(()) => return save(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(error)
}

#[derive(Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Assignment {
    pub runtime: String,
    pub owner: String,
    pub fence: i64,
}

impl Assignment {
    fn path(&self, dir: &Path) -> Result<PathBuf> {
        let digest = Sha256::digest(serde_json::to_vec(self)?);
        Ok(dir.join(format!("{digest:x}.json")))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transition {
    at: i64,
    id: String,
}

impl Transition {
    fn new() -> Self {
        Self {
            at: crate::control::now().0 / 1000,
            id: format!("lim_{}", uuid::Uuid::now_v7().simple()),
        }
    }
}

// Bound retained state to the first fault and latest health per assignment.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Samples {
    fault: Option<Transition>,
    recovery: Option<Transition>,
    #[serde(skip)]
    journaled: bool,
    #[serde(skip)]
    dirty: bool,
}

pub(super) struct RetryQueue {
    dir: PathBuf,
    slots: Mutex<HashMap<Assignment, Arc<Mutex<Samples>>>>,
}

impl RetryQueue {
    pub(super) fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("limit-retry");
        secure_file::prepare_private_directory(&dir, LABEL)?;
        if let Err(error) = arm_reserve(data_dir) {
            tracing::warn!(%error, "Member limit emergency space unavailable");
        }
        let mut slots = HashMap::new();
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let body = secure_file::read_private_string(&path, LABEL, MAX_BYTES)?;
            let (key, mut samples): (Assignment, Samples) = serde_json::from_str(&body)?;
            ensure!(
                key.path(&dir)? == path && (samples.fault.is_some() || samples.recovery.is_some()),
                "invalid limit retry record"
            );
            samples.journaled = true;
            slots.insert(key, Arc::new(Mutex::new(samples)));
        }
        Ok(Self {
            dir,
            slots: Mutex::new(slots),
        })
    }

    async fn remove_idle(&self, key: &Assignment, slot: &Arc<Mutex<Samples>>) {
        let mut slots = self.slots.lock().await;
        // A concurrent sampler holding a reference must keep using this lock.
        if Arc::strong_count(slot) == 2 {
            slots.remove(key);
        }
    }
}

impl SqliteNodeStateRepository {
    pub(super) async fn record_sample(&self, key: Assignment, failed: bool) -> Result<()> {
        let slot = self
            .limit_retry
            .slots
            .lock()
            .await
            .entry(key.clone())
            .or_default()
            .clone();
        let mut samples = slot.lock().await;
        if failed {
            if samples.recovery.take().is_some() || samples.fault.is_none() {
                samples.fault = Some(Transition::new());
                samples.dirty = true;
            }
        } else if samples.recovery.is_none() {
            samples.recovery = Some(Transition::new());
            samples.dirty = true;
        }
        self.persist_samples(&key, &mut samples).await?;
        self.limit_retry.remove_idle(&key, &slot).await;
        Ok(())
    }

    pub(super) async fn retry_samples(&self) {
        let pending: Vec<_> = self
            .limit_retry
            .slots
            .lock()
            .await
            .iter()
            .map(|(key, slot)| (key.clone(), slot.clone()))
            .collect();
        for (key, slot) in pending {
            let Ok(mut samples) = slot.try_lock() else {
                continue;
            };
            if let Err(error) = self.persist_samples(&key, &mut samples).await {
                tracing::warn!(runtime_id=%key.runtime, %error, "Member limit sample awaiting SQLite recovery");
            } else {
                self.limit_retry.remove_idle(&key, &slot).await;
            }
        }
    }

    async fn persist_samples(&self, key: &Assignment, samples: &mut Samples) -> Result<()> {
        if samples.fault.is_none() && samples.recovery.is_none() {
            return Ok(());
        }
        // Never commit a newer state while an older retry file could still
        // resurrect the previous state after a crash.
        if samples.journaled && samples.dirty {
            self.save_retry(key, samples).await?;
        }
        let result = self.commit_limits(key, samples).await;
        if result.is_err() && !samples.journaled {
            if let Err(error) = self.save_retry(key, samples).await {
                tracing::error!(%error, "Member limit retry only retained in memory");
            }
        }
        result?;
        if samples.journaled {
            let path = key.path(&self.limit_retry.dir)?;
            tokio::task::spawn_blocking(move || -> Result<()> {
                if let Err(e) = fs::remove_file(&path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        return Err(e.into());
                    }
                }
                #[cfg(unix)]
                fs::File::open(path.parent().unwrap())?.sync_all()?;
                if let Err(error) = arm_reserve(path.parent().unwrap().parent().unwrap()) {
                    tracing::warn!(%error, "Member limit emergency space unavailable");
                }
                Ok(())
            })
            .await??;
        }
        *samples = Samples::default();
        Ok(())
    }

    async fn save_retry(&self, key: &Assignment, samples: &mut Samples) -> Result<()> {
        let path = key.path(&self.limit_retry.dir)?;
        let data = serde_json::to_vec(&(key, &*samples))?;
        tokio::task::spawn_blocking(move || save_file(&path, &data)).await??;
        samples.journaled = true;
        samples.dirty = false;
        Ok(())
    }

    async fn commit_limits(&self, key: &Assignment, samples: &Samples) -> Result<()> {
        let latest = "SELECT active FROM member_limit_events WHERE runtime_id=? AND runtime_owner_key=? AND fencing_revision=? ORDER BY sequence DESC LIMIT 1";
        let read = || {
            sqlx::query_scalar::<_, bool>(latest)
                .bind(&key.runtime)
                .bind(&key.owner)
                .bind(key.fence)
        };
        // Healthy samples are read-only. Serialize and recheck transitions.
        if !(samples.fault.is_some() && samples.recovery.is_some())
            && read().fetch_optional(&self.pool).await?.unwrap_or(false) == samples.fault.is_some()
        {
            return Ok(());
        }
        let mut tx = self.begin_runtime_write().await?;
        let mut active = read().fetch_optional(&mut *tx).await?.unwrap_or(false);
        // A crash between commit and unlink can leave both transitions in the
        // journal. Their final recovery already in SQLite proves both committed.
        if let Some(end) = &samples.recovery {
            if sqlx::query_scalar::<_, i64>("SELECT 1 FROM member_limit_events WHERE event_id=?")
                .bind(&end.id)
                .fetch_optional(&mut *tx)
                .await?
                .is_some()
            {
                return Ok(());
            }
        }
        for (failed, transition) in [(true, &samples.fault), (false, &samples.recovery)] {
            let Some(event) = transition else { continue };
            if failed == active {
                continue;
            }
            sqlx::query("INSERT INTO member_limit_events(runtime_id,runtime_owner_key,fencing_revision,event_id,active,created_at) VALUES(?,?,?,?,?,?)")
                .bind(&key.runtime).bind(&key.owner).bind(key.fence)
                .bind(&event.id).bind(failed).bind(event.at)
                .execute(&mut *tx).await?;
            active = failed;
        }
        tx.commit().await?;
        Ok(())
    }
}

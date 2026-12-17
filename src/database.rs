use anyhow::{Result, anyhow, ensure};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{ConnectOptions, SqlitePool};
use std::{path::Path, time::Duration};

pub async fn open(dir: &Path) -> Result<SqlitePool> {
    crate::secure_file::prepare_private_directory(dir, "Node data directory")?;
    let path = dir.join("node.sqlite3");
    if !path.try_exists()? {
        let mut file = std::fs::OpenOptions::new();
        file.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        file.open(&path)?;
    }
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file(), "Node state must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.nlink() == 1
                && meta.mode() & 0o077 == 0
                && meta.uid() == unsafe { libc::geteuid() },
            "Node state must be private"
        );
    }
    let options = SqliteConnectOptions::new()
        .filename(path)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5))
        .disable_statement_logging();
    SqlitePoolOptions::new()
        .max_connections(3)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(|_| anyhow!("Node state database is unavailable"))
}

#[cfg(test)]
pub async fn test_pool() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap()
}

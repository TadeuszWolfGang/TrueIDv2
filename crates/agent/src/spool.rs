//! Durable, single-owner Windows delivery queue.
//!
//! The source position and the original framed bytes commit together. Until a
//! matching engine receipt arrives, a crash can only cause a same-ID replay.
use crate::transport::{
    buffer::{Frame, PendingDelivery, MAX_EVENTS},
    syslog,
};
use anyhow::{ensure, Context, Result};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteSynchronous},
    Connection, SqliteConnection,
};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    sync::Arc,
};
use tokio::sync::Mutex;

struct Store {
    db: Mutex<SqliteConnection>,
    // SQLite serializes transactions but two subscribers could race the same
    // checkpoint. The OS releases this lock even when the process is killed.
    _owner: File,
}

#[derive(Clone)]
pub struct Spool(Arc<Store>);

impl Spool {
    pub async fn open(path: &Path, scope: &str) -> Result<Self> {
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let owner = options.open(lock_name).context("open agent queue lock")?;
        owner.try_lock().context("agent queue already in use")?;
        // Never silently substitute memory or start from EOF on a damaged DB.
        ensure!(
            path.file_name().is_some() && path != Path::new(":memory:"),
            "invalid agent queue path"
        );
        let fresh = !path.try_exists()?;
        let initialized = owner.metadata()?.len() > 0;
        if fresh {
            ensure!(
                !initialized,
                "agent queue missing, recover the original queue before restarting"
            );
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut companion = path.as_os_str().to_owned();
                companion.push(suffix);
                ensure!(
                    !Path::new(&companion).try_exists()?,
                    "orphaned agent queue files"
                );
            }
        }
        if fresh {
            options
                .create_new(true)
                .open(path)
                .context("create agent queue")?;
        }
        let mut db = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(path)
                .synchronous(SqliteSynchronous::Full)
                .busy_timeout(std::time::Duration::from_secs(5)),
        )
        .await
        .context("open agent queue")?;
        if fresh {
            let mut tx = db.begin().await?;
            sqlx::query("CREATE TABLE identity (version INTEGER PRIMARY KEY, scope TEXT NOT NULL)")
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO identity VALUES (1,?)")
                .bind(scope)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "CREATE TABLE checkpoints (source TEXT PRIMARY KEY NOT NULL, cursor BLOB NOT NULL)",
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "CREATE TABLE pending (seq INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT UNIQUE NOT NULL, \
                         feed TEXT NOT NULL CHECK(feed IN ('ad','dhcp')), bytes BLOB NOT NULL)",
            )
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        let stored: String = sqlx::query_scalar("SELECT scope FROM identity WHERE version=1")
            .fetch_one(&mut db)
            .await
            .context("invalid or incompatible agent queue")?;
        ensure!(
            scope == stored,
            "queue belongs to another agent, target or source configuration"
        );
        let status: String = sqlx::query_scalar("PRAGMA quick_check")
            .fetch_one(&mut db)
            .await?;
        ensure!(status == "ok", "agent queue failed integrity check");
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode=WAL")
            .fetch_one(&mut db)
            .await?;
        ensure!(
            mode.eq_ignore_ascii_case("wal"),
            "agent queue requires a local WAL-enabled disk"
        );
        if !initialized {
            owner.set_len(1)?;
            owner.sync_all()?;
        }
        Ok(Self(Arc::new(Store {
            db: Mutex::new(db),
            _owner: owner,
        })))
    }

    /// Save a boundary for draining an existing queue if a source cannot reopen.
    pub async fn watermark(&self) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT coalesce(max(seq),0) FROM pending")
                .fetch_one(&mut *self.0.db.lock().await)
                .await?,
        )
    }
    pub async fn awaiting_receipts(&self, watermark: i64) -> Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pending WHERE seq<=?)")
                .bind(watermark)
                .fetch_one(&mut *self.0.db.lock().await)
                .await?,
        )
    }

    pub async fn cursor(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT cursor FROM checkpoints WHERE source=?")
                .bind(key)
                .fetch_optional(&mut *self.0.db.lock().await)
                .await?,
        )
    }

    /// Callers must reserve capacity first, then expose the frames to the
    /// sender only after this transaction succeeds. Empty batches are valid
    /// for the initial baseline, filtered events and partial file reads.
    pub async fn stage(
        &self,
        feed: &str,
        key: &str,
        cursor: &[u8],
        frames: &[Frame],
    ) -> Result<()> {
        ensure!(matches!(feed, "ad" | "dhcp"), "invalid agent feed");
        let mut db = self.0.db.lock().await;
        let mut tx = db.begin().await?;
        for frame in frames {
            let token = frame.delivery_id().context("cannot persist heartbeat")?;
            sqlx::query("INSERT INTO pending (token, feed, bytes) VALUES (?, ?, ?)")
                .bind(token)
                .bind(feed)
                .bind(&frame.bytes)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "INSERT INTO checkpoints (source,cursor) VALUES (?,?) \
                     ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor",
        )
        .bind(key)
        .bind(cursor)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn pending(&self) -> Result<Vec<(String, PendingDelivery)>> {
        let mut db = self.0.db.lock().await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending")
            .fetch_one(&mut *db)
            .await?;
        ensure!(
            count <= MAX_EVENTS as i64,
            "agent queue exceeds supported capacity"
        );
        let rows: Vec<(String, String, Vec<u8>)> =
            sqlx::query_as("SELECT feed,token,bytes FROM pending ORDER BY seq")
                .fetch_all(&mut *db)
                .await?;
        rows.into_iter()
            .map(|(feed, id, bytes)| {
                let (msg, len) =
                    syslog::parse_octet_frame(&bytes).context("invalid queued frame")?;
                let (token, body) =
                    trueid_agent_wire::split_delivery(&msg).context("invalid queued delivery")?;
                let obs = trueid_agent_wire::Observation::decode(body)
                    .context("invalid queued observation")?;
                let expected = match obs.kind {
                    trueid_agent_wire::Kind::Ad => "ad",
                    trueid_agent_wire::Kind::Dhcp => "dhcp",
                };
                ensure!(
                    len == bytes.len() && msg.len() <= 65_536 && token == id && feed == expected,
                    "inconsistent queued delivery"
                );
                Ok((feed, PendingDelivery { bytes, id }))
            })
            .collect()
    }

    /// Invoked only after verifying the exact ACK on the original mTLS stream.
    pub(crate) async fn confirm(&self, token: &str) -> Result<()> {
        let r = sqlx::query("DELETE FROM pending WHERE token=?")
            .bind(token)
            .execute(&mut *self.0.db.lock().await)
            .await?;
        ensure!(
            r.rows_affected() == 1,
            "receipt for an unknown queued frame"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{collector::ad_events::parse_ad_xml, transport::buffer::SenderStats};
    use std::{fs, path::PathBuf, time::Duration};

    fn test_path() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trueid-spool-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&dir).unwrap();
        dir.join("state.db")
    }

    async fn cleanup(path: &Path) {
        // The SQLite worker can retain the final file handle briefly on Windows.
        let dir = path.parent().unwrap();
        for _ in 0..50 {
            if fs::remove_dir_all(dir).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        fs::remove_dir_all(dir).unwrap();
    }

    fn frame() -> Frame {
        let event = parse_ad_xml(include_str!("../tests/fixtures/event_4624.xml")).unwrap();
        let data = syslog::windows_frame(syslog::ad_observation("ad01", event)).unwrap();
        let ticket = Arc::new(SenderStats::new(1)).try_admit().unwrap();
        Frame::observation(data, ticket)
    }

    #[tokio::test]
    async fn reopen_preserves_delivery_bytes_and_order_until_each_ack() {
        let path = test_path();
        let spool = Spool::open(&path, "test").await.unwrap();
        let frames = [frame(), frame()];
        let expected = frames
            .each_ref()
            .map(|f| (f.delivery_id().unwrap().to_owned(), f.bytes.clone()));
        spool
            .stage("ad", "security", b"bookmark", &frames)
            .await
            .unwrap();
        drop(frames);
        drop(spool);

        let spool = Spool::open(&path, "test").await.unwrap();
        let replay = spool.pending().await.unwrap();
        assert_eq!(replay.len(), 2);
        for ((feed, delivery), (token, bytes)) in replay.iter().zip(&expected) {
            assert_eq!(feed, "ad");
            assert_eq!(&delivery.id, token);
            assert_eq!(&delivery.bytes, bytes);
        }
        assert!(spool.confirm("unknown").await.is_err());
        assert_eq!(spool.pending().await.unwrap().len(), 2);
        spool.confirm(&expected[0].0).await.unwrap();
        drop(spool);

        let spool = Spool::open(&path, "test").await.unwrap();
        let replay = spool.pending().await.unwrap();
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].1.id, expected[1].0);
        assert_eq!(replay[0].1.bytes, expected[1].1);
        spool.confirm(&expected[1].0).await.unwrap();
        assert!(spool.pending().await.unwrap().is_empty());
        assert_eq!(
            spool.cursor("security").await.unwrap().unwrap(),
            b"bookmark"
        );
        drop(spool);
        cleanup(&path).await;
    }

    #[tokio::test]
    async fn duplicate_in_batch_rolls_back_new_frame_and_cursor() {
        let path = test_path();
        let spool = Spool::open(&path, "test").await.unwrap();
        let original = frame();
        let token = original.delivery_id().unwrap().to_owned();
        spool
            .stage("ad", "security", b"before", std::slice::from_ref(&original))
            .await
            .unwrap();
        assert!(spool
            .stage("ad", "security", b"after", &[frame(), original])
            .await
            .is_err());
        drop(spool);

        let spool = Spool::open(&path, "test").await.unwrap();
        let pending = spool.pending().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1.id, token);
        assert_eq!(spool.cursor("security").await.unwrap().unwrap(), b"before");
        drop(spool);
        cleanup(&path).await;
    }

    #[tokio::test]
    async fn ownership_lasts_through_clones_and_scope_cannot_change() {
        let path = test_path();
        let spool = Spool::open(&path, "first").await.unwrap();
        let other_handle = spool.clone();
        drop(spool);
        assert!(Spool::open(&path, "first").await.is_err());
        drop(other_handle);
        assert!(Spool::open(&path, "other").await.is_err());
        drop(Spool::open(&path, "first").await.unwrap());
        cleanup(&path).await;
    }

    #[tokio::test]
    async fn malformed_delivery_is_not_skipped_or_removed() {
        let path = test_path();
        let spool = Spool::open(&path, "test").await.unwrap();
        spool
            .stage("ad", "security", b"after", &[frame()])
            .await
            .unwrap();
        sqlx::query("UPDATE pending SET bytes = X'31302078'")
            .execute(&mut *spool.0.db.lock().await)
            .await
            .unwrap();
        assert!(spool.pending().await.is_err());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending")
            .fetch_one(&mut *spool.0.db.lock().await)
            .await
            .unwrap();
        assert_eq!(count, 1);
        drop(spool);
        cleanup(&path).await;
    }

    #[tokio::test]
    async fn missing_database_does_not_reset_established_queue() {
        let path = test_path();
        let db = Spool::open(&path, "test").await.unwrap();
        // Windows holds the handle until SQLx's worker fully shuts down.
        let store = Arc::into_inner(db.0).unwrap();
        store.db.into_inner().close().await.unwrap();
        drop(store._owner);
        fs::remove_file(&path).unwrap();
        assert!(Spool::open(&path, "test").await.is_err());
        assert!(!path.exists());
        cleanup(&path).await;
    }

    #[tokio::test]
    async fn recovery_boundary_does_not_wait_for_new_deliveries() {
        let path = test_path();
        let db = Spool::open(&path, "test").await.unwrap();
        let first = frame();
        db.stage("ad", "security", b"before", std::slice::from_ref(&first))
            .await
            .unwrap();
        let mark = db.watermark().await.unwrap();
        assert!(db.awaiting_receipts(mark).await.unwrap());
        db.confirm(first.delivery_id().unwrap()).await.unwrap();
        db.stage("ad", "security", b"after", &[frame()])
            .await
            .unwrap();
        assert!(!db.awaiting_receipts(mark).await.unwrap());
        drop(db);
        cleanup(&path).await;
    }

    #[tokio::test]
    async fn damaged_database_cannot_be_replaced_by_an_empty_queue() {
        let path = test_path();
        let damaged = b"not a SQLite database";
        fs::write(&path, damaged).unwrap();
        assert!(Spool::open(&path, "test").await.is_err());
        assert_eq!(fs::read(&path).unwrap(), damaged);
        cleanup(&path).await;
    }
}

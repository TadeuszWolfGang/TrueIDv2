//! Simple periodic task scheduler for background jobs.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tracing::info;

type ScheduledFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type ScheduledFactory = Box<dyn Fn() -> ScheduledFuture + Send + Sync>;

/// One scheduled task definition.
pub struct ScheduledTask {
    pub name: &'static str,
    pub interval: Duration,
    pub task: ScheduledFactory,
}

/// One serial worker per registered job, independent of other job durations.
pub struct Scheduler {
    tasks: Vec<ScheduledTask>,
}

impl Scheduler {
    /// Creates empty scheduler.
    ///
    /// Parameters: none.
    /// Returns: empty scheduler instance.
    pub fn new() -> Self {
        Self { tasks: Vec::new() }
    }

    /// Registers a new task.
    ///
    /// Parameters: `name` - task name, `interval` - run interval, `task` - async task factory.
    /// Returns: none.
    pub fn add<F>(&mut self, name: &'static str, interval: Duration, task: F)
    where
        F: Fn() -> ScheduledFuture + Send + Sync + 'static,
    {
        self.tasks.push(ScheduledTask {
            name,
            interval,
            task: Box::new(task),
        });
    }

    /// Runs scheduler loop forever.
    ///
    /// Parameters: none.
    /// Returns: never returns under normal operation.
    pub async fn run(self) {
        let mut jobs = tokio::task::JoinSet::new();
        for task in self.tasks {
            jobs.spawn(async move {
                loop {
                    tokio::time::sleep(task.interval).await;
                    info!(task = task.name, "Scheduler: running task");
                    // Waiting until completion also prevents catch-up bursts.
                    let mut run = tokio::task::JoinSet::new();
                    run.spawn((task.task)());
                    if let Some(Err(error)) = run.join_next().await {
                        tracing::error!(task = task.name, %error, "Scheduled job failed");
                    }
                }
            });
        }
        while let Some(result) = jobs.join_next().await {
            if let Err(error) = result {
                tracing::error!(%error, "Scheduled worker stopped");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::RetentionExecutor;
    use std::{sync::Arc, time::Instant};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn maintenance_does_not_suspend_heartbeats() {
        let path = std::env::temp_dir().join(format!(
            "retention-{}-{}.db",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        let db = trueid_common::db::init_db(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        let pool = db.pool();
        for enabled in [false, true] {
            sqlx::query("DELETE FROM events")
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(
                "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<12001)
                INSERT INTO events (ip,user,source,timestamp,raw_data)
                SELECT '192.0.2.1','expired','Manual','2001-01-01T00:00:00Z','' FROM seq",
            )
            .execute(pool)
            .await
            .unwrap();
            let executor = Arc::new(RetentionExecutor::new(pool.clone(), true));
            let (beat, mut rx) = mpsc::unbounded_channel();
            let (done, mut completed) = mpsc::unbounded_channel();
            let mut scheduler = Scheduler::new();
            if enabled {
                let worker = executor.clone();
                scheduler.add("maintenance", Duration::from_millis(30), move || {
                    let worker = worker.clone();
                    let done = done.clone();
                    Box::pin(async move {
                        let started = Instant::now();
                        let result = worker.run_all().await.unwrap();
                        let _ = done.send((started.elapsed(), result));
                        std::future::pending::<()>().await;
                    })
                });
            }
            scheduler.add("heartbeat", Duration::from_millis(10), move || {
                let _ = beat.send(Instant::now());
                Box::pin(async {})
            });
            let runner = tokio::spawn(scheduler.run());
            let mut writes = Vec::new();
            let mut errors = 0;
            let mut busy_samples = 0;
            for step in 0..100 {
                let now = Instant::now();
                if sqlx::query("INSERT INTO events(ip,user,source,timestamp,raw_data) VALUES ('192.0.2.1','current','Manual',datetime('now'),'')")
                    .execute(pool).await.is_err() { errors+=1; }
                writes.push(now.elapsed().as_micros());
                tokio::time::sleep(Duration::from_millis(3)).await;
                if enabled && step > 0 && RetentionExecutor::busy() {
                    busy_samples += 1;
                }
            }
            if enabled {
                let (duration, results) =
                    tokio::time::timeout(Duration::from_secs(8), completed.recv())
                        .await
                        .unwrap()
                        .unwrap();
                assert!(results.iter().all(|r| r.status != "error"), "{results:?}");
                assert_eq!(
                    results
                        .iter()
                        .find(|r| r.table_name == "events")
                        .unwrap()
                        .deleted,
                    12001
                );
                println!(
                    "maintenance_ms={} busy_samples={busy_samples}",
                    duration.as_millis()
                );
            }
            runner.abort();
            let _ = runner.await;
            let mut beats = Vec::new();
            while let Ok(instant) = rx.try_recv() {
                beats.push(instant);
            }
            let gaps = beats
                .windows(2)
                .map(|p| p[1].duration_since(p[0]).as_micros());
            writes.sort_unstable();
            println!("maintenance={enabled} beats={} max_gap_us={} write_p95_us={} write_max_us={} errors={errors}",
                beats.len(),gaps.max().unwrap(),writes[94],writes[99]);
            assert_eq!(errors, 0);
            assert!(beats.len() > 10);
        }
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }
}

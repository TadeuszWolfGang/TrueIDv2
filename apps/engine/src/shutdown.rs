//! One admission stop and one deadline for all listeners, clients and workers.
use anyhow::{Context, Result};
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};
use trueid_common::{db::Db, intake::Intake};

pub struct Signals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    pub fn install() -> Result<Self> {
        #[cfg(unix)]
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            #[cfg(unix)]
            terminate: signal(SignalKind::terminate())?,
            #[cfg(unix)]
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    #[cfg(unix)]
    pub async fn wait(mut self) -> Result<&'static str> {
        tokio::select! {
            _=self.terminate.recv()=>Ok("SIGTERM"),
            _=self.interrupt.recv()=>Ok("SIGINT"),
        }
    }

    #[cfg(not(unix))]
    pub async fn wait(self) -> Result<&'static str> {
        tokio::signal::ctrl_c().await?;
        Ok("SIGINT")
    }
}

pub fn drain_timeout() -> Result<Duration> {
    let ms = std::env::var("ENGINE_DRAIN_TIMEOUT_MS")
        .unwrap_or_else(|_| "30000".into())
        .parse::<u64>()
        .context("Expected integer ENGINE_DRAIN_TIMEOUT_MS")?;
    anyhow::ensure!(
        (1..=600_000).contains(&ms),
        "ENGINE_DRAIN_TIMEOUT_MS outside 1..600000"
    );
    Ok(Duration::from_millis(ms))
}

pub async fn drain(
    signal: &str,
    budget: Duration,
    intake: &Intake,
    mut producers: JoinSet<()>,
    mut workers: JoinSet<Result<()>>,
    db: &Db,
) -> Result<()> {
    let start = Instant::now();
    let before = intake.counts();
    intake.stop();
    tracing::info!(
        signal,
        budget_ms = budget.as_millis() as u64,
        pending = before.remaining(),
        "Stopping engine input"
    );
    let mut errors = 0u64;
    let done = timeout_at(start + budget, async {
        // The worker is already draining in parallel. The last producer to
        // finish releases the last sender, so recv() can see the final EOF.
        while let Some(joined) = producers.join_next().await {
            if let Err(error) = joined {
                tracing::error!(%error,"Listener stopped unexpectedly");
                errors += 1;
            }
        }
        while let Some(joined) = workers.join_next().await {
            if let Err(error) = joined
                .context("Worker stopped unexpectedly")
                .and_then(|r| r)
            {
                tracing::error!(%error,"Engine worker failed");
                errors += 1;
            }
        }
        db.close().await;
    })
    .await;
    let timed_out = done.is_err();
    if timed_out {
        // Neither the join handles nor the database close get a fresh budget.
        // Interrupt admission waits and an outstanding transaction together.
        producers.abort_all();
        workers.abort_all();
        tokio::join!(producers.shutdown(), workers.shutdown());
    }
    let counts = intake.counts();
    let remaining = counts.remaining();
    let ok = !timed_out
        && errors == 0
        && remaining == 0
        && counts.failed == before.failed
        && counts.heartbeat_failed == before.heartbeat_failed;
    // A commit still in flight at cancellation cannot be certified either way.
    // Report it separately from frames known never to have reached SQLite.
    let summary = serde_json::json!({
        "signal":signal, "timed_out":timed_out, "elapsed_ms":start.elapsed().as_millis(),
        "task_errors":errors, "received":counts.received, "waiting":counts.waiting,
        "queued":counts.queued, "in_flight":counts.in_flight,"committed":counts.committed,
        "failed":counts.failed,"heartbeat_pending":counts.heartbeat_pending,
        "heartbeat_saved":counts.heartbeat_saved,"heartbeat_failed":counts.heartbeat_failed,
        "remaining":remaining
    });
    if !ok {
        tracing::error!(%summary,"Engine drain incomplete");
        anyhow::bail!("Incomplete engine shutdown");
    }
    tracing::info!(%summary,"Shutdown complete");
    Ok(())
}

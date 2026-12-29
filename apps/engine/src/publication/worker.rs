//! A lease is a short SQLite update. Never hold the write lock across IO.
use super::{alerts, siem, webhook_hash, Notice};
use crate::notifications::{AlertPayload, NotificationDispatcher};
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use sqlx::Row;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout, Duration};
use tracing::warn;
use trueid_common::{db::Db, live_event::LiveEvent};

pub(super) struct Job {
    pub id: String,
    pub attempt: i64,
    pub destination: String,
    target: i64,
    target_hash: String,
    history: Option<i64>,
    event: Option<i64>,
    created: DateTime<Utc>,
    payload: String,
}

pub(super) enum Outcome {
    Sent(Option<String>),
    Cancelled,
    Retry,
}

#[derive(Clone, Copy)]
pub enum Queue {
    Live,
    Notifications,
    Siem,
}

pub struct Worker {
    db: Arc<Db>,
    live: broadcast::Sender<LiveEvent>,
    dispatcher: NotificationDispatcher,
    client: reqwest::Client,
    forwarder: siem::Forwarder,
}

impl Worker {
    pub fn new(db: Arc<Db>, live: broadcast::Sender<LiveEvent>) -> Result<Self> {
        Ok(Self {
            dispatcher: NotificationDispatcher::new(db.clone()),
            db,
            live,
            forwarder: siem::Forwarder::default(),
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
        })
    }

    /// The oldest unfinished job for each recipient owns its place in line.
    /// A retry on one target leaves other targets eligible.
    pub(super) async fn claim(&self, queue: Queue) -> Result<Option<Job>> {
        let row = sqlx::query(
            "UPDATE publication_outbox SET attempts=attempts+1,ready_at=unixepoch()+30
             WHERE seq=(
                SELECT q.seq FROM publication_outbox q
                WHERE q.ready_at<=unixepoch() AND (CASE q.destination WHEN 'sse' THEN 0 WHEN 'siem' THEN 2 ELSE 1 END)=?1
                  AND NOT EXISTS (SELECT 1 FROM publication_outbox earlier
                        WHERE earlier.destination=q.destination AND earlier.target_id=q.target_id
                          AND earlier.seq<q.seq)
                ORDER BY q.ready_at,q.seq LIMIT 1
             ) RETURNING delivery_id,attempts,destination,target_id,target_hash,alert_history_id,event_id,created_at,payload")
            .bind(queue as i32).fetch_optional(self.db.pool()).await?;
        row.map(|row| {
            Ok(Job {
                id: row.try_get("delivery_id")?,
                attempt: row.try_get("attempts")?,
                destination: row.try_get("destination")?,
                target: row.try_get("target_id")?,
                target_hash: row.try_get("target_hash")?,
                history: row.try_get("alert_history_id")?,
                event: row.try_get("event_id")?,
                created: row.try_get("created_at")?,
                payload: row.try_get("payload")?,
            })
        })
        .transpose()
    }

    async fn deliver(&self, job: &Job) -> Result<Outcome> {
        let notice: Notice = serde_json::from_str(&job.payload)?;
        match job.destination.as_str() {
            "sse" => {
                // Live broadcast only. No subscribers is a successful local attempt.
                let _ = self
                    .live
                    .send(notice.live(job.id.clone(), job.event, job.created));
            }
            "siem" => {
                let targets =
                    siem::targets(&mut *self.db.pool().acquire().await?, Some(job.target)).await?;
                let event = notice.siem(job.created);
                let Some(target) = targets.first().filter(|t| {
                    t.route_hash() == job.target_hash && siem::should_forward(&event, t)
                }) else {
                    return Ok(Outcome::Cancelled);
                };
                self.forwarder.send(target, &event, &job.id).await?;
            }
            "webhook" => {
                let Notice::Alert(mut f) = notice else {
                    bail!("unexpected webhook payload")
                };
                let config: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT action_webhook_url,action_webhook_headers FROM alert_rules
                     WHERE id=? AND enabled=1 AND action_webhook_url IS NOT NULL",
                )
                .bind(f.rule_id)
                .fetch_optional(self.db.pool())
                .await?;
                let Some((url, headers)) = config else {
                    return Ok(Outcome::Cancelled);
                };
                if webhook_hash(&url, headers.as_deref()) != job.target_hash {
                    return Ok(Outcome::Cancelled);
                }
                f.webhook_headers = headers;
                let (status, response) =
                    alerts::send_webhook(&self.client, &url, &f, &job.id, job.created).await;
                return Ok(if status == "sent" {
                    Outcome::Sent(response)
                } else {
                    Outcome::Retry
                });
            }
            "channel" => {
                let Notice::Alert(f) = notice else {
                    bail!("unexpected channel payload")
                };
                let payload = AlertPayload {
                    delivery_id: Some(job.id.clone()),
                    rule_name: f.rule_name,
                    rule_type: f.rule_type,
                    severity: f.severity,
                    ip: f.ip,
                    user: f.user_name,
                    details: f.details,
                    timestamp: job.created,
                };
                if !self
                    .dispatcher
                    .send_queued(f.rule_id, job.target, &job.target_hash, &payload)
                    .await?
                {
                    return Ok(Outcome::Cancelled);
                }
            }
            _ => bail!("unknown publication destination"),
        }
        Ok(Outcome::Sent(None))
    }

    /// Fence expired attempts. A successful send and a crash before this commit
    /// intentionally cause a retry with the exact same externally visible ID.
    pub(super) async fn finish(&self, job: &Job, outcome: Outcome) -> Result<()> {
        let mut tx = self.db.pool().begin_with("BEGIN IMMEDIATE").await?;
        let (status, error, response) = match outcome {
            Outcome::Sent(body) => ("sent", None, body),
            Outcome::Cancelled => ("skipped", None, None),
            Outcome::Retry => ("failed", Some("Delivery failed, retry scheduled"), None),
        };
        let updated = if status == "failed" {
            let delay = (1_i64 << job.attempt.min(9)).min(300);
            sqlx::query(
                "UPDATE publication_outbox SET ready_at=unixepoch()+?,last_error=?
                WHERE delivery_id=? AND attempts=?",
            )
            .bind(delay)
            .bind(error)
            .bind(&job.id)
            .bind(job.attempt)
            .execute(&mut *tx)
            .await?
        } else {
            sqlx::query("DELETE FROM publication_outbox WHERE delivery_id=? AND attempts=?")
                .bind(&job.id)
                .bind(job.attempt)
                .execute(&mut *tx)
                .await?
        };
        if updated.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(());
        }
        match job.destination.as_str() {
            "webhook" => {
                sqlx::query(
                    "UPDATE alert_history SET webhook_status=?,webhook_response=? WHERE id=?",
                )
                .bind(status)
                .bind(response.as_deref().or(error))
                .bind(job.history)
                .execute(&mut *tx)
                .await?;
            }
            "channel" => {
                sqlx::query("INSERT INTO notification_deliveries(channel_id,alert_history_id,status,error_message,delivery_id)
                    SELECT id,(SELECT id FROM alert_history WHERE id=?),?,?,? FROM notification_channels WHERE id=?
                    ON CONFLICT(delivery_id) DO UPDATE SET status=excluded.status,error_message=excluded.error_message,
                    delivered_at=strftime('%Y-%m-%dT%H:%M:%SZ','now')")
                    .bind(job.history).bind(status).bind(error).bind(&job.id).bind(job.target)
                    .execute(&mut *tx).await?;
            }
            "siem" => {
                sqlx::query("UPDATE siem_targets SET last_error=?,events_forwarded=events_forwarded+?2,
                    events_rejected=events_rejected+?4, failed_attempts=failed_attempts+?5,
                    last_forward_at=CASE WHEN ?2 THEN datetime('now') ELSE last_forward_at END WHERE id=?3")
                    .bind(error).bind(status=="sent").bind(job.target).bind(status=="skipped").bind(status=="failed").execute(&mut *tx).await?;
            }
            _ => {}
        }
        tx.commit().await?;
        if status == "failed" {
            warn!(delivery_id=%job.id,destination=%job.destination,attempt=job.attempt,"Publication will retry");
        }
        Ok(())
    }

    pub(super) async fn step(&self, queue: Queue) -> Result<bool> {
        let Some(job) = self.claim(queue).await? else {
            return Ok(false);
        };
        self.process(job).await?;
        Ok(true)
    }

    async fn process(&self, job: Job) -> Result<()> {
        // Do not persist transport errors that may contain URLs or secrets.
        let budget = if job.destination == "siem" { 3 } else { 15 };
        let result = timeout(Duration::from_secs(budget), self.deliver(&job)).await;
        let outcome = match result {
            Ok(Ok(outcome)) => outcome,
            _ => Outcome::Retry,
        };
        self.finish(&job, outcome).await
    }

    async fn run_siem(self) {
        let worker = Arc::new(self);
        let mut running = tokio::task::JoinSet::new();
        // The SQLite lease excludes every later row of the same target.
        // Keep only in-flight payloads in memory, even during a long outage.
        loop {
            let stopping = crate::SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst);
            if !stopping && running.len() < 32 {
                match worker.claim(Queue::Siem).await {
                    Ok(Some(job)) => {
                        let worker = worker.clone();
                        running.spawn(async move { worker.process(job).await });
                        continue;
                    }
                    Ok(None) => {}
                    Err(error) => warn!(%error,"SIEM queue unavailable"),
                }
            }
            if stopping && running.is_empty() {
                break;
            }
            tokio::select! {
                result=running.join_next(), if !running.is_empty() => {
                    if !matches!(result, Some(Ok(Ok(())))) { warn!("SIEM delivery interrupted, lease will expire"); }
                }
                _=sleep(Duration::from_millis(100)) => {}
            }
        }
    }

    pub async fn run(self, queue: Queue) {
        if matches!(queue, Queue::Siem) {
            return self.run_siem().await;
        }
        while !crate::SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst) {
            match self.step(queue).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => warn!(%error,"Publication queue unavailable"),
            }
            sleep(Duration::from_millis(200)).await;
        }
    }
}

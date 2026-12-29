//! Transactional publication for live inputs. Imports intentionally use
//! the history/mapping writer directly and never enter this path.
use crate::alerts::{self, AlertFiring, SourceDownRuleState};
use crate::conflicts::{ConflictRecord, PriorState};
use crate::siem_forwarder::{self as siem, SiemEvent, SiemTarget};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;
use std::collections::HashMap;
use trueid_common::db::{Db, MappingDecision, MappingWinner};
use trueid_common::db_auth::sha256_hex;
use trueid_common::intake::CommitReceipt;
use trueid_common::live_event::LiveEvent;
use trueid_common::model::{AdapterStatus, IdentityEvent};

mod worker;
pub use worker::{Queue, Worker};

#[derive(Serialize, Deserialize)]
enum Notice {
    Mapping { ip: String, winner: MappingWinner },
    Conflict(ConflictRecord),
    Alert(AlertFiring),
}

impl Notice {
    fn live(&self, delivery_id: String, event_id: Option<i64>, now: DateTime<Utc>) -> LiveEvent {
        match self {
            Self::Mapping { ip, winner: w } => LiveEvent::MappingUpdate {
                delivery_id,
                event_id,
                ip: ip.clone(),
                user: w.user.clone(),
                mac: w.mac.clone(),
                source: crate::adapter_name(w.source).to_owned(),
                timestamp: w.last_seen,
            },
            Self::Conflict(c) => LiveEvent::ConflictDetected {
                delivery_id,
                event_id,
                id: c.id,
                conflict_type: c.conflict_type.clone(),
                severity: c.severity.clone(),
                ip: c.ip.clone(),
                user_old: c.user_old.clone(),
                user_new: c.user_new.clone(),
                detected_at: c.detected_at,
            },
            Self::Alert(f) => LiveEvent::AlertFired {
                delivery_id,
                event_id,
                rule_name: f.rule_name.clone(),
                rule_type: f.rule_type.clone(),
                severity: f.severity.clone(),
                ip: f.ip.clone(),
                user: f.user_name.clone(),
                fired_at: now,
            },
        }
    }

    fn siem(&self, now: DateTime<Utc>) -> SiemEvent {
        match self {
            Self::Mapping { ip, winner: w } => SiemEvent::Mapping {
                ip: ip.clone(),
                user: w.user.clone(),
                mac: w.mac.clone(),
                source: crate::adapter_name(w.source).into(),
                vendor: w.vendor.clone(),
                device_type: None,
                confidence: w.confidence_score,
                timestamp: w.last_seen,
            },
            Self::Conflict(c) => SiemEvent::Conflict {
                ip: c.ip.clone(),
                user_old: c.user_old.clone(),
                user_new: c.user_new.clone(),
                conflict_type: c.conflict_type.clone(),
                severity: c.severity.clone(),
                timestamp: c.detected_at,
            },
            Self::Alert(f) => SiemEvent::Alert {
                rule_name: f.rule_name.clone(),
                severity: f.severity.clone(),
                ip: f.ip.clone(),
                user: f.user_name.clone(),
                message: f.details.clone(),
                timestamp: now,
            },
        }
    }
}

fn webhook_hash(url: &str, headers: Option<&str>) -> String {
    sha256_hex(&format!("{url}\0{}", headers.unwrap_or_default()))
}

struct Batch {
    event_id: Option<i64>,
    now: DateTime<Utc>,
    targets: Vec<SiemTarget>,
}

impl Batch {
    async fn stage(&self, conn: &mut SqliteConnection, notice: Notice) -> Result<()> {
        let mut recipients = vec![("sse", 0, String::new())];
        let mut history_id = None;
        if let Notice::Alert(f) = &notice {
            let decision = alerts::record(conn, f, self.event_id, self.now).await?;
            if !decision.publish {
                return Ok(());
            }
            history_id = decision.history_id;
            if let Some(url) = f.webhook_url.as_deref().filter(|url| !url.is_empty()) {
                recipients.push((
                    "webhook",
                    f.rule_id,
                    webhook_hash(url, f.webhook_headers.as_deref()),
                ));
            }
            let channels: Vec<(i64, String)> = sqlx::query_as(
                "SELECT nc.id,nc.config_enc FROM notification_channels nc
                 JOIN alert_rule_channels a ON a.channel_id=nc.id WHERE a.rule_id=? AND nc.enabled=1")
                .bind(f.rule_id).fetch_all(&mut *conn).await?;
            for (id, encrypted) in channels {
                recipients.push(("channel", id, sha256_hex(&encrypted)));
            }
        }
        if !self.targets.is_empty() {
            let event = notice.siem(self.now);
            for target in &self.targets {
                if siem::should_forward(&event, target) {
                    recipients.push(("siem", target.id, target.route_hash()));
                }
            }
        }
        let payload = serde_json::to_string(&notice)?;
        for (destination, target, hash) in recipients {
            // Keep the oldest outstanding deliveries, including a leased head.
            // Account for overflow atomically without rolling back other recipients.
            if destination == "siem"
                && sqlx::query(
                    "UPDATE siem_targets SET events_rejected=events_rejected+1
                 WHERE id=? AND events_pending>=queue_limit",
                )
                .bind(target)
                .execute(&mut *conn)
                .await?
                .rows_affected()
                    != 0
            {
                continue;
            }
            let result = sqlx::query(
                "INSERT INTO publication_outbox(event_id,alert_history_id,destination,target_id,target_hash,payload,created_at)
                 VALUES (?,?,?,?,?,?,?)")
                .bind(self.event_id).bind(history_id).bind(destination).bind(target).bind(hash)
                .bind(&payload).bind(self.now).execute(&mut *conn).await?;
            anyhow::ensure!(result.rows_affected() == 1, "publication intent missing");
        }
        Ok(())
    }
}

/// Both adapter input and the single-entry admin endpoint commit here.
/// Snapshot first, then compare the old owner to the actual winning session.
pub async fn ingest(
    db: &Db,
    event: &IdentityEvent,
    vendor: Option<&str>,
    explicit_score: Option<u8>,
) -> Result<MappingDecision> {
    ingest_observation(db, event, vendor, explicit_score, None, None).await
}

pub async fn ingest_observation(
    db: &Db,
    event: &IdentityEvent,
    vendor: Option<&str>,
    explicit_score: Option<u8>,
    windows: Option<&trueid_common::windows::Observation>,
    receipt: Option<CommitReceipt>,
) -> Result<MappingDecision> {
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await?;
    let decision = stage_observation(
        &mut tx,
        event,
        vendor,
        explicit_score,
        windows,
        receipt.as_ref().map(|r| r.id.as_str()),
    )
    .await?;
    tx.commit().await?;
    if let Some(receipt) = receipt {
        // A disconnected listener can retry with the same ID.
        let _ = receipt.committed.send(());
    }
    Ok(decision)
}

async fn stage_observation(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    event: &IdentityEvent,
    vendor: Option<&str>,
    explicit_score: Option<u8>,
    windows: Option<&trueid_common::windows::Observation>,
    delivery_id: Option<&str>,
) -> Result<MappingDecision> {
    // BEGIN IMMEDIATE serializes this lookup with the event and all its effects.
    if let Some(token) = delivery_id {
        anyhow::ensure!(
            windows.is_some(),
            "agent delivery requires a Windows observation"
        );
        let same_payload: Option<bool> =
            sqlx::query_scalar("SELECT raw_data = ? FROM events WHERE agent_delivery_id = ?")
                .bind(&event.raw_data)
                .bind(token)
                .fetch_optional(&mut **tx)
                .await?;
        if let Some(matches) = same_payload {
            anyhow::ensure!(matches, "agent delivery ID reused with different payload");
            // The caller must also skip enrichment and discovery on replay.
            return Ok(MappingDecision::HistoryOnly);
        }
    }
    let now = Utc::now();
    let rules = alerts::load_rules_in(tx).await?;
    let before = PriorState::read(
        tx,
        event,
        now,
        rules.iter().any(|r| r.rule_type == "new_subnet"),
    )
    .await?;
    let (id, decision) =
        Db::record_observation_in(tx, event, vendor, now, explicit_score, windows).await?;
    if let Some(token) = delivery_id {
        let attached = sqlx::query(
            "UPDATE events SET agent_delivery_id=? WHERE id=? AND agent_delivery_id IS NULL",
        )
        .bind(token)
        .bind(id)
        .execute(&mut **tx)
        .await?;
        anyhow::ensure!(
            attached.rows_affected() == 1,
            "missing event for agent delivery"
        );
    }
    if decision != MappingDecision::HistoryOnly {
        let released =
            windows.is_some_and(|w| w.outcome() == trueid_common::windows::Outcome::Released);
        let conflicts = if released {
            Vec::new()
        } else {
            before.record(tx, event, Some(id), now).await?
        };
        let selected = match &decision {
            MappingDecision::Changed(w) => Some(w.user.as_str()),
            _ => None,
        };
        let alerts = if released {
            Vec::new()
        } else {
            alerts::evaluate(event, &conflicts, &rules, &before, selected)
        };
        if !conflicts.is_empty() || !alerts.is_empty() || selected.is_some() {
            let batch = Batch {
                event_id: Some(id),
                now,
                targets: siem::targets(tx, None).await?,
            };
            for c in conflicts {
                batch.stage(tx, Notice::Conflict(c)).await?;
            }
            if let MappingDecision::Changed(winner) = &decision {
                batch
                    .stage(
                        tx,
                        Notice::Mapping {
                            ip: event.ip.to_string(),
                            winner: winner.clone(),
                        },
                    )
                    .await?;
            }
            for firing in alerts {
                batch.stage(tx, Notice::Alert(firing)).await?;
            }
        }
    }
    Ok(decision)
}

/// Advance source-down edge state only after the cooldown and its intents commit.
pub async fn check_sources(
    db: &Db,
    adapters: &[AdapterStatus],
    state: &mut HashMap<i64, SourceDownRuleState>,
    now: DateTime<Utc>,
) -> Result<()> {
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await?;
    let mut next = state.clone();
    let rules = alerts::load_rules_in(&mut tx).await?;
    let alerts = alerts::evaluate_source_down_rules(adapters, &rules, &mut next, now);
    if !alerts.is_empty() {
        let batch = Batch {
            event_id: None,
            now,
            targets: siem::targets(&mut tx, None).await?,
        };
        for firing in alerts {
            batch.stage(&mut tx, Notice::Alert(firing)).await?;
        }
    }
    sqlx::query("DELETE FROM alert_cooldowns WHERE last_ms <= ?")
        .bind(now.timestamp_millis() - 86_400_000)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    *state = next;
    Ok(())
}

#[cfg(test)]
mod tests;

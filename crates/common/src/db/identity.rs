//! Append observations and project one active owner per IP in the same transaction.
use super::{source_from_str, source_to_str, Db, SourcePolicy};
use crate::model::{IdentityEvent, SourceType};
use crate::windows::{normalize_mac, Kind, Observation, Outcome};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use sqlx::{Row, SqliteConnection};
use std::cmp::Reverse;

/// Snapshot from the deciding transaction, safe to publish after commit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MappingWinner {
    pub user: String,
    pub source: SourceType,
    pub last_seen: DateTime<Utc>,
    pub confidence_score: u8,
    pub mac: Option<String>,
    pub vendor: Option<String>,
}

/// Every successful outcome includes a new audit event.
#[derive(Debug, PartialEq, Eq)]
pub enum MappingDecision {
    HistoryOnly,
    Unchanged,
    Changed(MappingWinner),
}

pub async fn session_cutoff(conn: &mut SqliteConnection, now: DateTime<Utc>) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?, printf('-%d minutes',
                COALESCE((SELECT CAST(value AS INTEGER) FROM config
                          WHERE key = 'stale_ttl_minutes' AND CAST(value AS INTEGER) > 0), 5)))",
    )
    .bind(now)
    .fetch_one(conn)
    .await?)
}

impl Db {
    /// Record a live observation using the configured session TTL.
    pub async fn upsert_mapping(
        &self,
        event: IdentityEvent,
        vendor: Option<&str>,
    ) -> Result<MappingDecision> {
        self.upsert_mapping_at(event, vendor, Utc::now()).await
    }

    /// Use one reference time for all observations in a batch.
    pub async fn upsert_mapping_at(
        &self,
        event: IdentityEvent,
        vendor: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<MappingDecision> {
        let confidence = event.confidence_score;
        self.record_mapping(event, vendor, now, Some(confidence))
            .await
    }

    /// Adapters and imports have no explicit score. Resolve the default and
    /// the ranking together, even if an administrator is editing the policy.
    pub async fn upsert_with_defaults_at(
        &self,
        event: IdentityEvent,
        vendor: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<MappingDecision> {
        self.record_mapping(event, vendor, now, None).await
    }

    async fn record_mapping(
        &self,
        event: IdentityEvent,
        vendor: Option<&str>,
        now: DateTime<Utc>,
        explicit_confidence: Option<u8>,
    ) -> Result<MappingDecision> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (_, decision) =
            Self::record_mapping_in(&mut tx, &event, vendor, now, explicit_confidence).await?;
        tx.commit().await?;
        Ok(decision)
    }

    /// The caller owns the write transaction, including any associated
    /// conflicts and publication records. No delivery may occur before commit.
    pub async fn record_mapping_in(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        event: &IdentityEvent,
        vendor: Option<&str>,
        now: DateTime<Utc>,
        explicit_confidence: Option<u8>,
    ) -> Result<(i64, MappingDecision)> {
        Self::record_observation_in(tx, event, vendor, now, explicit_confidence, None).await
    }

    pub async fn record_observation_in(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        event: &IdentityEvent,
        vendor: Option<&str>,
        now: DateTime<Utc>,
        explicit_confidence: Option<u8>,
        windows: Option<&Observation>,
    ) -> Result<(i64, MappingDecision)> {
        let ip = event.ip.to_string();
        let source = source_to_str(event.source);
        let (id, seen): (i64, Option<String>) = sqlx::query_as(
            "INSERT INTO events (ip, user, source, timestamp, raw_data, windows_event_id, windows_record_id,
             agent, event_kind, outcome, source_time, received_at, source_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id, timestamp_utc",
        )
        .bind(&ip)
        .bind(&event.user)
        .bind(source)
        .bind(event.timestamp)
        .bind(&event.raw_data)
        .bind(windows.and_then(|w|w.event_id).map(i64::from))
        .bind(windows.and_then(|w|w.record_id).map(|id|id.to_string()))
        .bind(windows.map(|w|&w.agent))
        .bind(windows.map(|w|match w.kind {Kind::Ad=>"ad",Kind::Dhcp=>"dhcp"}))
        .bind(windows.map(|w|w.outcome().label()))
        .bind(windows.and_then(|w|w.source_time))
        .bind(now)
        .bind(windows.and_then(|w|w.status.as_deref()))
        .fetch_one(&mut **tx)
        .await?;

        // Match the UTC millisecond keys in migration 0032 and the expiry worker.
        let cutoff = session_cutoff(tx, now).await?;
        // A future clock value must not pin the address beyond its actual lease.
        if event.timestamp > now || seen.as_ref().is_none_or(|key| key <= &cutoff) {
            return Ok((id, MappingDecision::HistoryOnly));
        }

        if let Some(w) = windows {
            match w.outcome() {
                Outcome::Denied | Outcome::Unknown => {
                    return Ok((id, MappingDecision::HistoryOnly))
                }
                Outcome::Released => {
                    let decision = release_lease(tx, event, &ip, &cutoff).await?;
                    return Ok((id, decision));
                }
                Outcome::Success => {}
            }
        }

        // Imports and UDP leases have no Windows envelope, but must respect
        // the same release as a replay from the agent. An empty release
        // hostname covers every host using this IP and MAC (migration 0042).
        if let Some(mac) = event
            .mac
            .as_deref()
            .filter(|_| event.source == SourceType::DhcpLease)
            .and_then(lease_mac)
        {
            let released: Option<DateTime<Utc>> = sqlx::query_scalar(
                "SELECT max(released_at) FROM dhcp_releases
                 WHERE ip=? AND mac=? AND hostname IN ('', ?)",
            )
            .bind(&ip)
            .bind(mac)
            .bind(&event.user)
            .fetch_one(&mut **tx)
            .await?;
            if released.is_some_and(|at| at >= event.timestamp) {
                return Ok((id, MappingDecision::HistoryOnly));
            }
        }
        let previous = sqlx::query(
            "SELECT session_start, last_seen, confidence, mac, vendor, metadata_at,
                    (is_active = 1 AND last_seen_utc > ?) AS still_live
             FROM ip_sessions WHERE ip = ? AND user = ? AND source = ? AND last_seen_utc <> ''",
        )
        .bind(&cutoff)
        .bind(&ip)
        .bind(&event.user)
        .bind(source)
        .fetch_optional(&mut **tx)
        .await?;

        let policy = SourcePolicy::load(tx).await?;
        let score =
            explicit_confidence.unwrap_or_else(|| policy.rule(event.source).default_confidence);
        let mut start = event.timestamp;
        let mut last = (event.timestamp, i64::from(score));
        let mut hardware = (event.mac.is_some() || vendor.is_some()).then_some((
            event.timestamp,
            event.mac.clone(),
            vendor.map(str::to_owned),
        ));
        if let Some(row) = previous {
            let prior: DateTime<Utc> = row.try_get("last_seen")?;
            if row.try_get::<bool, _>("still_live")? {
                // Three independent orderings keep partial observations commutative.
                start = start.min(row.try_get("session_start")?).min(prior);
                let confidence: Option<i64> = row.try_get("confidence")?;
                // Replaying the same observation after a default change must
                // preserve the score originally assigned to this session.
                if prior == event.timestamp && explicit_confidence.is_none() && confidence.is_some()
                {
                    last.1 = confidence.unwrap_or_default();
                } else {
                    last = last.max((prior, confidence.unwrap_or(0)));
                }
                let mac: Option<String> = row.try_get("mac")?;
                let vendor: Option<String> = row.try_get("vendor")?;
                if mac.is_some() || vendor.is_some() {
                    let at: Option<DateTime<Utc>> = row.try_get("metadata_at")?;
                    hardware = hardware.max(Some((at.unwrap_or(prior), mac, vendor)));
                }
            } else if event.timestamp <= prior {
                // Replaying a closed session must not reopen it after a TTL increase.
                return Ok((id, MappingDecision::HistoryOnly));
            }
        }
        // Do not wait for the next scheduled cycle before reusing an address.
        sqlx::query(
            "UPDATE ip_sessions SET is_active = 0
             WHERE ip = ? AND is_active = 1 AND last_seen_utc <= ?",
        )
        .bind(&ip)
        .bind(cutoff)
        .execute(&mut **tx)
        .await?;

        let (metadata_at, mac, vendor) = match hardware {
            Some((time, mac, vendor)) => (Some(time), mac, vendor),
            None => (None, None, None),
        };
        sqlx::query(
            "INSERT INTO ip_sessions
             (ip, user, source, session_start, last_seen, confidence, mac, vendor, metadata_at, is_active)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
             ON CONFLICT(ip, user, source) DO UPDATE SET
                 session_start = excluded.session_start, last_seen = excluded.last_seen,
                 confidence = excluded.confidence, mac = excluded.mac, vendor = excluded.vendor,
                 metadata_at = excluded.metadata_at, is_active = 1",
        )
        .bind(&ip)
        .bind(&event.user)
        .bind(source)
        .bind(start)
        .bind(last.0)
        .bind(last.1)
        .bind(mac)
        .bind(vendor)
        .bind(metadata_at)
        .execute(&mut **tx)
        .await?;

        let decision = project_winner(tx, &ip, &policy).await?;
        Ok((id, decision))
    }
}

/// Match compact UDP and dotted, colon or hyphen-delimited import values
/// against the Windows release key without rewriting the original metadata.
fn lease_mac(raw: &str) -> Option<String> {
    normalize_mac(&raw.trim().replace('.', ""))
}

/// A delayed release must not close a newer lease or an independent source.
async fn release_lease(
    conn: &mut SqliteConnection,
    event: &IdentityEvent,
    ip: &str,
    cutoff: &str,
) -> Result<MappingDecision> {
    let mac = event
        .mac
        .as_deref()
        .and_then(lease_mac)
        .context("missing DHCP lease identity")?;
    let at = event
        .timestamp
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    sqlx::query(
        "INSERT INTO dhcp_releases(ip,mac,hostname,released_at) VALUES (?,?,?,?)
         ON CONFLICT(ip,mac,hostname) DO UPDATE SET released_at=max(released_at,excluded.released_at)",
    )
    .bind(ip)
    .bind(&mac)
    .bind(&event.user)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    let candidates: Vec<(String, DateTime<Utc>, String)> = sqlx::query_as(
        "SELECT user,last_seen,mac FROM ip_sessions WHERE ip=? AND source='DhcpLease'
           AND is_active=1 AND mac IS NOT NULL",
    )
    .bind(ip)
    .fetch_all(&mut *conn)
    .await?;
    let mut changed = false;
    for (user, seen, hardware) in candidates {
        if seen <= event.timestamp
            && (event.user.is_empty() || user.eq_ignore_ascii_case(&event.user))
            && lease_mac(&hardware).as_ref() == Some(&mac)
        {
            sqlx::query(
                "UPDATE ip_sessions SET is_active=0 WHERE ip=? AND source='DhcpLease' AND user=?",
            )
            .bind(ip)
            .bind(user)
            .execute(&mut *conn)
            .await?;
            changed = true;
        }
    }
    if !changed {
        return Ok(MappingDecision::HistoryOnly);
    }
    sqlx::query(
        "UPDATE ip_sessions SET is_active=0 WHERE ip=? AND is_active=1 AND last_seen_utc<=?",
    )
    .bind(ip)
    .bind(cutoff)
    .execute(&mut *conn)
    .await?;
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ip_sessions WHERE ip=? AND is_active=1)")
            .bind(ip)
            .fetch_one(&mut *conn)
            .await?;
    if active {
        let policy = SourcePolicy::load(conn).await?;
        project_winner(conn, ip, &policy).await
    } else {
        sqlx::query("UPDATE mappings SET is_active=0,multi_user=0 WHERE ip=?")
            .bind(ip)
            .execute(conn)
            .await?;
        Ok(MappingDecision::Unchanged)
    }
}

/// Both ingestion and expiry use the same order. No row ID or arrival order
/// participates in the decision, including ties between AD and VPN sources.
pub(super) async fn project_winner(
    conn: &mut SqliteConnection,
    ip: &str,
    policy: &SourcePolicy,
) -> Result<MappingDecision> {
    let sessions = sqlx::query(
        "SELECT user, source, last_seen, mac, vendor, COALESCE(confidence, 0) AS confidence
         FROM ip_sessions WHERE ip = ? AND is_active = 1",
    )
    .bind(ip)
    .fetch_all(&mut *conn)
    .await?;
    let mut best = None;
    let first_user: &str = sessions
        .first()
        .context("No active session")?
        .try_get("user")?;
    let mut multi = false;
    for row in &sessions {
        let user: &str = row.try_get("user")?;
        let source: &str = row.try_get("source")?;
        let time: DateTime<Utc> = row.try_get("last_seen")?;
        let key = (
            policy.rule(source_from_str(source)).priority,
            time,
            Reverse(user),
            Reverse(source),
        );
        multi |= first_user != user;
        if best.as_ref().is_none_or(|(prior, _)| key > *prior) {
            best = Some((key, row));
        }
    }
    let ((_, last_seen, Reverse(user), Reverse(source)), row) =
        best.context("Active mapping lost all remaining sessions")?;
    let mac: Option<String> = row.try_get("mac")?;
    let vendor: Option<String> = row.try_get("vendor")?;
    let confidence: i64 = row.try_get("confidence")?;
    // The device type belongs to hardware, even if a different session
    // wins the IP. UDP stores compact lowercase MACs. Other sources may
    // use different separators. A missing MAC cannot inherit a device.
    let hardware_key = mac
        .as_deref()
        .and_then(lease_mac)
        .map(|value| value.replace(':', "").to_ascii_lowercase());
    let changed = sqlx::query(
        "INSERT INTO mappings (ip, user, source, last_seen, confidence, mac, vendor, multi_user, is_active, device_type)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1,
                 (SELECT device_type FROM dhcp_observations
                  WHERE ?9 IS NOT NULL AND mac IN (?6, ?9)
                  ORDER BY observed_at DESC, mac LIMIT 1))
         ON CONFLICT(ip) DO UPDATE SET
           user = excluded.user, source = excluded.source, last_seen = excluded.last_seen,
           confidence = excluded.confidence, mac = excluded.mac, vendor = excluded.vendor,
           device_type = CASE
             WHEN lower(replace(replace(replace(trim(mappings.mac),':',''),'-',''),'.','')) = ?9
             THEN coalesce(excluded.device_type, mappings.device_type)
             ELSE excluded.device_type END,
           multi_user = excluded.multi_user, is_active = 1
         WHERE (user, source, last_seen, confidence, mac, vendor, is_active) IS NOT
           (excluded.user, excluded.source, excluded.last_seen, excluded.confidence,
            excluded.mac, excluded.vendor, 1)",
    )
    .bind(ip)
    .bind(user)
    .bind(source)
    .bind(last_seen)
    .bind(confidence)
    .bind(&mac)
    .bind(&vendor)
    .bind(multi)
    .bind(hardware_key)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if changed == 0 {
        sqlx::query("UPDATE mappings SET multi_user = ?1 WHERE ip = ?2 AND multi_user <> ?1")
            .bind(multi)
            .bind(ip)
            .execute(conn)
            .await?;
        return Ok(MappingDecision::Unchanged);
    }
    Ok(MappingDecision::Changed(MappingWinner {
        user: user.to_owned(),
        source: source_from_str(source),
        last_seen,
        confidence_score: u8::try_from(confidence)?,
        mac,
        vendor,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    #[tokio::test]
    async fn migration_keeps_previously_unqualified_releases_as_wildcards() -> Result<()> {
        let mut conn = SqliteConnection::connect("sqlite::memory:").await?;
        for sql in [
            include_str!("../../migrations/0002_create_events.sql"),
            include_str!("../../migrations/0037_windows_observations.sql"),
            "INSERT INTO dhcp_releases (ip,mac,released_at)
             VALUES ('192.0.2.13','02:00:00:00:00:01','2026-01-01T10:00:00.000000000Z')",
            include_str!("../../migrations/0042_dhcp_release_hostnames.sql"),
        ] {
            sqlx::raw_sql(sql).execute(&mut conn).await?;
        }
        let row: (String, String) = sqlx::query_as(
            "SELECT hostname,released_at FROM dhcp_releases
             WHERE ip='192.0.2.13' AND mac='02:00:00:00:00:01'",
        )
        .fetch_one(&mut conn)
        .await?;
        assert_eq!(
            row,
            (String::new(), "2026-01-01T10:00:00.000000000Z".into())
        );
        Ok(())
    }
}

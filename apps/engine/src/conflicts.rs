//! Conflict detection for real-time identity ingestion.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqliteConnection};
use trueid_common::model::IdentityEvent;

/// Conflict row representation used by the engine logger and APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub id: i64,
    pub conflict_type: String,
    pub severity: String,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub user_old: Option<String>,
    pub user_new: Option<String>,
    pub source: String,
    pub details: Option<String>,
    pub detected_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<String>,
}

/// Insert payload for a conflict row.
#[derive(Debug, Clone)]
struct NewConflict {
    conflict_type: String,
    severity: String,
    ip: Option<String>,
    mac: Option<String>,
    user_old: Option<String>,
    user_new: Option<String>,
    source: String,
    details: Option<String>,
}

/// Facts read before the write, under the same SQLite writer lock.
pub struct PriorState {
    pub owner: Option<String>,
    mac: Option<String>,
    other_ips: Vec<String>,
    other_active_mac: bool,
    pub new_subnet: bool,
}

impl PriorState {
    pub async fn read(
        conn: &mut SqliteConnection,
        event: &IdentityEvent,
        now: DateTime<Utc>,
        check_subnet: bool,
    ) -> Result<Self> {
        let ip = event.ip.to_string();
        let cutoff = trueid_common::db::session_cutoff(conn, now).await?;
        let mapping: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT user,mac FROM mappings WHERE ip=? AND is_active=1 AND last_seen_utc > ?",
        )
        .bind(&ip)
        .bind(&cutoff)
        .fetch_optional(&mut *conn)
        .await?;
        let (owner, mac) = mapping
            .map(|(user, mac)| (Some(user), mac))
            .unwrap_or_default();
        // Duplicate MACs include inactive addresses. Only current addresses
        // count when deciding whether a MAC is new to the active inventory.
        let others: Vec<(String, bool)> = if let Some(address) = &event.mac {
            sqlx::query_as(
                "SELECT ip,(is_active=1 AND last_seen_utc > ?3) FROM mappings WHERE mac=?1 AND ip<>?2 ORDER BY ip",
            )
            .bind(address)
            .bind(ip)
            .bind(cutoff)
            .fetch_all(&mut *conn)
            .await?
        } else {
            Vec::new()
        };
        let new_subnet = if check_subnet {
            let prefix = match event.ip {
                std::net::IpAddr::V4(v4) => {
                    let [a, b, c, _] = v4.octets();
                    format!("{a}.{b}.{c}.%")
                }
                std::net::IpAddr::V6(v6) => {
                    let seg = v6.segments();
                    format!("{:x}:{:x}:{:x}:{:x}:%", seg[0], seg[1], seg[2], seg[3])
                }
            };
            !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM mappings WHERE ip LIKE ?)")
                .bind(prefix)
                .fetch_one(conn)
                .await?
        } else {
            false
        };
        Ok(Self {
            owner,
            mac,
            other_active_mac: others.iter().any(|(_, active)| *active),
            other_ips: others.into_iter().map(|(ip, _)| ip).collect(),
            new_subnet,
        })
    }

    pub fn new_mac(&self, event: &IdentityEvent) -> bool {
        event.mac.is_some() && self.mac != event.mac && !self.other_active_mac
    }

    pub async fn record(
        &self,
        conn: &mut SqliteConnection,
        event: &IdentityEvent,
        event_id: Option<i64>,
        now: DateTime<Utc>,
    ) -> Result<Vec<ConflictRecord>> {
        let ip = event.ip.to_string();
        let source = format!("{:?}", event.source);
        let mut candidates = Vec::new();
        if let Some(old) = self
            .owner
            .as_ref()
            .filter(|old| !old.is_empty() && **old != event.user)
        {
            candidates.push(NewConflict {
                conflict_type: "ip_user_change".into(),
                severity: "warning".into(),
                ip: Some(ip.clone()),
                mac: event.mac.clone().or_else(|| self.mac.clone()),
                user_old: Some(old.clone()),
                user_new: Some(event.user.clone()),
                source: source.clone(),
                details: Some(
                    json!({"ip":ip,"old_user":old,"new_user":event.user,"source":source})
                        .to_string(),
                ),
            });
        }
        if let Some(other) = self.other_ips.first() {
            for (kind, severity, details) in [
                (
                    "mac_ip_conflict",
                    "info",
                    json!({"old_ip":other,"new_ip":ip,"mac":event.mac,"source":source}),
                ),
                (
                    "duplicate_mac",
                    "critical",
                    json!({"other_ips":self.other_ips,"new_ip":ip,"mac":event.mac,"source":source}),
                ),
            ] {
                candidates.push(NewConflict {
                    conflict_type: kind.into(),
                    severity: severity.into(),
                    ip: Some(ip.clone()),
                    mac: event.mac.clone(),
                    user_old: None,
                    user_new: Some(event.user.clone()),
                    source: source.clone(),
                    details: Some(details.to_string()),
                });
            }
        }
        let mut detected = Vec::new();
        for candidate in candidates {
            if let Some(row) = insert_conflict_at(conn, candidate, now, event_id).await? {
                detected.push(row);
            }
        }
        Ok(detected)
    }
}

#[cfg(test)]
pub async fn detect_conflicts(
    pool: &sqlx::SqlitePool,
    event: &IdentityEvent,
) -> Result<Vec<ConflictRecord>> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = Utc::now();
    let before = PriorState::read(&mut tx, event, now, false).await?;
    let records = before.record(&mut tx, event, None, now).await?;
    tx.commit().await?;
    Ok(records)
}

async fn insert_conflict_at(
    conn: &mut SqliteConnection,
    new_conflict: NewConflict,
    now: DateTime<Utc>,
    event_id: Option<i64>,
) -> Result<Option<ConflictRecord>> {
    let row = sqlx::query(
        "INSERT INTO conflicts (
            conflict_type, severity, ip, mac, user_old, user_new, source, details, detected_at, event_id
         )
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10
         WHERE NOT EXISTS (
             SELECT 1 FROM conflicts
             WHERE conflict_type = ?1
               AND COALESCE(ip, '') = COALESCE(?3, '')
               AND COALESCE(mac, '') = COALESCE(?4, '')
               AND COALESCE(user_old, '') = COALESCE(?5, '')
               AND COALESCE(user_new, '') = COALESCE(?6, '')
               AND resolved_at IS NULL
               AND detected_at_utc > strftime('%Y-%m-%dT%H:%M:%fZ', ?9, '-5 minutes')
         )
         RETURNING id, conflict_type, severity, ip, mac, user_old, user_new, source, details,
                   detected_at, resolved_at, resolved_by",
    )
    .bind(new_conflict.conflict_type)
    .bind(new_conflict.severity)
    .bind(new_conflict.ip)
    .bind(new_conflict.mac)
    .bind(new_conflict.user_old)
    .bind(new_conflict.user_new)
    .bind(new_conflict.source)
    .bind(new_conflict.details)
    .bind(now)
    .bind(event_id)
    .fetch_optional(conn)
    .await?;
    let Some(row) = row else { return Ok(None) };

    Ok(Some(ConflictRecord {
        id: row.try_get("id")?,
        conflict_type: row.try_get("conflict_type")?,
        severity: row.try_get("severity")?,
        ip: row.try_get("ip")?,
        mac: row.try_get("mac")?,
        user_old: row.try_get("user_old")?,
        user_new: row.try_get("user_new")?,
        source: row.try_get("source")?,
        details: row.try_get("details")?,
        detected_at: row.try_get("detected_at")?,
        resolved_at: row.try_get("resolved_at")?,
        resolved_by: row.try_get("resolved_by")?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use trueid_common::db::init_db;
    use trueid_common::model::SourceType;

    fn test_event(ip: &str, user: &str, mac: &str) -> IdentityEvent {
        IdentityEvent {
            source: SourceType::AdLog,
            ip: ip.parse::<IpAddr>().expect("ip parse failed"),
            user: user.to_string(),
            timestamp: Utc::now(),
            raw_data: format!("event for {ip}"),
            mac: Some(mac.to_string()),
            confidence_score: 90,
        }
    }

    #[tokio::test]
    async fn dedup_window_ends_exactly_five_minutes_after_detection() {
        let db = init_db("sqlite::memory:").await.unwrap();
        let start: DateTime<Utc> = "2026-03-02T13:40:00.500Z".parse().unwrap();
        let conflict = NewConflict {
            conflict_type: "ip_user_change".into(),
            severity: "warning".into(),
            ip: Some("192.0.2.1".into()),
            mac: None,
            user_old: Some("alice".into()),
            user_new: Some("bob".into()),
            source: "AdLog".into(),
            details: None,
        };
        for (elapsed_ms, expected) in [
            (0, true),
            (299_999, false),
            (300_000, true),
            (600_001, true),
        ] {
            let at = start + chrono::Duration::milliseconds(elapsed_ms);
            let inserted = insert_conflict_at(
                &mut db.pool().acquire().await.unwrap(),
                conflict.clone(),
                at,
                None,
            )
            .await
            .unwrap();
            assert_eq!(inserted.is_some(), expected, "elapsed_ms={elapsed_ms}");
        }
        sqlx::query("UPDATE conflicts SET detected_at = '2026-03-02 23:59:59.500'")
            .execute(db.pool())
            .await
            .unwrap();
        let after_midnight = "2026-03-03T00:00:00Z".parse().unwrap();
        assert!(insert_conflict_at(
            &mut db.pool().acquire().await.unwrap(),
            conflict,
            after_midnight,
            None
        )
        .await
        .unwrap()
        .is_none());
    }

    #[tokio::test]
    async fn test_conflict_dedup_keeps_distinct_user_transitions() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        let mut conn = db.pool().acquire().await.unwrap();
        let first = insert_conflict_at(
            &mut conn,
            NewConflict {
                conflict_type: "ip_user_change".to_string(),
                severity: "warning".to_string(),
                ip: Some("10.0.0.10".to_string()),
                mac: None,
                user_old: Some("alice".to_string()),
                user_new: Some("bob".to_string()),
                source: "AdLog".to_string(),
                details: None,
            },
            Utc::now(),
            None,
        )
        .await
        .expect("insert first conflict failed");
        let second = insert_conflict_at(
            &mut conn,
            NewConflict {
                conflict_type: "ip_user_change".to_string(),
                severity: "warning".to_string(),
                ip: Some("10.0.0.10".to_string()),
                mac: None,
                user_old: Some("bob".to_string()),
                user_new: Some("charlie".to_string()),
                source: "AdLog".to_string(),
                details: None,
            },
            Utc::now(),
            None,
        )
        .await
        .expect("insert second conflict failed");
        let duplicate = insert_conflict_at(
            &mut conn,
            NewConflict {
                conflict_type: "ip_user_change".to_string(),
                severity: "warning".to_string(),
                ip: Some("10.0.0.10".to_string()),
                mac: None,
                user_old: Some("bob".to_string()),
                user_new: Some("charlie".to_string()),
                source: "AdLog".to_string(),
                details: None,
            },
            Utc::now(),
            None,
        )
        .await
        .expect("insert duplicate conflict failed");

        assert!(first.is_some(), "first conflict should be inserted");
        assert!(
            second.is_some(),
            "distinct user transition should not be deduplicated"
        );
        assert!(
            duplicate.is_none(),
            "identical conflict should still deduplicate"
        );
    }

    #[tokio::test]
    async fn test_duplicate_mac_detects_inactive_mapping() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed mapping failed");
        sqlx::query("UPDATE mappings SET is_active = false WHERE ip = '10.0.0.1'")
            .execute(db.pool())
            .await
            .expect("deactivate mapping failed");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.2", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .expect("conflict detection failed");

        assert!(
            conflicts.iter().any(|c| c.conflict_type == "duplicate_mac"),
            "expected duplicate_mac conflict for inactive prior mapping"
        );
    }

    // ── Phase 1: ip_user_change detection ──

    #[tokio::test]
    async fn test_ip_user_change_fires_when_user_differs() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed mapping failed");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.1", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .expect("conflict detection failed");

        let change = conflicts
            .iter()
            .find(|c| c.conflict_type == "ip_user_change");
        assert!(change.is_some(), "expected ip_user_change conflict");
        let c = change.unwrap();
        assert_eq!(c.severity, "warning");
        assert_eq!(c.user_old.as_deref(), Some("alice"));
        assert_eq!(c.user_new.as_deref(), Some("bob"));
        assert_eq!(c.ip.as_deref(), Some("10.0.0.1"));
    }

    #[tokio::test]
    async fn test_ip_user_change_does_not_fire_for_same_user() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed mapping failed");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:02"),
        )
        .await
        .expect("conflict detection failed");

        assert!(
            !conflicts
                .iter()
                .any(|c| c.conflict_type == "ip_user_change"),
            "same user should not trigger ip_user_change"
        );
    }

    #[tokio::test]
    async fn test_ip_user_change_does_not_fire_for_new_ip() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.99", "alice", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .expect("conflict detection failed");

        assert!(
            conflicts.is_empty(),
            "new IP with no prior mapping should produce no conflicts"
        );
    }

    // ── Phase 1: mac_ip_conflict and duplicate_mac detection ──

    #[tokio::test]
    async fn test_mac_conflict_fires_when_mac_seen_on_different_ip() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed mapping failed");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.2", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .expect("conflict detection failed");

        assert!(
            conflicts
                .iter()
                .any(|c| c.conflict_type == "mac_ip_conflict"),
            "expected mac_ip_conflict when MAC appears on different IP"
        );
        let info = conflicts
            .iter()
            .find(|c| c.conflict_type == "mac_ip_conflict")
            .unwrap();
        assert_eq!(info.severity, "info");

        assert!(
            conflicts.iter().any(|c| c.conflict_type == "duplicate_mac"),
            "expected duplicate_mac alongside mac_ip_conflict"
        );
        let crit = conflicts
            .iter()
            .find(|c| c.conflict_type == "duplicate_mac")
            .unwrap();
        assert_eq!(crit.severity, "critical");
    }

    #[tokio::test]
    async fn test_mac_conflict_does_not_fire_for_same_ip() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed mapping failed");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.1", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .expect("conflict detection failed");

        assert!(
            !conflicts
                .iter()
                .any(|c| c.conflict_type == "mac_ip_conflict"),
            "same IP should not trigger mac_ip_conflict"
        );
        assert!(
            !conflicts.iter().any(|c| c.conflict_type == "duplicate_mac"),
            "same IP should not trigger duplicate_mac"
        );
    }

    #[tokio::test]
    async fn test_no_mac_conflict_without_mac_in_event() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed mapping failed");

        let event = IdentityEvent {
            source: SourceType::AdLog,
            ip: "10.0.0.2".parse::<IpAddr>().unwrap(),
            user: "bob".to_string(),
            timestamp: Utc::now(),
            raw_data: "no-mac event".to_string(),
            mac: None,
            confidence_score: 90,
        };

        let conflicts = detect_conflicts(db.pool(), &event)
            .await
            .expect("conflict detection failed");

        assert!(
            !conflicts.iter().any(|c| c.conflict_type == "mac_ip_conflict"
                || c.conflict_type == "duplicate_mac"),
            "events without MAC should not produce MAC-related conflicts"
        );
    }

    // ── Phase 1: multi-IP MAC scenario ──

    #[tokio::test]
    async fn test_duplicate_mac_reports_all_other_ips_in_details() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed first mapping");
        db.upsert_mapping(test_event("10.0.0.2", "bob", "AA:BB:CC:DD:EE:01"), None)
            .await
            .expect("seed second mapping");

        let conflicts = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.3", "charlie", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .expect("conflict detection failed");

        let dup = conflicts
            .iter()
            .find(|c| c.conflict_type == "duplicate_mac")
            .expect("expected duplicate_mac conflict");

        let details: serde_json::Value =
            serde_json::from_str(dup.details.as_deref().unwrap()).unwrap();
        let other_ips = details["other_ips"].as_array().unwrap();
        assert!(
            other_ips.len() >= 2,
            "expected at least 2 other IPs in details, got {}",
            other_ips.len()
        );
    }

    // ── Phase 1: deduplication edge cases ──

    #[tokio::test]
    async fn test_dedup_allows_same_type_different_ip() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .unwrap();
        db.upsert_mapping(test_event("10.0.0.2", "alice", "AA:BB:CC:DD:EE:02"), None)
            .await
            .unwrap();

        let first = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.1", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .unwrap();
        let second = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.2", "bob", "AA:BB:CC:DD:EE:02"),
        )
        .await
        .unwrap();

        assert!(
            first.iter().any(|c| c.conflict_type == "ip_user_change"),
            "first ip_user_change should be inserted"
        );
        assert!(
            second.iter().any(|c| c.conflict_type == "ip_user_change"),
            "different IP should not be deduped against first"
        );
    }

    #[tokio::test]
    async fn test_resolved_conflict_allows_new_insert() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(test_event("10.0.0.1", "alice", "AA:BB:CC:DD:EE:01"), None)
            .await
            .unwrap();

        let first = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.1", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .unwrap();
        assert!(!first.is_empty(), "first conflict should be inserted");

        // Resolve all conflicts
        sqlx::query("UPDATE conflicts SET resolved_at = datetime('now'), resolved_by = 'admin'")
            .execute(db.pool())
            .await
            .unwrap();

        let second = detect_conflicts(
            db.pool(),
            &test_event("10.0.0.1", "bob", "AA:BB:CC:DD:EE:01"),
        )
        .await
        .unwrap();
        assert!(
            second.iter().any(|c| c.conflict_type == "ip_user_change"),
            "resolved conflict should allow re-detection"
        );
    }
}

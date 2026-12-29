//! DHCP option 55 fingerprint loading, matching and observation persistence.

use anyhow::Result;
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// Device type keyed by normalized fingerprint string.
pub type FingerprintDb = HashMap<String, String>;

/// Loads all fingerprint definitions from database.
///
/// Parameters: `pool` - SQLite connection pool.
/// Returns: map keyed by fingerprint string.
pub async fn load_fingerprints(pool: &SqlitePool) -> Result<FingerprintDb> {
    let rows = sqlx::query("SELECT fingerprint, device_type FROM dhcp_fingerprints")
        .fetch_all(pool)
        .await?;
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let fingerprint: String = row.try_get("fingerprint")?;
        let device_type: String = row.try_get("device_type")?;
        map.insert(fingerprint, device_type);
    }
    Ok(map)
}

/// Normalizes raw option 55 data into canonical fingerprint string.
///
/// Parameters: `raw` - raw option list (comma/space separated).
/// Returns: sorted, deduplicated, comma-joined fingerprint or `None` if invalid.
pub fn normalize_fingerprint(raw: &str) -> Option<String> {
    let mut codes: Vec<u16> = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .filter(|&n| n > 0 && n <= 255)
        .collect();
    if codes.is_empty() {
        return None;
    }
    codes.sort_unstable();
    codes.dedup();
    Some(
        codes
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Matches normalized fingerprint against in-memory DB.
///
/// Parameters: `fingerprint` - normalized fingerprint, `db` - lookup map.
/// Returns: device type on exact match.
pub fn match_fingerprint(fingerprint: &str, db: &FingerprintDb) -> Option<String> {
    db.get(fingerprint).cloned()
}

/// Records DHCP observation and optionally updates mapping device_type.
///
/// Parameters: `pool` - SQLite pool, `mac` - normalized MAC, `ip` - IP string,
/// `fingerprint` - normalized fingerprint, `hostname` - optional DHCP hostname,
/// `device_type` - optional resolved device type.
/// Returns: `Ok(())` on success.
pub async fn record_observation(
    pool: &SqlitePool,
    mac: &str,
    ip: &str,
    fingerprint: &str,
    hostname: Option<&str>,
    device_type: Option<&str>,
) -> Result<()> {
    let match_source = if device_type.is_some() {
        Some("exact")
    } else {
        None
    };

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO dhcp_observations (mac, fingerprint, device_type, hostname, ip, observed_at, match_source)
         VALUES (?, ?, ?, ?, ?, datetime('now'), ?)
         ON CONFLICT(mac) DO UPDATE SET
            fingerprint = excluded.fingerprint,
            device_type = excluded.device_type,
            hostname = COALESCE(excluded.hostname, dhcp_observations.hostname),
            ip = excluded.ip,
            observed_at = excluded.observed_at,
            match_source = excluded.match_source",
    )
    .bind(mac)
    .bind(fingerprint)
    .bind(device_type)
    .bind(hostname)
    .bind(ip)
    .bind(match_source)
    .execute(&mut *tx)
    .await?;

    if let Some(dt) = device_type {
        // The observed lease may have lost the election, or the IP may
        // have been reassigned since the identity transaction committed.
        let hardware_key = trueid_common::windows::normalize_mac(&mac.trim().replace('.', ""))
            .map(|value| value.replace(':', "").to_ascii_lowercase());
        sqlx::query(
            "UPDATE mappings SET device_type = ?1
             WHERE ip = ?2 AND is_active = 1 AND device_type IS NOT ?1
               AND lower(replace(replace(replace(trim(mac), ':', ''), '-', ''), '.', '')) = ?3",
        )
        .bind(dt)
        .bind(ip)
        .bind(hardware_key)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(())
}

/// Backfills `mappings.device_type` using known DHCP observations by MAC.
///
/// Parameters: `pool` - SQLite pool.
/// Returns: number of mappings updated.
pub async fn backfill_device_types(pool: &SqlitePool) -> Result<u64> {
    let result = sqlx::query(
        "UPDATE mappings SET device_type = (
            SELECT o.device_type FROM dhcp_observations o
            WHERE o.mac = mappings.mac AND o.device_type IS NOT NULL
         )
         WHERE mappings.mac IS NOT NULL
           AND mappings.device_type IS NULL
           AND EXISTS (
               SELECT 1 FROM dhcp_observations o
               WHERE o.mac = mappings.mac AND o.device_type IS NOT NULL
           )",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use trueid_common::{
        db::init_db,
        model::{IdentityEvent, SourceType},
    };

    #[tokio::test]
    async fn device_type_follows_the_winning_mac_across_reuse_and_expiry() -> Result<()> {
        let db = init_db("sqlite::memory:").await?;
        let ip = "192.0.2.15";
        let now = Utc::now();
        let event = |name: &str, source, age, mac: Option<&str>| IdentityEvent {
            ip: ip.parse().unwrap(),
            user: name.to_owned(),
            source,
            timestamp: now - Duration::seconds(age),
            mac: mac.map(str::to_owned),
            confidence_score: 80,
            raw_data: name.to_owned(),
        };
        let owner = event("owner", SourceType::Radius, 298, Some("02:AA:BB:CC:DD:01"));
        db.upsert_mapping_at(owner, None, now).await?;
        record_observation(db.pool(), "02aabbccdd01", ip, "1,3", None, Some("Printer")).await?;
        let lease = event(
            "desk",
            SourceType::DhcpLease,
            100,
            Some("02-AA-BB-CC-DD-02"),
        );
        db.upsert_mapping_at(lease, None, now).await?;
        record_observation(db.pool(), "02aabbccdd02", ip, "1,6", None, Some("Laptop")).await?;
        let current = db.get_mapping(ip).await?.unwrap();
        assert_eq!(current.device_type.as_deref(), Some("Printer"));

        // The losing observation was saved for its own hardware.
        let later = now + Duration::seconds(3);
        db.deactivate_stale_at(5, later).await?;
        let promoted = db.get_mapping(ip).await?.unwrap();
        assert_eq!(promoted.mac.as_deref(), Some("02-AA-BB-CC-DD-02"));
        assert_eq!(promoted.device_type.as_deref(), Some("Laptop"));

        let replacement = event("new", SourceType::Radius, 0, Some("02aa.bbcc.dd03"));
        db.upsert_mapping_at(replacement, None, later).await?;
        let (mac, device_type): (String, Option<String>) =
            sqlx::query_as("SELECT mac,device_type FROM mappings WHERE ip=?")
                .bind(ip)
                .fetch_one(db.pool())
                .await?;
        assert_eq!(mac, "02aa.bbcc.dd03");
        assert_eq!(device_type, None);
        record_observation(db.pool(), "02aabbccdd02", ip, "1,6", None, Some("Laptop")).await?;
        assert!(db.get_mapping(ip).await?.unwrap().device_type.is_none());
        record_observation(db.pool(), "02aabbccdd03", ip, "1,4", None, Some("Tablet")).await?;
        assert_eq!(
            db.get_mapping(ip).await?.unwrap().device_type.as_deref(),
            Some("Tablet")
        );
        let unknown = event("unknown", SourceType::Radius, -1, None);
        db.upsert_mapping_at(unknown, None, later).await?;
        assert!(db.get_mapping(ip).await?.unwrap().device_type.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn failed_device_update_rolls_back_the_fingerprint() -> Result<()> {
        let db = init_db("sqlite::memory:").await?;
        sqlx::raw_sql(
            "INSERT INTO mappings(ip,user,source,last_seen,confidence,mac)
             VALUES ('192.0.2.1','host','DhcpLease',datetime('now'),60,'02aabbccdd01');
             CREATE TRIGGER reject_type BEFORE UPDATE OF device_type ON mappings
             BEGIN SELECT RAISE(ABORT, 'write failed'); END;",
        )
        .execute(db.pool())
        .await?;
        let result = record_observation(
            db.pool(),
            "02aabbccdd01",
            "192.0.2.1",
            "1,3",
            None,
            Some("Printer"),
        )
        .await;
        assert!(result.is_err());
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dhcp_observations")
            .fetch_one(db.pool())
            .await?;
        assert_eq!(count, 0);
        Ok(())
    }
}

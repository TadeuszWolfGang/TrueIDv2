//! Data access layer for TrueID (SQLite via sqlx).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{Context, Result};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use sqlx::{Row, SqlitePool};

use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[cfg(test)]
use crate::model::IdentityEvent;
use crate::model::{AgentInfo, DeviceMapping, SourceType, StoredEvent, SyncStatus};

mod identity;
mod integrations;
mod policy;
pub mod rotation;
pub use identity::{session_cutoff, MappingDecision, MappingWinner};
pub use integrations::{KEY_CHECK_HEADER, KEY_CHECK_MARKER};
pub use policy::{SourcePolicy, SourcePolicyUpdate, SourceRule};

/// Config keys whose values are encrypted at rest when an encryption key is available.
const SENSITIVE_CONFIG_KEYS: &[&str] = &["sycope_pass", "sycope_login"];
const DEFAULT_RUNTIME_MIGRATIONS_DIR: &str = "/app/migrations";
// Bump with each new migration. A truncated runtime directory must never
// redefine the schema this binary expects.
const SCHEMA_VERSION: i64 = 45;

/// Canonical SELECT columns for mapping queries.
///
/// Usage: `format!("{MAPPING_SELECT} FROM mappings m LEFT JOIN ... WHERE ...")`.
pub const MAPPING_SELECT: &str =
    "SELECT m.ip, m.user, m.source, m.last_seen, m.confidence, m.mac, m.is_active, m.vendor,
            m.subnet_id, s.name as subnet_name, d.hostname, m.device_type, m.multi_user,
            m.country_code, m.city,
            (SELECT json_group_array(DISTINCT ug.group_name)
             FROM user_groups ug
             WHERE lower(ug.username) = lower(m.user)) as group_names,
            (SELECT json_group_array(DISTINCT sess.user)
             FROM ip_sessions sess
             WHERE sess.ip = m.ip AND sess.is_active = 1) as session_users,
            (SELECT GROUP_CONCAT(DISTINCT t.tag || '|' || COALESCE(t.color, '#6b8579'))
             FROM ip_tags t
             WHERE t.ip = m.ip) as ip_tags_csv";

/// Indexed UTC keys shared by the retention executor and the admin API.
/// Only these table and column names may be interpolated into retention SQL.
pub fn retention_utc_column(table: &str) -> Option<&'static str> {
    match table {
        "events" | "audit_log" => Some("timestamp_utc"),
        "conflicts" => Some("detected_at_utc"),
        "alert_history" => Some("fired_at_utc"),
        "notification_deliveries" => Some("delivered_at_utc"),
        "firewall_push_history" => Some("pushed_at_utc"),
        "report_snapshots" => Some("generated_at_utc"),
        "dns_cache" => Some("resolved_at_utc"),
        _ => None,
    }
}

/// SQLite-backed database access.
pub struct Db {
    pool: SqlitePool,
    migration_checksums: Vec<Vec<u8>>,
    pepper: Option<String>,
    encryption_key: Option<[u8; 32]>,
}

/// Validated input shared by report schedule creation and updates.
pub struct ReportScheduleInput<'a> {
    pub name: &'a str,
    pub report_type: &'a str,
    pub schedule_cron: &'a str,
    pub enabled: bool,
    pub channel_ids_json: &'a str,
    pub include_sections_json: &'a str,
}

/// Report schedule persistence model.
#[derive(Debug, Clone)]
pub struct ReportScheduleRecord {
    pub id: i64,
    pub name: String,
    pub report_type: String,
    pub schedule_cron: String,
    pub enabled: bool,
    pub channel_ids: String,
    pub include_sections: String,
    pub last_sent_at: Option<String>,
    pub created_by: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

impl Db {
    /// Creates a new database wrapper from an existing pool.
    ///
    /// Parameters: `pool` - SQLite connection pool,
    /// `pepper` - optional Argon2 pepper for password hashing,
    /// `encryption_key` - optional AES-256 key for config encryption.
    /// Returns: `Db` instance.
    pub fn new(pool: SqlitePool, pepper: Option<String>, encryption_key: Option<[u8; 32]>) -> Self {
        Self {
            pool,
            migration_checksums: Vec::new(),
            pepper,
            encryption_key,
        }
    }

    /// Returns a reference to the underlying connection pool.
    ///
    /// Useful for running custom queries not covered by Db methods.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Validate the live database against the migrations loaded at startup.
    /// Callers bound the whole operation, including pool and SQLite lock waits.
    pub async fn check_ready(&self) -> Result<()> {
        {
            let mut conn = self.pool.acquire().await?;
            self.check_connection(&mut conn).await?;
        }
        self.check_integrations().await
    }

    async fn check_connection(&self, conn: &mut sqlx::SqliteConnection) -> Result<()> {
        // Resolve critical columns even on an empty installation. SQLite
        // can optimize away an EXISTS subquery inside a constant-false WHERE.
        sqlx::query(
            "SELECT users.id, events.id, ip_sessions.ip, publication_outbox.delivery_id
             FROM users, events, ip_sessions, publication_outbox LIMIT 0",
        )
        .execute(&mut *conn)
        .await?;
        // Check write access without changing any rows.
        sqlx::query("UPDATE mappings SET ip = ip WHERE 0")
            .execute(&mut *conn)
            .await?;
        check_history(conn, &self.migration_checksums).await
    }

    /// Returns the optional Argon2 pepper for password hashing.
    pub fn pepper(&self) -> Option<&str> {
        self.pepper.as_deref()
    }

    /// Encrypts a value using the configured config encryption key.
    ///
    /// Parameters: `plaintext` - value to encrypt.
    /// Returns: encrypted `enc:...` string.
    pub fn encrypt_config_value(&self, plaintext: &str) -> Result<String> {
        let key = self
            .encryption_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("CONFIG_ENCRYPTION_KEY required to encrypt values"))?;
        encrypt_value(key, plaintext)
    }

    /// Decrypts an encrypted config value using the configured key.
    ///
    /// Parameters: `stored` - persisted `enc:...` value.
    /// Returns: plaintext string.
    pub fn decrypt_config_value(&self, stored: &str) -> Result<String> {
        let key = self
            .encryption_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("CONFIG_ENCRYPTION_KEY required to decrypt values"))?;
        decrypt_value(key, stored)
    }

    /// Gracefully closes the database connection pool.
    ///
    /// Parameters: none.
    /// Returns: nothing.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Retrieves a mapping for the given IP.
    ///
    /// Parameters: `ip` - IP address string to look up.
    /// Returns: optional `DeviceMapping` if found or an error.
    pub async fn get_mapping(&self, ip: &str) -> Result<Option<DeviceMapping>> {
        let sql = format!(
            "{MAPPING_SELECT}
             FROM mappings m
             LEFT JOIN subnets s ON m.subnet_id = s.id
             LEFT JOIN dns_cache d ON m.ip = d.ip
             WHERE m.ip = ?"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(ip)
            .fetch_optional(&self.pool)
            .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(DeviceMapping::from_row(&row)?))
    }

    /// Expires sessions at the TTL boundary and returns the number of deactivated IPs.
    pub async fn deactivate_stale(&self, ttl_minutes: i64) -> Result<u64> {
        self.deactivate_stale_at(ttl_minutes, Utc::now()).await
    }

    /// Apply one expiration cycle using the same clock for every row.
    pub async fn deactivate_stale_at(&self, ttl_minutes: i64, now: DateTime<Utc>) -> Result<u64> {
        anyhow::ensure!(ttl_minutes > 0, "Session TTL must be positive");
        let cutoff = chrono::Duration::try_minutes(ttl_minutes)
            .and_then(|ttl| now.checked_sub_signed(ttl))
            .context("Session TTL out of range")?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Use the same SQLite conversion as migration 0032, including rounding.
        let cutoff: String = sqlx::query_scalar("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?)")
            .bind(cutoff)
            .fetch_one(&mut *tx)
            .await?;

        let deactivated = Self::reconcile_sessions(&mut tx, &cutoff, None).await?;
        tx.commit().await?;
        Ok(deactivated)
    }

    /// A policy change or a legacy rebuild includes all competing sessions, even between TTL cycles.
    async fn reconcile_sessions(
        conn: &mut sqlx::SqliteConnection,
        cutoff: &str,
        rerank: Option<&SourcePolicy>,
    ) -> Result<u64> {
        // Limit reconciliation to the indexed ranges that actually expired.
        // Include legacy mappings without a session and sessions whose owner
        // has a more recent mapping timestamp. The temp table is connection-local
        // and both insertion and clearing belong to this transaction.
        sqlx::query("CREATE TEMP TABLE IF NOT EXISTS ttl_ips (ip TEXT PRIMARY KEY) WITHOUT ROWID")
            .execute(&mut *conn)
            .await?;
        let due = sqlx::query(
            "INSERT OR IGNORE INTO temp.ttl_ips
             SELECT ip FROM ip_sessions WHERE is_active = 1 AND last_seen_utc <= ?1
             UNION ALL
             SELECT ip FROM mappings WHERE is_active = 1 AND last_seen_utc <= ?1",
        )
        .bind(cutoff)
        .execute(&mut *conn)
        .await?;
        if rerank.is_some() {
            sqlx::query(
                "INSERT OR IGNORE INTO temp.ttl_ips
                SELECT ip FROM ip_sessions WHERE is_active = 1
                GROUP BY ip HAVING COUNT(*) > 1",
            )
            .execute(&mut *conn)
            .await?;
        } else if due.rows_affected() == 0 {
            return Ok(0);
        }

        sqlx::query(
            "UPDATE ip_sessions SET is_active = 0 WHERE is_active = 1 AND last_seen_utc <= ?",
        )
        .bind(cutoff)
        .execute(&mut *conn)
        .await?;

        let deactivated = sqlx::query(
            "UPDATE mappings AS m SET is_active = 0, multi_user = 0
             WHERE m.ip IN (SELECT ip FROM temp.ttl_ips) AND m.is_active
               AND NOT EXISTS (SELECT 1 FROM ip_sessions s WHERE s.ip = m.ip AND s.is_active = 1)",
        )
        .execute(&mut *conn)
        .await?
        .rows_affected();

        // A surviving owner may change when the strongest session expires.
        let survivors: Vec<String> = sqlx::query_scalar(
            "SELECT m.ip FROM mappings m
             WHERE m.ip IN (SELECT ip FROM temp.ttl_ips) AND m.is_active",
        )
        .fetch_all(&mut *conn)
        .await?;
        let current;
        let policy = if let Some(policy) = rerank {
            policy
        } else {
            current = SourcePolicy::load(conn).await?;
            &current
        };
        for ip in survivors {
            identity::project_winner(conn, &ip, policy).await?;
        }

        sqlx::query("DELETE FROM temp.ttl_ips")
            .execute(&mut *conn)
            .await?;
        Ok(deactivated)
    }

    /// Retrieves only active mappings (is_active = true).
    ///
    /// Parameters: none.
    /// Returns: list of active `DeviceMapping` values or an error.
    pub async fn get_active_mappings(&self) -> Result<Vec<DeviceMapping>> {
        let sql = format!(
            "{MAPPING_SELECT}
             FROM mappings m
             LEFT JOIN subnets s ON m.subnet_id = s.id
             LEFT JOIN dns_cache d ON m.ip = d.ip
             WHERE m.is_active = true
             ORDER BY m.last_seen_utc DESC, m.ip"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .fetch_all(&self.pool)
            .await?;

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(DeviceMapping::from_row(&row)?);
        }

        Ok(results)
    }

    /// Retrieves events since a given timestamp.
    ///
    /// Parameters: `since` - UTC timestamp; returns events strictly after this time.
    /// Returns: list of `StoredEvent` values or an error.
    pub async fn get_events_since(&self, since: DateTime<Utc>) -> Result<Vec<StoredEvent>> {
        let rows = sqlx::query(
            "SELECT id, ip, user, source, timestamp, raw_data, windows_event_id, windows_record_id, event_kind, outcome, agent, source_time, received_at, source_status
             FROM events
             WHERE timestamp > ?
             ORDER BY timestamp ASC",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await?;

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(StoredEvent {
                id: row.try_get("id")?,
                ip: row.try_get("ip")?,
                user: row.try_get("user")?,
                source: row.try_get("source")?,
                timestamp: row.try_get("timestamp")?,
                raw_data: row.try_get("raw_data")?,
                windows_event_id: row.try_get("windows_event_id")?,
                windows_record_id: row.try_get("windows_record_id")?,
                event_kind: row.try_get("event_kind")?,
                outcome: row.try_get("outcome")?,
                agent: row.try_get("agent")?,
                source_time: row.try_get("source_time")?,
                received_at: row.try_get("received_at")?,
                source_status: row.try_get("source_status")?,
            });
        }

        Ok(results)
    }

    // ── Config CRUD ──────────────────────────────────────────

    /// Reads a config value by key.
    pub async fn get_config(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value FROM config WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        let raw: Option<String> = row.map(|r| r.try_get("value")).transpose()?;
        match raw {
            Some(v) if v.starts_with("enc:") => {
                let enc_key = self.encryption_key.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "CONFIG_ENCRYPTION_KEY required to decrypt config value for '{key}'"
                    )
                })?;
                Ok(Some(decrypt_value(enc_key, &v)?))
            }
            other => Ok(other),
        }
    }

    /// Reads a config value as i64, returning `default` if missing.
    pub async fn get_config_i64(&self, key: &str, default: i64) -> i64 {
        self.get_config(key)
            .await
            .ok()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Whether a CONFIG_ENCRYPTION_KEY is loaded (Some) or not (None).
    pub fn encryption_key_present(&self) -> Option<()> {
        self.encryption_key.map(|_| ())
    }

    /// Writes a config key-value pair (upsert).
    ///
    /// Sensitive keys fail closed when CONFIG_ENCRYPTION_KEY is absent:
    /// storing them in plaintext is never acceptable (legacy plaintext rows
    /// are still auto-encrypted at next startup with a key present).
    pub async fn set_config(&self, key: &str, value: &str) -> Result<()> {
        anyhow::ensure!(key != rotation::MARKER, "Reserved key");
        let stored = if SENSITIVE_CONFIG_KEYS.contains(&key) {
            match self.encryption_key.as_ref() {
                Some(enc_key) => encrypt_value(enc_key, value)?,
                None => anyhow::bail!(
                    "CONFIG_ENCRYPTION_KEY is not set — refusing to store sensitive config key '{key}' in plaintext"
                ),
            }
        } else {
            value.to_string()
        };
        sqlx::query(
            "INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(&stored)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ── Agents ──────────────────────────────────────────────

    /// Upserts an agent heartbeat record.
    pub async fn upsert_agent(
        &self,
        hostname: &str,
        uptime: i64,
        sent: i64,
        dropped: i64,
        transport: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO agents (hostname, last_heartbeat, uptime_secs, events_sent, events_dropped, transport, updated_at)
             VALUES (?, datetime('now'), ?, ?, ?, ?, datetime('now'))
             ON CONFLICT(hostname) DO UPDATE SET
                last_heartbeat = datetime('now'), uptime_secs = excluded.uptime_secs,
                events_sent = excluded.events_sent, events_dropped = excluded.events_dropped,
                transport = excluded.transport, updated_at = datetime('now')",
        )
        .bind(hostname).bind(uptime).bind(sent).bind(dropped).bind(transport)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns all registered agents with computed online/offline status.
    pub async fn get_agents(&self) -> Result<Vec<AgentInfo>> {
        let rows = sqlx::query(
            "SELECT hostname, last_heartbeat, uptime_secs, events_sent, events_dropped, transport
             FROM agents ORDER BY last_heartbeat DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let now = Utc::now();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let hb: DateTime<Utc> = r.try_get("last_heartbeat")?;
            let status = if (now - hb).num_minutes() < 3 {
                "online"
            } else {
                "offline"
            };
            out.push(AgentInfo {
                hostname: r.try_get("hostname")?,
                last_heartbeat: hb,
                uptime_seconds: r.try_get("uptime_secs")?,
                events_sent: r.try_get("events_sent")?,
                events_dropped: r.try_get("events_dropped")?,
                transport: r.try_get("transport")?,
                status: status.to_string(),
            });
        }
        Ok(out)
    }

    // ── Sync status ─────────────────────────────────────────

    /// Reads sync status for an integration.
    pub async fn get_sync_status(&self, integration: &str) -> Result<Option<SyncStatus>> {
        let row = sqlx::query(
            "SELECT integration, last_run_at, status, message, records_synced
             FROM sync_status WHERE integration = ?",
        )
        .bind(integration)
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(SyncStatus {
            integration: r.try_get("integration")?,
            last_run_at: r.try_get("last_run_at")?,
            status: r.try_get("status")?,
            message: r.try_get("message")?,
            records_synced: r.try_get::<i64, _>("records_synced").unwrap_or(0),
        }))
    }

    /// Upserts sync status for an integration.
    pub async fn set_sync_status(
        &self,
        integration: &str,
        status: &str,
        message: Option<&str>,
        records: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO sync_status (integration, last_run_at, status, message, records_synced)
             VALUES (?, datetime('now'), ?, ?, ?)
             ON CONFLICT(integration) DO UPDATE SET
                last_run_at = datetime('now'), status = excluded.status,
                message = excluded.message, records_synced = excluded.records_synced",
        )
        .bind(integration)
        .bind(status)
        .bind(message)
        .bind(records)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ── Aggregate queries ───────────────────────────────────

    /// Counts mappings, optionally filtered by active status.
    pub async fn count_mappings(&self, active_only: Option<bool>) -> Result<i64> {
        let sql = match active_only {
            Some(true) => "SELECT COUNT(*) as c FROM mappings WHERE is_active = true",
            Some(false) => "SELECT COUNT(*) as c FROM mappings WHERE is_active = false",
            None => "SELECT COUNT(*) as c FROM mappings",
        };
        let row = sqlx::query(sql).fetch_one(&self.pool).await?;
        Ok(row.try_get("c")?)
    }

    /// Counts all events.
    pub async fn count_events(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) as c FROM events")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("c")?)
    }

    /// Counts events grouped by source.
    pub async fn count_events_by_source(&self) -> Result<HashMap<String, i64>> {
        let rows = sqlx::query("SELECT source, COUNT(*) as c FROM events GROUP BY source")
            .fetch_all(&self.pool)
            .await?;
        let mut map = HashMap::new();
        for r in rows {
            map.insert(r.try_get("source")?, r.try_get("c")?);
        }
        Ok(map)
    }

    /// Returns the timestamp of the most recent event.
    pub async fn get_last_event_timestamp(&self) -> Result<Option<DateTime<Utc>>> {
        let row = sqlx::query("SELECT MAX(timestamp) as t FROM events")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("t")?)
    }

    /// Deletes a mapping by IP. Returns true if a row was deleted.
    pub async fn delete_mapping(&self, ip: &str) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query("DELETE FROM mappings WHERE ip = ?")
            .bind(ip)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE ip_sessions SET is_active = 0 WHERE ip = ? AND is_active = 1")
            .bind(ip)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Returns events for a specific IP, most recent first.
    pub async fn get_events_for_ip(&self, ip: &str, limit: i64) -> Result<Vec<StoredEvent>> {
        let rows = sqlx::query(
            "SELECT id, ip, user, source, timestamp, raw_data, windows_event_id, windows_record_id, event_kind, outcome, agent, source_time, received_at, source_status
             FROM events WHERE ip = ? ORDER BY timestamp DESC LIMIT ?",
        )
        .bind(ip)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(StoredEvent {
                id: r.try_get("id")?,
                ip: r.try_get("ip")?,
                user: r.try_get("user")?,
                source: r.try_get("source")?,
                timestamp: r.try_get("timestamp")?,
                raw_data: r.try_get("raw_data")?,
                windows_event_id: r.try_get("windows_event_id")?,
                windows_record_id: r.try_get("windows_record_id")?,
                event_kind: r.try_get("event_kind")?,
                outcome: r.try_get("outcome")?,
                agent: r.try_get("agent")?,
                source_time: r.try_get("source_time")?,
                received_at: r.try_get("received_at")?,
                source_status: r.try_get("source_status")?,
            });
        }
        Ok(out)
    }

    /// Retrieves recent mappings ordered by last_seen.
    ///
    /// Parameters: `limit` - maximum number of records to return.
    /// Returns: list of recent `DeviceMapping` values or an error.
    pub async fn get_recent_mappings(&self, limit: i64) -> Result<Vec<DeviceMapping>> {
        let sql = format!(
            "{MAPPING_SELECT}
             FROM mappings m
             LEFT JOIN subnets s ON m.subnet_id = s.id
             LEFT JOIN dns_cache d ON m.ip = d.ip
             ORDER BY m.last_seen_utc DESC, m.ip
             LIMIT ?"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(DeviceMapping::from_row(&row)?);
        }

        Ok(results)
    }

    /// Lists all report schedules ordered by newest first.
    ///
    /// Parameters: none.
    /// Returns: report schedule rows.
    pub async fn list_report_schedules(&self) -> Result<Vec<ReportScheduleRecord>> {
        let rows = sqlx::query(
            "SELECT id, name, report_type, schedule_cron, enabled, channel_ids, include_sections,
                    last_sent_at, created_by, created_at, updated_at
             FROM report_schedules
             ORDER BY id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(Self::map_report_schedule_row)
            .collect::<Vec<_>>())
    }

    /// Fetches one report schedule by identifier.
    ///
    /// Parameters: `id` - schedule identifier.
    /// Returns: optional report schedule row.
    pub async fn get_report_schedule(&self, id: i64) -> Result<Option<ReportScheduleRecord>> {
        let row = sqlx::query(
            "SELECT id, name, report_type, schedule_cron, enabled, channel_ids, include_sections,
                    last_sent_at, created_by, created_at, updated_at
             FROM report_schedules
             WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(Self::map_report_schedule_row))
    }

    /// Inserts a new report schedule.
    ///
    /// Parameters: payload fields matching `report_schedules` columns.
    /// Returns: inserted row ID.
    pub async fn create_report_schedule(
        &self,
        schedule: ReportScheduleInput<'_>,
        created_by: i64,
    ) -> Result<i64> {
        let created = sqlx::query(
            "INSERT INTO report_schedules
             (name, report_type, schedule_cron, enabled, channel_ids, include_sections, created_by, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))",
        )
        .bind(schedule.name)
        .bind(schedule.report_type)
        .bind(schedule.schedule_cron)
        .bind(schedule.enabled)
        .bind(schedule.channel_ids_json)
        .bind(schedule.include_sections_json)
        .bind(created_by)
        .execute(&self.pool)
        .await?;
        Ok(created.last_insert_rowid())
    }

    /// Updates an existing report schedule by ID.
    ///
    /// Parameters: payload fields matching updatable columns.
    /// Returns: true when row was updated.
    pub async fn update_report_schedule(
        &self,
        id: i64,
        schedule: ReportScheduleInput<'_>,
    ) -> Result<bool> {
        let updated = sqlx::query(
            "UPDATE report_schedules
             SET name = ?, report_type = ?, schedule_cron = ?, enabled = ?, channel_ids = ?, include_sections = ?, updated_at = datetime('now')
             WHERE id = ?",
        )
        .bind(schedule.name)
        .bind(schedule.report_type)
        .bind(schedule.schedule_cron)
        .bind(schedule.enabled)
        .bind(schedule.channel_ids_json)
        .bind(schedule.include_sections_json)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(updated.rows_affected() > 0)
    }

    /// Deletes report schedule by ID.
    ///
    /// Parameters: `id` - schedule identifier.
    /// Returns: true when row was deleted.
    pub async fn delete_report_schedule(&self, id: i64) -> Result<bool> {
        let deleted = sqlx::query("DELETE FROM report_schedules WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(deleted.rows_affected() > 0)
    }

    /// Returns parsed channel IDs JSON string for report schedule.
    ///
    /// Parameters: `id` - schedule identifier.
    /// Returns: optional channel_ids JSON string.
    pub async fn get_report_schedule_channel_ids(&self, id: i64) -> Result<Option<String>> {
        let row = sqlx::query("SELECT channel_ids FROM report_schedules WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|r| r.try_get::<String, _>("channel_ids").ok()))
    }

    /// Maps SQL row into `ReportScheduleRecord`.
    ///
    /// Parameters: `row` - row fetched from `report_schedules`.
    /// Returns: normalized record.
    fn map_report_schedule_row(row: &sqlx::sqlite::SqliteRow) -> ReportScheduleRecord {
        ReportScheduleRecord {
            id: row.try_get("id").unwrap_or_default(),
            name: row.try_get("name").unwrap_or_default(),
            report_type: row
                .try_get("report_type")
                .unwrap_or_else(|_| "daily".to_string()),
            schedule_cron: row
                .try_get("schedule_cron")
                .unwrap_or_else(|_| "0 8 * * 1".to_string()),
            enabled: row.try_get("enabled").unwrap_or(true),
            channel_ids: row
                .try_get("channel_ids")
                .unwrap_or_else(|_| "[]".to_string()),
            include_sections: row
                .try_get("include_sections")
                .unwrap_or_else(|_| "[\"summary\",\"conflicts\",\"alerts\"]".to_string()),
            last_sent_at: row.try_get("last_sent_at").ok(),
            created_by: row.try_get("created_by").ok(),
            created_at: row.try_get("created_at").unwrap_or_default(),
            updated_at: row.try_get("updated_at").unwrap_or_default(),
        }
    }
}

/// Analytics helper re-exports for backwards compatibility.
pub use crate::db_analytics::*;

/// Bind the format and the backup key identifier to the GCM tag.
fn envelope(key: &[u8; 32]) -> String {
    format!("enc:v1:{}:", rotation::key_id(key))
}

fn encrypt_value(key: &[u8; 32], plaintext: &str) -> Result<String> {
    let cipher = Aes256Gcm::new(key.into());
    // aes-gcm 0.11 moved generate_nonce behind the rand_core feature;
    // fill the 96-bit nonce from the OS RNG via rand instead.
    let mut nonce_bytes = [0_u8; 12];
    use rand::Rng;
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::<aes_gcm::aead::consts::U12>::from(nonce_bytes);
    let header = envelope(key);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: header.as_bytes(),
            },
        )
        .map_err(|e| anyhow::anyhow!("AES-GCM encrypt failed: {e}"))?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&ciphertext);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
    Ok(format!("{header}{encoded}"))
}

/// Decrypts a stored "enc:..." value using AES-256-GCM.
///
/// Parameters: `key` - 32-byte encryption key, `stored` - "enc:" prefixed value.
/// Returns: decrypted plaintext string.
fn decrypt_value(key: &[u8; 32], stored: &str) -> Result<String> {
    let body = stored
        .strip_prefix("enc:")
        .context("not an encrypted value")?;
    // Legacy envelopes contain just base64. Never retry a versioned value as legacy.
    let (encoded, aad) = if body.contains(':') {
        let header = envelope(key);
        let encoded = stored
            .strip_prefix(&header)
            .context("unknown format or key version")?;
        (encoded, &stored.as_bytes()[..header.len()])
    } else {
        (body, &[][..])
    };
    let blob = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("base64 decode failed")?;
    if blob.len() < 12 + 16 {
        anyhow::bail!("encrypted blob too short");
    }
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    let cipher = Aes256Gcm::new(key.into());
    let nonce: &[u8; 12] = nonce_bytes.try_into()?;
    let plaintext = cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| anyhow::anyhow!("AES-GCM decrypt failed: {e}"))?;
    String::from_utf8(plaintext).context("decrypted value is not valid UTF-8")
}

/// Docker supplies a secret file. Native deployments can still use the
/// original variable. Never fall back to a second key on a read error.
pub fn parse_encryption_key() -> Option<[u8; 32]> {
    let file = std::env::var_os("CONFIG_ENCRYPTION_KEY_FILE");
    let direct = std::env::var_os("CONFIG_ENCRYPTION_KEY");
    match read_key(file.as_deref().map(Path::new), direct.as_deref()) {
        Ok(key) => key,
        Err(_) => {
            tracing::error!("Invalid or unreadable configuration key. Set exactly one of CONFIG_ENCRYPTION_KEY_FILE and CONFIG_ENCRYPTION_KEY (64 hex digits)");
            None
        }
    }
}

fn read_key(file: Option<&Path>, direct: Option<&std::ffi::OsStr>) -> Result<Option<[u8; 32]>> {
    let value = match (file, direct) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => anyhow::bail!("conflicting key sources"),
        (Some(path), None) => {
            use std::io::Read;
            let mut text = String::new();
            std::fs::File::open(path)?
                .take(67)
                .read_to_string(&mut text)?;
            text
        }
        (None, Some(value)) => value.to_str().context("invalid key encoding")?.to_owned(),
    };
    let hex = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(&value);
    anyhow::ensure!(
        hex.len() == 64 && hex.is_ascii() && hex.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid configuration key"
    );
    // The exact length check above guarantees 32 complete pairs.
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    let pairs: &[[u8; 2]; 32] = pairs.try_into().context("invalid configuration key")?;
    let key = pairs.map(|[hi, lo]| (hex_nibble(hi) << 4) | hex_nibble(lo));
    Ok(Some(key))
}

#[cfg(test)]
fn test_key_material() -> ([u8; 32], String) {
    let key = rand::random::<[u8; 32]>();
    let hex = key.iter().map(|b| format!("{b:02x}")).collect();
    (key, hex)
}

/// Converts an ASCII hex char to its 4-bit value.
fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

async fn check_history(conn: &mut sqlx::SqliteConnection, checksums: &[Vec<u8>]) -> Result<()> {
    let history: Vec<(i64, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version LIMIT ?",
    )
    .bind(SCHEMA_VERSION + 1)
    .fetch_all(&mut *conn)
    .await?;
    anyhow::ensure!(
        history.len() == SCHEMA_VERSION as usize
            && history
                .iter()
                .enumerate()
                .all(|(i, (version, success, checksum))| {
                    *version == i as i64 + 1 && *success == 1 && checksums.get(i) == Some(checksum)
                }),
        "SQLite migration history does not match the application"
    );
    Ok(())
}

/// Auto-encrypts plaintext sensitive config values on startup.
///
/// Parameters: `pool` - database pool, `key` - encryption key.
/// Scans SENSITIVE_CONFIG_KEYS for values not prefixed with "enc:".
async fn auto_encrypt_sensitive_config(pool: &SqlitePool, key: &[u8; 32]) -> Result<()> {
    let mut count = 0u32;
    for cfg_key in SENSITIVE_CONFIG_KEYS {
        let row = sqlx::query("SELECT value FROM config WHERE key = ?")
            .bind(cfg_key)
            .fetch_optional(pool)
            .await?;
        if let Some(row) = row {
            let value: String = row.try_get("value")?;
            if !value.is_empty() && !value.starts_with("enc:") {
                let encrypted = encrypt_value(key, &value)?;
                sqlx::query(
                    "UPDATE config SET value = ?, updated_at = datetime('now') WHERE key = ?",
                )
                .bind(&encrypted)
                .bind(cfg_key)
                .execute(pool)
                .await?;
                count += 1;
            }
        }
    }
    if count > 0 {
        tracing::info!(count, "Auto-encrypted plaintext sensitive config values");
    }
    Ok(())
}

/// Initialises the database: connects, runs migrations, reads secrets from env.
///
/// Migration source is `crates/common/migrations/`.
///
/// Parameters: `db_url` - SQLite connection string (e.g. "sqlite://trueid.db").
/// Returns: initialized `Db` or an error.
/// Reads `ARGON2_PEPPER` and the configuration key from the environment or a secret file.
pub async fn init_db(db_url: &str) -> Result<Db> {
    init_db_with_key(db_url, parse_encryption_key()).await
}

/// Reuse the key checked by web before any database changes.
pub async fn init_db_with_key(db_url: &str, encryption_key: Option<[u8; 32]>) -> Result<Db> {
    open_database(db_url, encryption_key, true).await
}

/// Web is a data writer, but has no responsibility for upgrading a deployed database.
pub async fn open_web_db(db_url: &str, encryption_key: Option<[u8; 32]>) -> Result<Db> {
    open_database(db_url, encryption_key, false).await
}

/// Only the engine changes the persistent journal. A joining web process
/// must never attempt a mode switch while another service is writing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Journal {
    Wal,
    Delete,
}

impl Journal {
    fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(str::trim) {
            None => Ok(Self::Wal),
            Some(s) if s.eq_ignore_ascii_case("wal") => Ok(Self::Wal),
            Some(s) if s.eq_ignore_ascii_case("delete") => Ok(Self::Delete),
            _ => anyhow::bail!("TRUEID_SQLITE_JOURNAL_MODE must be wal or delete"),
        }
    }

    async fn configure(self, conn: &mut sqlx::SqliteConnection, migrate: bool) -> Result<()> {
        // Query SQLite rather than guessing from the URL. This also covers
        // named in-memory databases and shared-cache test fixtures.
        let path: String =
            sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name='main'")
                .fetch_one(&mut *conn)
                .await?;
        let expected = match self {
            Self::Wal => "wal",
            Self::Delete => "delete",
        };
        let mut actual: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&mut *conn)
            .await?;
        if !path.is_empty() && actual != expected {
            if migrate {
                let pragma = match self {
                    Self::Wal => "PRAGMA journal_mode=WAL",
                    Self::Delete => "PRAGMA journal_mode=DELETE",
                };
                actual = sqlx::query_scalar(pragma)
                    .fetch_one(&mut *conn)
                    .await
                    .context("Cannot change SQLite journal mode. Stop other database users and check local disk permissions")?;
            }
            anyhow::ensure!(
                actual == expected,
                "Expected SQLite journal mode {expected}, got {actual}. Check TRUEID_SQLITE_JOURNAL_MODE and start the engine before web"
            );
        }
        let (synchronous, busy_ms, sqlite): (i64, i64, String) =
            sqlx::query_as("SELECT synchronous, timeout, sqlite_version() FROM pragma_synchronous, pragma_busy_timeout")
                .fetch_one(&mut *conn)
                .await?;
        anyhow::ensure!(synchronous == 2, "SQLite requires synchronous=FULL");
        tracing::info!(journal=%actual, synchronous, busy_ms, %sqlite, migrate, schema=SCHEMA_VERSION, "Verified SQLite schema");
        Ok(())
    }
}

async fn open_database(
    db_url: &str,
    encryption_key: Option<[u8; 32]>,
    migrate: bool,
) -> Result<Db> {
    let journal = match std::env::var("TRUEID_SQLITE_JOURNAL_MODE") {
        Ok(value) => Journal::parse(Some(&value))?,
        Err(std::env::VarError::NotPresent) => Journal::parse(None)?,
        Err(_) => anyhow::bail!("TRUEID_SQLITE_JOURNAL_MODE must be wal or delete"),
    };
    ensure_sqlite_parent_dir(db_url)?;
    // FULL and busy_timeout are connection-local. Apply them to every
    // connection, including those opened later by the pool.
    let options = db_url
        .parse::<sqlx::sqlite::SqliteConnectOptions>()?
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full)
        // Release excess disk space when a WAL can be reused after a long
        // read. Active frames remain available until readers release them.
        .pragma("journal_size_limit", (16 * 1024 * 1024).to_string())
        .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePool::connect_lazy_with(if migrate {
        options
    } else {
        options.create_if_missing(false)
    });
    // Do not open a second connection before a WAL -> DELETE transition.
    let mut setup = pool.acquire().await?;
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='config')",
    )
    .fetch_one(&mut *setup)
    .await?
    {
        rotation::check_marker(&mut setup, encryption_key.as_ref()).await?;
    }
    let migrations_dir = migrations_dir();
    let migrator = sqlx::migrate::Migrator::new(migrations_dir.as_path()).await?;
    anyhow::ensure!(
        migrator.iter().map(|m| m.version).eq(1..=SCHEMA_VERSION),
        "Expected migrations 1 through {SCHEMA_VERSION}"
    );
    if migrate {
        migrator.run(&mut *setup).await?;
    }
    let checksums: Vec<_> = migrator.iter().map(|m| m.checksum.to_vec()).collect();
    check_history(&mut setup, &checksums).await?;
    journal.configure(&mut setup, migrate).await?;
    drop(setup);
    let pepper = std::env::var("ARGON2_PEPPER")
        .ok()
        .filter(|s| !s.is_empty());
    if let Some(ref key) = encryption_key.filter(|_| migrate) {
        if let Err(e) = auto_encrypt_sensitive_config(&pool, key).await {
            tracing::warn!(error = %e, "Failed to auto-encrypt sensitive config values");
        }
    }

    let mut db = Db::new(pool, pepper, encryption_key);
    db.migration_checksums = checksums;
    if migrate {
        db.activate_legacy_policy().await?;
    }
    // Keep diagnostics and repair paths available. Readiness repeats this
    // check, so a repaired or disabled integration takes effect immediately.
    if let Err(error) = db.check_integrations().await {
        tracing::error!(%error, "Integration configuration unavailable at startup");
    }
    Ok(db)
}

/// Verifies that the SQLite parent directory is writable by the current process.
///
/// Parameters: `db_url` - SQLite connection string.
/// Returns: `Ok(())` when the directory is writable or not file-backed.
pub fn verify_sqlite_writable(db_url: &str) -> Result<()> {
    ensure_sqlite_parent_dir(db_url)?;
    let Some(db_path) = sqlite_path_from_url(db_url) else {
        return Ok(());
    };
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent == Path::new(".") {
        return Ok(());
    }

    let probe_path = parent.join(format!(".trueid-write-test-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&probe_path)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe_path);
            Ok(())
        }
        Err(err) => Err(anyhow::anyhow!(
            "database directory '{}' is not writable: {}. Ensure the mounted volume permissions allow writes for the container user.",
            parent.display(),
            err
        )),
    }
}

/// Resolves the migrations directory for the current runtime environment.
///
/// Prefers `TRUEID_MIGRATIONS_DIR` when set; otherwise uses the source-tree path
/// in development/tests and falls back to the container runtime path.
fn migrations_dir() -> PathBuf {
    resolve_migrations_dir(std::env::var("TRUEID_MIGRATIONS_DIR").ok().as_deref())
}

fn resolve_migrations_dir(env_override: Option<&str>) -> PathBuf {
    if let Some(path) = env_override.map(str::trim).filter(|path| !path.is_empty()) {
        return PathBuf::from(path);
    }
    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    if source_dir.is_dir() {
        source_dir
    } else {
        let runtime_dir = PathBuf::from(DEFAULT_RUNTIME_MIGRATIONS_DIR);
        if !runtime_dir.is_dir() {
            tracing::warn!(
                path = %runtime_dir.display(),
                "Runtime migrations directory does not exist; set TRUEID_MIGRATIONS_DIR explicitly if running outside the source tree"
            );
        }
        runtime_dir
    }
}

/// Extracts a local SQLite file path from a SQLite connection URL.
///
/// Parameters: `db_url` - SQLite URL, e.g. `sqlite:///app/data/net-identity.db?mode=rwc`.
/// Returns: `Some(path)` for file-backed SQLite URLs, otherwise `None`.
fn sqlite_path_from_url(db_url: &str) -> Option<PathBuf> {
    let rest = db_url.strip_prefix("sqlite:")?;
    let path_part = rest.split('?').next().unwrap_or(rest);
    if path_part.is_empty() || path_part == ":memory:" {
        return None;
    }
    if let Some(stripped) = path_part.strip_prefix("///") {
        return Some(PathBuf::from(format!("/{stripped}")));
    }
    if let Some(stripped) = path_part.strip_prefix("//") {
        return Some(PathBuf::from(stripped));
    }
    Some(PathBuf::from(path_part))
}

/// Creates the SQLite parent directory when the URL points to a file path.
///
/// Parameters: `db_url` - database URL used for initialization.
/// Returns: `Ok(())` when no directory is needed or it exists/was created.
fn ensure_sqlite_parent_dir(db_url: &str) -> Result<()> {
    let Some(db_path) = sqlite_path_from_url(db_url) else {
        return Ok(());
    };
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent == Path::new(".") {
        return Ok(());
    }
    std::fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create sqlite parent directory '{}' for DATABASE_URL '{}'",
            parent.display(),
            db_url
        )
    })?;
    Ok(())
}

/// Converts `SourceType` to a stable string for persistence.
///
/// Parameters: `source` - source variant.
/// Returns: string representation.
fn source_to_str(source: SourceType) -> &'static str {
    match source {
        SourceType::Radius => "Radius",
        SourceType::AdLog => "AdLog",
        SourceType::DhcpLease => "DhcpLease",
        SourceType::Manual => "Manual",
        SourceType::VpnAnyConnect => "vpn_anyconnect",
        SourceType::VpnGlobalProtect => "vpn_globalprotect",
        SourceType::VpnFortinet => "vpn_fortinet",
    }
}

/// Re-export for backwards compatibility.
pub use crate::model::source_from_str;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_mode_defaults_to_wal_and_rejects_unsafe_values() {
        assert_eq!(Journal::parse(None).unwrap(), Journal::Wal);
        assert_eq!(Journal::parse(Some("wal")).unwrap(), Journal::Wal);
        assert_eq!(Journal::parse(Some("DELETE")).unwrap(), Journal::Delete);
        for invalid in ["", "off", "memory", "wal; VACUUM"] {
            assert!(Journal::parse(Some(invalid)).is_err());
        }
    }

    #[tokio::test]
    async fn web_cannot_change_journal_and_engine_can_switch_back_offline() -> Result<()> {
        use sqlx::Connection;
        let path =
            std::env::temp_dir().join(format!("trueid-journal-{:032x}.db", rand::random::<u128>()));
        let mut conn = sqlx::SqliteConnection::connect_with(
            &sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .synchronous(sqlx::sqlite::SqliteSynchronous::Full),
        )
        .await?;
        sqlx::query("CREATE TABLE sample(id INTEGER)")
            .execute(&mut conn)
            .await?;
        Journal::Delete.configure(&mut conn, true).await?;
        assert!(Journal::Wal.configure(&mut conn, false).await.is_err());
        Journal::Delete.configure(&mut conn, false).await?;
        Journal::Wal.configure(&mut conn, true).await?;
        sqlx::query("INSERT INTO sample VALUES (42)")
            .execute(&mut conn)
            .await?;
        assert!(Journal::Delete.configure(&mut conn, false).await.is_err());
        Journal::Wal.configure(&mut conn, false).await?;
        Journal::Delete.configure(&mut conn, true).await?;
        conn.close().await?;
        let mut reopened = sqlx::SqliteConnection::connect_with(
            &sqlx::sqlite::SqliteConnectOptions::new().filename(&path),
        )
        .await?;
        assert_eq!(
            sqlx::query_scalar::<_, String>("PRAGMA journal_mode")
                .fetch_one(&mut reopened)
                .await?,
            "delete"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT id FROM sample")
                .fetch_one(&mut reopened)
                .await?,
            42
        );
        reopened.close().await?;
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn sqlite_path_absolute_triple_slash() {
        assert_eq!(
            sqlite_path_from_url("sqlite:///app/data/net-identity.db?mode=rwc"),
            Some(PathBuf::from("/app/data/net-identity.db"))
        );
    }

    #[test]
    fn sqlite_path_absolute_no_query() {
        assert_eq!(
            sqlite_path_from_url("sqlite:///data/test.db"),
            Some(PathBuf::from("/data/test.db"))
        );
    }

    #[test]
    fn sqlite_path_relative_double_slash() {
        assert_eq!(
            sqlite_path_from_url("sqlite://net-identity.db?mode=rwc"),
            Some(PathBuf::from("net-identity.db"))
        );
    }

    #[test]
    fn sqlite_path_relative_no_slashes() {
        assert_eq!(
            sqlite_path_from_url("sqlite:test.db"),
            Some(PathBuf::from("test.db"))
        );
    }

    #[test]
    fn sqlite_path_memory_returns_none() {
        assert_eq!(sqlite_path_from_url("sqlite::memory:"), None);
    }

    #[test]
    fn sqlite_path_empty_returns_none() {
        assert_eq!(sqlite_path_from_url("sqlite:"), None);
    }

    #[test]
    fn sqlite_path_not_sqlite_returns_none() {
        assert_eq!(sqlite_path_from_url("postgres://localhost/db"), None);
    }

    #[test]
    fn ensure_parent_creates_nested_dirs() {
        let base = std::env::temp_dir().join(format!("trueid-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let url = format!("sqlite:///{}/a/b/test.db?mode=rwc", base.display());

        ensure_sqlite_parent_dir(&url).unwrap();
        assert!(base.join("a/b").is_dir());

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn ensure_parent_existing_dir_is_ok() {
        let base = std::env::temp_dir().join(format!("trueid-test2-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let url = format!("sqlite:///{}/test.db", base.display());

        ensure_sqlite_parent_dir(&url).unwrap();

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn ensure_parent_memory_noop() {
        ensure_sqlite_parent_dir("sqlite::memory:").unwrap();
    }

    #[test]
    fn ensure_parent_relative_no_parent_noop() {
        ensure_sqlite_parent_dir("sqlite:test.db").unwrap();
    }

    #[tokio::test]
    async fn readiness_rechecks_live_history_and_write_access() {
        let db = init_db("sqlite::memory:").await.unwrap();
        db.check_ready().await.unwrap();
        for (damage, repair) in [
            (
                "UPDATE _sqlx_migrations SET success=0 WHERE version=2",
                "UPDATE _sqlx_migrations SET success=1 WHERE version=2",
            ),
            (
                "UPDATE _sqlx_migrations SET version=999 WHERE version=1",
                "UPDATE _sqlx_migrations SET version=1 WHERE version=999",
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(damage))
                .execute(db.pool())
                .await
                .unwrap();
            assert!(db.check_ready().await.is_err(), "accepted {damage}");
            sqlx::query(sqlx::AssertSqlSafe(repair))
                .execute(db.pool())
                .await
                .unwrap();
            db.check_ready().await.unwrap();
        }
        // query_only applies to one connection, not the whole pool.
        let mut conn = db.pool().acquire().await.unwrap();
        sqlx::query("PRAGMA query_only=ON")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(db.check_connection(&mut conn).await.is_err());
        sqlx::query("PRAGMA query_only=OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        db.check_connection(&mut conn).await.unwrap();
        drop(conn);
        sqlx::query("UPDATE _sqlx_migrations SET checksum=x'00' WHERE version=3")
            .execute(db.pool())
            .await
            .unwrap();
        assert!(db.check_ready().await.is_err());
    }

    #[tokio::test]
    async fn readiness_rejects_missing_critical_tables_despite_valid_version() {
        let db = init_db("sqlite::memory:").await.unwrap();
        sqlx::query("DROP TABLE publication_outbox")
            .execute(db.pool())
            .await
            .unwrap();
        assert!(db.check_ready().await.is_err());
    }

    #[test]
    fn migrations_dir_prefers_env_override() {
        assert_eq!(
            resolve_migrations_dir(Some("/tmp/custom-migrations")),
            PathBuf::from("/tmp/custom-migrations")
        );
    }

    #[test]
    fn migrations_dir_ignores_empty_env_override() {
        assert_eq!(
            resolve_migrations_dir(Some("")),
            resolve_migrations_dir(None)
        );
    }

    #[test]
    fn migrations_dir_without_override_points_to_migrations_dir() {
        let path = resolve_migrations_dir(None);
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("migrations")
        );
    }

    #[tokio::test]
    async fn set_config_sensitive_key_fails_closed_without_encryption_key() {
        let db = init_db("sqlite::memory:").await.expect("init failed");
        assert!(db.encryption_key_present().is_none());

        // Non-sensitive keys still work.
        db.set_config("sycope_host", "sycope.example.com")
            .await
            .expect("non-sensitive key must store without encryption key");

        // Sensitive keys fail closed.
        let err = db
            .set_config("sycope_pass", "super-secret")
            .await
            .expect_err("sensitive key must fail without encryption key");
        assert!(err.to_string().contains("plaintext"), "{err}");

        // And nothing was stored.
        let stored = db.get_config("sycope_pass").await.ok().flatten();
        assert!(stored.is_none(), "sensitive value must not be stored");
        db.close().await;
    }

    #[tokio::test]
    async fn init_db_creates_tables() {
        let base = std::env::temp_dir().join(format!("trueid-initdb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let db_path = base.join("init-test.db");
        let url = format!("sqlite:///{}?mode=rwc", db_path.display());

        let db = init_db(&url).await.expect("init_db should succeed");

        assert!(db_path.exists(), "DB file should exist after init");

        let tables: Vec<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
                .fetch_all(db.pool())
                .await
                .unwrap();

        let table_names: Vec<&str> = tables.iter().map(|t| t.0.as_str()).collect();
        assert!(
            table_names.contains(&"mappings"),
            "mappings table must exist"
        );
        assert!(table_names.contains(&"events"), "events table must exist");
        assert!(table_names.contains(&"users"), "users table must exist");
        assert!(
            table_names.contains(&"sessions"),
            "sessions table must exist"
        );
        assert!(table_names.contains(&"config"), "config table must exist");

        db.close().await;
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn init_db_creates_parent_dir_if_missing() {
        let base = std::env::temp_dir().join(format!("trueid-nested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let db_path = base.join("sub/dir/nested.db");
        let url = format!("sqlite:///{}?mode=rwc", db_path.display());

        let db = init_db(&url)
            .await
            .expect("init_db should create parent dirs");
        assert!(db_path.exists());

        db.close().await;
        std::fs::remove_dir_all(&base).ok();
    }

    // ── Phase 1: source_priority hierarchy ──

    async fn initial_priorities() -> impl Fn(SourceType) -> u8 {
        let db = init_db("sqlite::memory:").await.unwrap();
        let policy = db.source_policy().await.unwrap();
        move |source| policy.rule(source).priority
    }

    #[tokio::test]
    async fn test_source_priority_ordering() {
        let source_priority = initial_priorities().await;
        assert_eq!(source_priority(SourceType::Radius), 3);
        assert_eq!(source_priority(SourceType::AdLog), 2);
        assert_eq!(source_priority(SourceType::VpnAnyConnect), 2);
        assert_eq!(source_priority(SourceType::VpnGlobalProtect), 2);
        assert_eq!(source_priority(SourceType::VpnFortinet), 2);
        assert_eq!(source_priority(SourceType::DhcpLease), 1);
        assert_eq!(source_priority(SourceType::Manual), 0);
    }

    #[tokio::test]
    async fn test_source_priority_radius_wins_over_all() {
        let source_priority = initial_priorities().await;
        let radius = source_priority(SourceType::Radius);
        assert!(radius > source_priority(SourceType::AdLog));
        assert!(radius > source_priority(SourceType::VpnAnyConnect));
        assert!(radius > source_priority(SourceType::DhcpLease));
        assert!(radius > source_priority(SourceType::Manual));
    }

    #[tokio::test]
    async fn test_source_priority_vpn_equals_adlog() {
        let source_priority = initial_priorities().await;
        let adlog = source_priority(SourceType::AdLog);
        assert_eq!(adlog, source_priority(SourceType::VpnAnyConnect));
        assert_eq!(adlog, source_priority(SourceType::VpnGlobalProtect));
        assert_eq!(adlog, source_priority(SourceType::VpnFortinet));
    }

    // ── Phase 1: source_to_str / source_from_str round-trip ──

    #[test]
    fn test_source_roundtrip_all_variants() {
        let variants = [
            SourceType::Radius,
            SourceType::AdLog,
            SourceType::DhcpLease,
            SourceType::Manual,
            SourceType::VpnAnyConnect,
            SourceType::VpnGlobalProtect,
            SourceType::VpnFortinet,
        ];
        for src in variants {
            let s = source_to_str(src);
            let back = source_from_str(s);
            assert_eq!(
                back, src,
                "roundtrip failed for {:?} -> {:?} -> {:?}",
                src, s, back
            );
        }
    }

    #[test]
    fn test_source_from_str_unknown_falls_back_to_manual() {
        assert_eq!(source_from_str("Unknown"), SourceType::Manual);
        assert_eq!(source_from_str(""), SourceType::Manual);
        assert_eq!(source_from_str("syslog"), SourceType::Manual);
    }

    #[test]
    fn test_source_from_str_dhcp_legacy_alias() {
        assert_eq!(source_from_str("Dhcp"), SourceType::DhcpLease);
        assert_eq!(source_from_str("DhcpLease"), SourceType::DhcpLease);
    }

    // ── Phase 1: upsert_mapping priority resolution ──

    fn make_event(ip: &str, user: &str, source: SourceType, mac: Option<&str>) -> IdentityEvent {
        IdentityEvent {
            source,
            ip: ip.parse().expect("ip parse failed"),
            user: user.to_string(),
            timestamp: Utc::now(),
            raw_data: format!("event for {ip}"),
            mac: mac.map(|m| m.to_string()),
            confidence_score: 90,
        }
    }

    /// Reads the raw `user` column from the mappings table (the "winner"
    /// according to source priority), bypassing ip_sessions aggregation.
    async fn mapping_user(db: &Db, ip: &str) -> String {
        sqlx::query_scalar::<_, String>("SELECT user FROM mappings WHERE ip = ?")
            .bind(ip)
            .fetch_one(db.pool())
            .await
            .expect("mapping should exist")
    }

    #[tokio::test]
    async fn test_upsert_new_ip_creates_mapping() {
        let db = init_db("sqlite::memory:").await.unwrap();
        let event = make_event(
            "10.0.0.1",
            "alice",
            SourceType::Radius,
            Some("AA:BB:CC:DD:EE:01"),
        );
        db.upsert_mapping(event, Some("Cisco")).await.unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(mapping.source, SourceType::Radius);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "alice");
        assert_eq!(mapping.mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
        assert_eq!(mapping.vendor.as_deref(), Some("Cisco"));
        assert!(mapping.is_active);
    }

    #[tokio::test]
    async fn test_upsert_higher_priority_replaces_user_and_source() {
        let db = init_db("sqlite::memory:").await.unwrap();
        // DhcpLease (priority 1)
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "dhcp-user",
                SourceType::DhcpLease,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        // Radius (priority 3) should replace
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "radius-user",
                SourceType::Radius,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(mapping.source, SourceType::Radius);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "radius-user");
    }

    #[tokio::test]
    async fn test_upsert_lower_priority_keeps_existing_user_and_source() {
        let db = init_db("sqlite::memory:").await.unwrap();
        // Radius (priority 3)
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "radius-user",
                SourceType::Radius,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        // DhcpLease (priority 1) should NOT replace user/source
        db.upsert_mapping(
            make_event("10.0.0.1", "dhcp-user", SourceType::DhcpLease, None),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(mapping.source, SourceType::Radius);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "radius-user");
        assert!(
            mapping.is_active,
            "the live higher-priority session should remain active"
        );
    }

    #[tokio::test]
    async fn test_upsert_equal_priority_newer_replaces() {
        let db = init_db("sqlite::memory:").await.unwrap();
        // AdLog (priority 2)
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "ad-user",
                SourceType::AdLog,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        // VpnAnyConnect (priority 2) — equal priority, later observation
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "vpn-user",
                SourceType::VpnAnyConnect,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(mapping.source, SourceType::VpnAnyConnect);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "vpn-user");
    }

    #[tokio::test]
    async fn test_upsert_preserves_mac_when_new_is_none() {
        let db = init_db("sqlite::memory:").await.unwrap();
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "alice",
                SourceType::Radius,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            Some("Cisco"),
        )
        .await
        .unwrap();

        // Update with no MAC — should keep existing via COALESCE
        db.upsert_mapping(
            make_event("10.0.0.1", "alice", SourceType::Radius, None),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(
            mapping.mac.as_deref(),
            Some("AA:BB:CC:DD:EE:01"),
            "COALESCE should preserve existing MAC when new is NULL"
        );
        assert_eq!(
            mapping.vendor.as_deref(),
            Some("Cisco"),
            "COALESCE should preserve existing vendor when new is NULL"
        );
    }

    #[tokio::test]
    async fn test_upsert_lower_priority_preserves_mac_via_coalesce() {
        let db = init_db("sqlite::memory:").await.unwrap();
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "radius-user",
                SourceType::Radius,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            Some("Cisco"),
        )
        .await
        .unwrap();

        // Lower priority, no MAC — should still preserve via COALESCE
        db.upsert_mapping(
            make_event("10.0.0.1", "dhcp-user", SourceType::DhcpLease, None),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(mapping.mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
        assert_eq!(mapping.vendor.as_deref(), Some("Cisco"));
    }

    // ── Phase 1: multi-user session tracking ──

    #[tokio::test]
    async fn test_upsert_multi_user_flag() {
        let db = init_db("sqlite::memory:").await.unwrap();
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "alice",
                SourceType::AdLog,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert!(!mapping.multi_user, "single user should not be multi_user");

        // Different user on same IP via different source
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "bob",
                SourceType::Radius,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert!(mapping.multi_user, "two active users should set multi_user");
    }

    #[tokio::test]
    async fn test_upsert_records_event_in_events_table() {
        let db = init_db("sqlite::memory:").await.unwrap();
        db.upsert_mapping(
            make_event(
                "10.0.0.1",
                "alice",
                SourceType::Radius,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            None,
        )
        .await
        .unwrap();

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE ip = '10.0.0.1'")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(count, 1, "upsert_mapping should insert an audit event");
    }

    // ── Phase 1: full priority chain scenario ──

    #[tokio::test]
    async fn test_full_priority_chain_manual_dhcp_adlog_radius() {
        let db = init_db("sqlite::memory:").await.unwrap();

        // Manual (0) → DhcpLease (1) → AdLog (2) → Radius (3)
        // Each higher should replace the previous.
        db.upsert_mapping(
            make_event("10.0.0.1", "manual-user", SourceType::Manual, None),
            None,
        )
        .await
        .unwrap();
        let m = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(m.source, SourceType::Manual);

        db.upsert_mapping(
            make_event("10.0.0.1", "dhcp-user", SourceType::DhcpLease, None),
            None,
        )
        .await
        .unwrap();
        let m = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(m.source, SourceType::DhcpLease);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "dhcp-user");

        db.upsert_mapping(
            make_event("10.0.0.1", "ad-user", SourceType::AdLog, None),
            None,
        )
        .await
        .unwrap();
        let m = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(m.source, SourceType::AdLog);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "ad-user");

        db.upsert_mapping(
            make_event("10.0.0.1", "radius-user", SourceType::Radius, None),
            None,
        )
        .await
        .unwrap();
        let m = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(m.source, SourceType::Radius);
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "radius-user");

        // Now lower priority should not replace
        db.upsert_mapping(
            make_event("10.0.0.1", "manual-again", SourceType::Manual, None),
            None,
        )
        .await
        .unwrap();
        let m = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(
            m.source,
            SourceType::Radius,
            "Manual should not replace Radius"
        );
        assert_eq!(mapping_user(&db, "10.0.0.1").await, "radius-user");
    }
}

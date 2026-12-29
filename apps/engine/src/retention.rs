//! Retention policy executor for periodic table cleanup.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{Row, SqlitePool};
use tracing::{info, warn};
use trueid_common::db::{retention_utc_column, Db};

/// Retention policy row loaded from database.
#[derive(Debug, Clone)]
pub struct RetentionPolicy {
    pub id: i64,
    pub table_name: String,
    pub retention_days: i64,
    pub enabled: bool,
}

/// Outcome of a single retention policy execution.
#[derive(Debug, Clone, Serialize)]
pub struct RetentionResult {
    pub table_name: String,
    pub deleted: i64,
    pub status: String,
    pub message: Option<String>,
}

impl RetentionResult {
    /// Creates success result.
    ///
    /// Parameters: `table_name` - target table, `deleted` - deleted rows count.
    /// Returns: success result payload.
    pub fn ok(table_name: &str, deleted: i64) -> Self {
        Self {
            table_name: table_name.to_string(),
            deleted,
            status: "ok".to_string(),
            message: None,
        }
    }

    /// Creates skipped result.
    ///
    /// Parameters: `table_name` - target table, `message` - skip reason.
    /// Returns: skipped result payload.
    pub fn skipped(table_name: &str, message: &str) -> Self {
        Self {
            table_name: table_name.to_string(),
            deleted: 0,
            status: "skipped".to_string(),
            message: Some(message.to_string()),
        }
    }

    /// Creates error result.
    ///
    /// Parameters: `table_name` - target table, `message` - error message.
    /// Returns: error result payload.
    pub fn error(table_name: &str, message: &str) -> Self {
        Self {
            table_name: table_name.to_string(),
            deleted: 0,
            status: "error".to_string(),
            message: Some(message.to_string()),
        }
    }
}

static LEASE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Executes all retention policies in configured batches.
pub struct RetentionExecutor {
    pool: SqlitePool,
    vacuum_after_retention: bool,
}

impl RetentionExecutor {
    /// Creates retention executor from DB handle.
    ///
    /// Parameters: `db` - shared database handle.
    /// Returns: configured retention executor.
    pub async fn from_db(db: &Db) -> Self {
        let raw = db
            .get_config("vacuum_after_retention")
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let vacuum_after_retention = matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
        Self::new(db.pool().clone(), vacuum_after_retention)
    }

    /// Creates retention executor from pool and vacuum flag.
    ///
    /// Parameters: `pool` - sqlite pool, `vacuum_after_retention` - run VACUUM on large deletions.
    /// Returns: configured retention executor.
    pub fn new(pool: SqlitePool, vacuum_after_retention: bool) -> Self {
        Self {
            pool,
            vacuum_after_retention,
        }
    }

    /// Runs all enabled retention policies.
    ///
    /// Parameters: none.
    /// Returns: per-policy execution results.
    pub async fn run_all(&self) -> Option<Vec<RetentionResult>> {
        // Both scheduled and administrative runs use this process-wide lease.
        let _lease = LEASE.try_lock().ok()?;
        Some(self.run_all_at(Utc::now()).await)
    }

    #[cfg(test)]
    pub(crate) fn busy() -> bool {
        LEASE.try_lock().is_err()
    }

    async fn run_all_at(&self, now: DateTime<Utc>) -> Vec<RetentionResult> {
        let policies = match self.load_policies().await {
            Ok(v) => v,
            Err(e) => {
                return vec![RetentionResult::error(
                    "retention_policies",
                    &format!("failed to load policies: {e}"),
                )];
            }
        };
        let mut results = Vec::with_capacity(policies.len());
        let mut total_deleted = 0_i64;
        for policy in policies {
            if !policy.enabled {
                results.push(RetentionResult::skipped(&policy.table_name, "disabled"));
                continue;
            }
            let result = self.execute_policy(&policy, now).await;
            if result.status == "ok" {
                total_deleted += result.deleted;
            }
            results.push(result);
        }

        if self.vacuum_after_retention && total_deleted > 10_000 {
            info!(
                deleted = total_deleted,
                "Running VACUUM after retention cleanup"
            );
            let start = std::time::Instant::now();
            if let Err(e) = sqlx::query("VACUUM").execute(&self.pool).await {
                warn!(error = %e, "VACUUM after retention failed");
                results.push(RetentionResult::error("vacuum", "maintenance failed"));
            }
            info!(
                elapsed_ms = start.elapsed().as_millis(),
                "Retention maintenance finished"
            );
        }
        results
    }

    /// Loads configured retention policies.
    ///
    /// Parameters: none.
    /// Returns: enabled/disabled retention policies.
    async fn load_policies(&self) -> anyhow::Result<Vec<RetentionPolicy>> {
        let rows = sqlx::query(
            "SELECT id, table_name, retention_days, enabled
             FROM retention_policies
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(RetentionPolicy {
                id: row.try_get("id").unwrap_or_default(),
                table_name: row.try_get("table_name").unwrap_or_default(),
                retention_days: row.try_get("retention_days").unwrap_or(90),
                enabled: row.try_get("enabled").unwrap_or(true),
            });
        }
        Ok(out)
    }

    /// Executes a single retention policy with 1000-row batches.
    ///
    /// Parameters: `policy` - retention policy row.
    /// Returns: retention result for the policy.
    async fn execute_policy(
        &self,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> RetentionResult {
        let safe_table = policy.table_name.as_str();
        let Some(timestamp_col) = retention_utc_column(safe_table) else {
            return RetentionResult::skipped(safe_table, "unknown table");
        };
        let Some(cutoff) = chrono::Duration::try_days(policy.retention_days.max(1))
            .and_then(|duration| now.checked_sub_signed(duration))
        else {
            return RetentionResult::error(safe_table, "retention interval out of range");
        };

        let mut total_deleted = 0_i64;
        loop {
            let sql = format!(
                "DELETE FROM {safe_table} WHERE rowid IN (
                    SELECT rowid FROM {safe_table}
                    WHERE {timestamp_col} < strftime('%Y-%m-%dT%H:%M:%fZ', ?)
                    LIMIT 1000
                )"
            );
            let started = std::time::Instant::now();
            let result = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(cutoff)
                .execute(&self.pool)
                .await;
            match result {
                Ok(r) => {
                    let deleted = r.rows_affected() as i64;
                    total_deleted += deleted;
                    tracing::debug!(
                        table = safe_table,
                        deleted,
                        write_ms = started.elapsed().as_millis(),
                        "Retention batch"
                    );
                    if deleted < 1000 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                Err(e) => return RetentionResult::error(safe_table, &e.to_string()),
            }
        }

        let _ = sqlx::query(
            "UPDATE retention_policies
             SET last_run_at = ?, last_deleted_count = ?, updated_at = datetime('now')
             WHERE id = ?",
        )
        .bind(now)
        .bind(total_deleted)
        .bind(policy.id)
        .execute(&self.pool)
        .await;

        RetentionResult::ok(safe_table, total_deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retention_uses_a_fixed_boundary_across_formats_and_batches() {
        let db = trueid_common::db::init_db("sqlite::memory:").await.unwrap();
        let pool = db.pool();
        sqlx::query("UPDATE retention_policies SET retention_days = 1 WHERE table_name = 'events'")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n < 1001)
             INSERT INTO events (ip, user, source, timestamp, raw_data)
             SELECT '192.0.2.1', 'old', 'Manual', '2026-03-01T13:59:59.999+00:00', '' FROM seq",
        )
        .execute(pool)
        .await
        .unwrap();
        for seen in ["2026-03-01 14:00:00", "2026-03-01T15:00:00.001+01:00"] {
            sqlx::query("INSERT INTO events (ip, user, source, timestamp, raw_data) VALUES ('192.0.2.1', 'keep', 'Manual', ?, '')")
                .bind(seen).execute(pool).await.unwrap();
        }
        let executor = RetentionExecutor::new(pool.clone(), false);
        let results = executor
            .run_all_at("2026-03-02T14:00:00Z".parse().unwrap())
            .await;
        assert_eq!(
            results
                .iter()
                .find(|r| r.table_name == "events")
                .unwrap()
                .deleted,
            1001
        );
        let remaining: Vec<String> = sqlx::query_scalar("SELECT user FROM events")
            .fetch_all(pool)
            .await
            .unwrap();
        assert_eq!(remaining, ["keep", "keep"]);
    }

    /// Verifies retention run on empty migrated DB returns zero deletions.
    #[tokio::test]
    async fn test_retention_executor_empty_tables() {
        let db = trueid_common::db::init_db("sqlite::memory:")
            .await
            .expect("init db failed");
        let executor = RetentionExecutor::new(db.pool().clone(), false);
        let results = executor.run_all_at(Utc::now()).await;
        assert!(!results.is_empty(), "expected seeded retention policies");
        assert!(
            results
                .iter()
                .all(|r| r.status == "ok" && r.deleted == 0 || r.status == "skipped"),
            "unexpected retention results: {results:?}"
        );
    }
}

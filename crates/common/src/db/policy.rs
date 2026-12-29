//! Source priorities and defaults shared by both SQLite writers.
use super::{identity, source_to_str, Db};
use crate::model::SourceType::{
    self, AdLog, DhcpLease, Manual, Radius, VpnAnyConnect, VpnFortinet, VpnGlobalProtect,
};
use anyhow::{ensure, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;
use std::collections::HashMap;

const CORE: [SourceType; 4] = [Radius, AdLog, DhcpLease, Manual];
const VPN: [SourceType; 3] = [VpnAnyConnect, VpnGlobalProtect, VpnFortinet];

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceRule {
    pub name: SourceType,
    pub priority: u8,
    pub default_confidence: u8,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SourcePolicy {
    pub version: i64,
    sources: [SourceRule; 4],
    vpn: [SourceRule; 3],
}

/// Only the validated constructor is public. Omitted VPN settings in legacy
/// requests are inherited inside the write transaction, never from a cached GET.
pub struct SourcePolicyUpdate {
    sources: [SourceRule; 4],
    vpn: Option<[SourceRule; 3]>,
    version: Option<i64>,
}

fn validate<const N: usize>(rules: &[SourceRule; N], expected: [SourceType; N]) -> Result<()> {
    for name in expected {
        let rule = rules
            .iter()
            .find(|r| r.name == name)
            .context("each required source must appear exactly once in its group")?;
        ensure!(
            rule.priority <= 10 && rule.default_confidence <= 100,
            "priority must be 0..10 and default_confidence 0..100"
        );
    }
    Ok(())
}

impl SourcePolicyUpdate {
    pub fn parse(json: serde_json::Value) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            sources: [SourceRule; 4],
            vpn: Option<[SourceRule; 3]>,
            version: Option<i64>,
        }
        ensure!(
            !json.get("vpn").is_some_and(serde_json::Value::is_null)
                && !json.get("version").is_some_and(serde_json::Value::is_null),
            "vpn and version cannot be null"
        );
        let body: Request = serde_json::from_value(json).context("invalid source policy format")?;
        validate(&body.sources, CORE)?;
        if let Some(vpn) = &body.vpn {
            validate(vpn, VPN)?;
        }
        ensure!(body.version.is_none_or(|v| v > 0), "invalid policy version");
        Ok(Self {
            sources: body.sources,
            vpn: body.vpn,
            version: body.version,
        })
    }
}

impl SourcePolicy {
    pub fn rule(&self, name: SourceType) -> &SourceRule {
        self.sources
            .iter()
            .chain(&self.vpn)
            .find(|r| r.name == name)
            .expect("validated policy contains every source")
    }

    /// One statement gives GET and both writers a single committed snapshot.
    pub(super) async fn load(conn: &mut SqliteConnection) -> Result<Self> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT key, value FROM config WHERE key = 'identity_policy_version'
             OR key GLOB 'source_priority_*' OR key GLOB 'default_confidence_*'",
        )
        .fetch_all(conn)
        .await?;
        let values: HashMap<_, _> = rows.into_iter().collect();
        let read = |name| -> Result<SourceRule> {
            let suffix = source_to_str(name).to_ascii_lowercase();
            Ok(SourceRule {
                name,
                priority: values
                    .get(&format!("source_priority_{suffix}"))
                    .context("missing priority")?
                    .parse()?,
                default_confidence: values
                    .get(&format!("default_confidence_{suffix}"))
                    .context("missing confidence")?
                    .parse()?,
            })
        };
        let policy = Self {
            version: values
                .get("identity_policy_version")
                .context("missing policy version")?
                .parse()?,
            sources: [read(Radius)?, read(AdLog)?, read(DhcpLease)?, read(Manual)?],
            vpn: [
                read(VpnAnyConnect)?,
                read(VpnGlobalProtect)?,
                read(VpnFortinet)?,
            ],
        };
        validate(&policy.sources, CORE)?;
        validate(&policy.vpn, VPN)?;
        ensure!(policy.version >= 0, "invalid stored policy version");
        Ok(policy)
    }
}

async fn write_value(conn: &mut SqliteConnection, key: &str, value: i64) -> Result<()> {
    let result =
        sqlx::query("UPDATE config SET value = ?, updated_at = datetime('now') WHERE key = ?")
            .bind(value.to_string())
            .bind(key)
            .execute(conn)
            .await?;
    ensure!(
        result.rows_affected() == 1,
        "source policy write did not update one row"
    );
    Ok(())
}

impl Db {
    pub async fn source_policy(&self) -> Result<SourcePolicy> {
        SourcePolicy::load(&mut *self.pool.acquire().await?).await
    }

    pub(super) async fn activate_legacy_policy(&self) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let policy = SourcePolicy::load(&mut tx).await?;
        let rebuild = sqlx::query("DELETE FROM config WHERE key='rebuild_legacy_owners_44'")
            .execute(&mut *tx)
            .await?
            .rows_affected()
            != 0;
        if policy.version == 0 || rebuild {
            let cutoff = identity::session_cutoff(&mut tx, Utc::now()).await?;
            Self::reconcile_sessions(&mut tx, &cutoff, Some(&policy)).await?;
            if policy.version == 0 {
                write_value(&mut tx, "identity_policy_version", 1).await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// None means another administrator already replaced this version.
    pub async fn replace_source_policy(
        &self,
        update: SourcePolicyUpdate,
    ) -> Result<Option<SourcePolicy>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let old = SourcePolicy::load(&mut tx).await?;
        if update.version.is_some_and(|v| v != old.version) {
            tx.rollback().await?;
            return Ok(None);
        }
        let mut rerank = false;
        for rule in update.sources.iter().chain(update.vpn.iter().flatten()) {
            rerank |= old.rule(rule.name).priority != rule.priority;
            let suffix = source_to_str(rule.name).to_ascii_lowercase();
            write_value(
                &mut tx,
                &format!("source_priority_{suffix}"),
                rule.priority.into(),
            )
            .await?;
            write_value(
                &mut tx,
                &format!("default_confidence_{suffix}"),
                rule.default_confidence.into(),
            )
            .await?;
        }
        let version = old
            .version
            .checked_add(1)
            .context("policy version exhausted")?;
        write_value(&mut tx, "identity_policy_version", version).await?;
        let saved = SourcePolicy::load(&mut tx).await?;
        if rerank {
            let cutoff = identity::session_cutoff(&mut tx, Utc::now()).await?;
            Self::reconcile_sessions(&mut tx, &cutoff, Some(&saved)).await?;
        }
        tx.commit().await?;
        Ok(Some(saved))
    }
}

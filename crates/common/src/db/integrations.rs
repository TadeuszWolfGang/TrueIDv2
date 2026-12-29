//! Check only local configuration. Readiness must not contact integration servers.

use super::Db;
use crate::notification::ChannelConfig;
use anyhow::{anyhow, ensure, Result};

/// A fresh AES-GCM encryption of this non-secret marker lets web check its
/// key against the protected engine even before the first channel is saved.
pub const KEY_CHECK_HEADER: &str = "x-trueid-config-check";
pub const KEY_CHECK_MARKER: &str = "trueid/service-readiness/v1";

impl Db {
    /// Keep decoder errors (which may contain input values) out of logs,
    /// delivery records and administrative responses.
    pub fn decode_channel(&self, kind: &str, encrypted: &str) -> Result<ChannelConfig> {
        let config: ChannelConfig = self
            .decrypt_config_value(encrypted)
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .ok_or_else(|| anyhow!("Cannot read notification configuration"))?;
        ensure!(
            matches!(
                (kind, &config),
                ("email", ChannelConfig::Email { .. })
                    | ("slack", ChannelConfig::Slack { .. })
                    | ("teams", ChannelConfig::Teams { .. })
                    | ("webhook", ChannelConfig::Webhook { .. })
            ),
            "Notification configuration type mismatch"
        );
        Ok(config)
    }

    /// Check all enabled credentials in one SQLite snapshot, including
    /// channels with no rules and switches whose next poll is not yet due.
    pub async fn check_integrations(&self) -> Result<()> {
        let rows: Vec<(String, i64, String, String)> = sqlx::query_as(
            "SELECT 'notification', id, channel_type, config_enc
               FROM notification_channels WHERE enabled=1
             UNION ALL SELECT 'LDAP', id, '', COALESCE(bind_password_enc,'')
               FROM ldap_config WHERE enabled=1
             UNION ALL SELECT 'SNMP', id, '', community_encrypted
               FROM snmp_switches WHERE enabled=1
             UNION ALL SELECT 'firewall', id, '', COALESCE(password_enc,'')
               FROM firewall_targets WHERE enabled=1
             UNION ALL SELECT 'OIDC', id, '', client_secret_enc
               FROM oidc_config WHERE enabled=1 AND client_secret_enc<>''
             UNION ALL SELECT 'Sycope login', 1, '', COALESCE((SELECT value FROM config WHERE key='sycope_login'),'')
               FROM config WHERE key='sycope_enabled' AND value='true'
             UNION ALL SELECT 'Sycope password', 1, '', COALESCE((SELECT value FROM config WHERE key='sycope_pass'),'')
               FROM config WHERE key='sycope_enabled' AND value='true'",
        ).fetch_all(self.pool()).await
            .map_err(|_| anyhow!("Cannot load integration settings"))?;
        for (source, id, kind, encrypted) in rows {
            let readable = if source == "notification" {
                self.decode_channel(&kind, &encrypted).is_ok()
            } else {
                self.decrypt_config_value(&encrypted)
                    .is_ok_and(|value| !value.is_empty())
            };
            // Only a constant from the SELECT and a numeric ID, never a row name or value.
            ensure!(
                readable,
                "Cannot read enabled {source} settings (id {id}). Check configuration and CONFIG_ENCRYPTION_KEY"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{init_db, read_key, test_key_material};
    use std::ffi::OsStr;

    #[test]
    fn one_key_source_only_with_no_fallback_to_a_different_key() {
        let path = std::env::temp_dir().join(format!(
            "trueid-{}-{}.key",
            std::process::id(),
            rand::random::<u64>()
        ));
        let (expected, raw) = test_key_material();
        let direct = Some(OsStr::new(&raw));
        assert!(read_key(None, None).unwrap().is_none());
        assert_eq!(read_key(None, direct).unwrap(), Some(expected));
        let upper = raw.to_ascii_uppercase();
        assert_eq!(
            read_key(None, Some(OsStr::new(&upper))).unwrap(),
            Some(expected)
        );
        assert!(read_key(Some(&path), None).is_err());
        assert!(read_key(Some(&path), direct).is_err());
        for invalid in [
            "",
            &"ab".repeat(31),
            &"gg".repeat(32),
            &format!("{raw}\nextra"),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(read_key(Some(&path), None).is_err());
        }
        for suffix in ["", "\n", "\r\n"] {
            std::fs::write(&path, format!("{raw}{suffix}")).unwrap();
            assert_eq!(
                read_key(Some(&path), None).unwrap(),
                read_key(None, direct).unwrap()
            );
            assert!(read_key(Some(&path), direct).is_err());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn every_enabled_integration_must_be_readable_and_is_rechecked() {
        let mut db = init_db("sqlite::memory:").await.unwrap();
        let key = rand::random();
        db.encryption_key = Some(key);
        let secret = "private-fixture-value";
        let credential = db.encrypt_config_value(secret).unwrap();
        let other = Db::new(db.pool().clone(), None, Some(rand::random()));
        let foreign = other.encrypt_config_value(secret).unwrap();
        for (kind, setup, fix, disable) in [
            (
                "LDAP",
                "UPDATE ldap_config SET enabled=1,bind_password_enc=?",
                "UPDATE ldap_config SET bind_password_enc=?",
                "UPDATE ldap_config SET enabled=0",
            ),
            (
                "SNMP",
                "INSERT INTO snmp_switches(ip,name,community_encrypted) VALUES ('192.0.2.9','switch',?)",
                "UPDATE snmp_switches SET community_encrypted=?",
                "UPDATE snmp_switches SET enabled=0",
            ),
            (
                "firewall",
                "INSERT INTO firewall_targets(name,firewall_type,host,password_enc) VALUES ('target','panos','192.0.2.8',?)",
                "UPDATE firewall_targets SET password_enc=?",
                "UPDATE firewall_targets SET enabled=0",
            ),
            (
                "OIDC",
                "UPDATE oidc_config SET enabled=1,client_secret_enc=?",
                "UPDATE oidc_config SET client_secret_enc=?",
                "UPDATE oidc_config SET enabled=0",
            ),
            (
                "Sycope login",
                "INSERT INTO config(key,value) VALUES ('sycope_enabled','true'),('sycope_login',?1),('sycope_pass',?1)",
                "UPDATE config SET value=? WHERE key IN ('sycope_login','sycope_pass')",
                "UPDATE config SET value='false' WHERE key='sycope_enabled'",
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(setup))
                .bind(&foreign)
                .execute(db.pool())
                .await
                .unwrap();
            let error = db.check_ready().await.unwrap_err().to_string();
            assert!(error.contains(kind));
            assert!(!error.contains(&foreign) && !error.contains(secret));
            sqlx::query(sqlx::AssertSqlSafe(fix))
                .bind(&credential)
                .execute(db.pool())
                .await
                .unwrap();
            db.check_ready().await.unwrap();
            db.encryption_key = None;
            assert!(db.check_ready().await.is_err());
            sqlx::query(sqlx::AssertSqlSafe(disable))
                .execute(db.pool())
                .await
                .unwrap();
            db.check_ready().await.unwrap();
            db.encryption_key = Some(key);
        }
    }

    #[tokio::test]
    async fn channel_type_json_and_secrets_are_checked_without_echoing_input() {
        let mut db = init_db("sqlite::memory:").await.unwrap();
        db.encryption_key = Some(rand::random());
        let raw = r#"{"type":"webhook","url":"https://example.test/secret-path?token=hidden"}"#;
        let stored = db.encrypt_config_value(raw).unwrap();
        let channel = db.decode_channel("webhook", &stored).unwrap();
        assert_eq!(channel.summary(), "Webhook configured");
        let bad = db
            .encrypt_config_value(r#"{"type":"secret-path"}"#)
            .unwrap();
        let err = db.decode_channel("webhook", &bad).unwrap_err();
        assert!(!format!("{err:#}").contains("secret-path"));
        sqlx::query("INSERT INTO notification_channels(name,channel_type,config_enc) VALUES ('secret-path','webhook',?)")
            .bind(&bad).execute(db.pool()).await.unwrap();
        for broken in [bad.as_str(), raw, "enc:bad"] {
            sqlx::query("UPDATE notification_channels SET config_enc=?")
                .bind(broken)
                .execute(db.pool())
                .await
                .unwrap();
            let failure = db.check_ready().await.unwrap_err().to_string();
            assert!(failure.contains("notification") && !failure.contains("secret-path"));
        }
        sqlx::query("UPDATE notification_channels SET config_enc=?, channel_type='email'")
            .bind(stored)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(db.check_ready().await.is_err());
        sqlx::query("UPDATE notification_channels SET channel_type='webhook'")
            .execute(db.pool())
            .await
            .unwrap();
        db.check_ready().await.unwrap();
        db.encryption_key = Some(rand::random());
        assert!(db.check_ready().await.is_err());
        sqlx::query("UPDATE notification_channels SET enabled=0")
            .execute(db.pool())
            .await
            .unwrap();
        db.check_ready().await.unwrap();
    }
}

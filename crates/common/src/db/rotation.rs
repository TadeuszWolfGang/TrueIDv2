//! Offline rotation of standalone SQLite snapshots. Never migrate the live file.
use super::{
    check_history, decrypt_value, encrypt_value, migrations_dir, read_key, SCHEMA_VERSION,
};
use crate::db_auth::sha256_hex;
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::{Connection, SqliteConnection};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

pub(super) const MARKER: &str = "__trueid_data_key_check";
const PROOF: &str = "trueid/data-key/v1";

// Only constants from this inventory are interpolated as SQL identifiers.
const FIELDS: &[(&str, &str)] = &[
    ("config", "value"),
    ("ldap_config", "bind_password_enc"),
    ("snmp_switches", "community_encrypted"),
    ("firewall_targets", "password_enc"),
    ("notification_channels", "config_enc"),
    ("oidc_config", "client_secret_enc"),
    ("users", "totp_secret_enc"),
    ("users", "totp_backup_codes_enc"),
];

pub(super) fn key_id(key: &[u8; 32]) -> String {
    Sha256::digest(key)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(super) async fn check_marker(
    conn: &mut SqliteConnection,
    key: Option<&[u8; 32]>,
) -> Result<bool> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM config WHERE key=?")
        .bind(MARKER)
        .fetch_optional(conn)
        .await?;
    if let Some(value) = value {
        let key = key.context("Rotated database requires a data key")?;
        ensure!(
            decrypt_value(key, &value).as_deref().ok() == Some(PROOF),
            "Incorrect data key for rotated database"
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

fn load(path: &Path) -> Result<[u8; 32]> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file(), "Expected a regular key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "Key file must be private"
        );
    }
    read_key(Some(path), None)?.context("Missing data key")
}

fn standalone(path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        ensure!(
            !Path::new(&name).try_exists()?,
            "Use a standalone snapshot without journal files"
        );
    }
    Ok(())
}

#[derive(serde::Serialize)]
pub struct Report {
    pub key_id: String,
    pub values: usize,
    pub legacy: usize,
    pub channels_updated: u64,
}

struct Scan {
    report: Report,
    // This digest of the *decrypted* contents must never leave the process.
    digest: [u8; 32],
    marked: bool,
}

async fn validate(conn: &mut SqliteConnection) -> Result<()> {
    sqlx::query("PRAGMA trusted_schema=OFF")
        .execute(&mut *conn)
        .await?;
    let result: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut *conn)
        .await?;
    ensure!(result == ["ok"], "SQLite integrity check failed");
    let migrations = sqlx::migrate::Migrator::new(migrations_dir().as_path()).await?;
    ensure!(
        migrations.iter().map(|m| m.version).eq(1..=SCHEMA_VERSION),
        "Missing migrations"
    );
    let checksums: Vec<_> = migrations.iter().map(|m| m.checksum.to_vec()).collect();
    check_history(conn, &checksums).await
}

async fn scan(
    conn: &mut SqliteConnection,
    key: &[u8; 32],
    next: Option<&[u8; 32]>,
) -> Result<Scan> {
    let marked = check_marker(conn, Some(key)).await?;
    let mut report = Report {
        key_id: key_id(key),
        values: 0,
        legacy: 0,
        channels_updated: 0,
    };
    let mut authenticated = marked;
    let mut digest = Sha256::new();
    for (index, &(table, column)) in FIELDS.iter().enumerate() {
        let label = if table == "config" { "key" } else { "''" };
        let select = format!(
            "SELECT rowid, {label}, {column} FROM {table}
            WHERE {column} IS NOT NULL AND {column} <> '' AND rowid >= ?
            ORDER BY rowid LIMIT 128"
        );
        let update = format!("UPDATE {table} SET {column}=? WHERE rowid=?");
        let mut cursor = Some(i64::MIN);
        while let Some(first) = cursor {
            let rows: Vec<(i64, String, String)> =
                sqlx::query_as(sqlx::AssertSqlSafe(select.as_str()))
                    .bind(first)
                    .fetch_all(&mut *conn)
                    .await?;
            if rows.is_empty() {
                break;
            }
            for (id, name, stored) in rows {
                cursor = id.checked_add(1);
                if table == "config"
                    && (name == MARKER
                        || (!super::SENSITIVE_CONFIG_KEYS.contains(&name.as_str())
                            && !stored.starts_with("enc:")))
                {
                    continue;
                }
                let plain = if stored.starts_with("enc:") {
                    let plain = decrypt_value(key, &stored)
                        .with_context(|| format!("Cannot verify {table}.{column}"))?;
                    authenticated = true;
                    plain
                } else {
                    ensure!(
                        matches!(table, "config" | "oidc_config"),
                        "Unexpected plaintext in {table}.{column}"
                    );
                    stored.clone()
                };
                report.values += 1;
                report.legacy += usize::from(!stored.starts_with("enc:v1:"));
                digest.update([index as u8]);
                digest.update(id.to_le_bytes());
                for field in [&name, &plain] {
                    digest.update((field.len() as u64).to_le_bytes());
                    digest.update(field.as_bytes());
                }
                if let Some(new) = next {
                    let replacement = encrypt_value(new, &plain)?;
                    let affected = sqlx::query(sqlx::AssertSqlSafe(update.as_str()))
                        .bind(&replacement)
                        .bind(id)
                        .execute(&mut *conn)
                        .await?
                        .rows_affected();
                    ensure!(affected == 1, "Unexpected row count");
                    if table == "notification_channels" {
                        // Never re-enable delivery to a recipient edited since enqueue.
                        report.channels_updated += sqlx::query(
                            "UPDATE publication_outbox SET target_hash=?
                            WHERE destination='channel' AND target_id=? AND target_hash=?",
                        )
                        .bind(sha256_hex(&replacement))
                        .bind(id)
                        .bind(sha256_hex(&stored))
                        .execute(&mut *conn)
                        .await?
                        .rows_affected();
                    }
                }
            }
        }
    }
    ensure!(
        authenticated,
        "No encrypted value available to verify the source key"
    );
    Ok(Scan {
        report,
        digest: digest.finalize().into(),
        marked,
    })
}

async fn inspect(path: &Path, key: &[u8; 32]) -> Result<Scan> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "Expected a regular snapshot"
    );
    standalone(path)?;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .immutable(true);
    let mut conn = SqliteConnection::connect_with(&options).await?;
    validate(&mut conn).await?;
    let result = scan(&mut conn, key, None).await?;
    conn.close().await?;
    Ok(result)
}

pub async fn verify_snapshot(source: &Path, key_file: &Path) -> Result<Report> {
    Ok(inspect(source, &load(key_file)?).await?.report)
}

// Private scratch directory on the destination filesystem. A hard interruption
// can leave this directory behind, but cannot publish an incomplete database.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub async fn rotate_snapshot(
    source: &Path,
    target: &Path,
    old_file: &Path,
    new_file: &Path,
) -> Result<Report> {
    let old = load(old_file)?;
    let new = load(new_file)?;
    ensure!(key_id(&old) != key_id(&new), "Expected two different keys");
    ensure!(
        fs::symlink_metadata(source)?.is_file(),
        "Expected a regular snapshot"
    );
    standalone(source)?;
    ensure!(!target.try_exists()?, "Destination already exists");
    standalone(target)?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = parent.join(format!(".rotation-{:032x}", rand::random::<u128>()));
    let mut builder = fs::DirBuilder::new();
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        builder.mode(0o700);
        options.mode(0o600);
    }
    builder.create(&dir)?;
    let scratch = Scratch(dir);
    let stage = scratch.0.join("stage.db");
    {
        let mut file = options.write(true).create_new(true).open(&stage)?;
        std::io::copy(&mut File::open(source)?, &mut file)?;
    }
    standalone(source)?;
    let options = SqliteConnectOptions::new()
        .filename(&stage)
        .journal_mode(SqliteJournalMode::Delete);
    let mut conn = SqliteConnection::connect_with(&options).await?;
    validate(&mut conn).await?;
    sqlx::query("PRAGMA secure_delete=ON")
        .execute(&mut conn)
        .await?;
    let mut tx = conn.begin().await?;
    let before = scan(&mut tx, &old, Some(&new)).await?;
    sqlx::query("INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
       .bind(MARKER).bind(encrypt_value(&new,PROOF)?).execute(&mut *tx).await?;
    tx.commit().await?;
    conn.close().await?;
    let mut after = inspect(&stage, &new).await?;
    ensure!(
        after.marked
            && after.report.legacy == 0
            && before.digest == after.digest
            && before.report.values == after.report.values,
        "Decrypted snapshot verification failed"
    );
    File::open(&stage)?.sync_all()?;
    standalone(target)?;
    fs::hard_link(&stage, target)?; // atomic, no replace
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    after.report.channels_updated = before.report.channels_updated;
    Ok(after.report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{init_db_with_key, test_key_material};
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit};
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    fn legacy(key: &[u8; 32]) -> String {
        let nonce = rand::random::<[u8; 12]>();
        let cipher = Aes256Gcm::new(key.into());
        let mut bytes = nonce.to_vec();
        bytes.extend(cipher.encrypt((&nonce).into(), &b"fixture"[..]).unwrap());
        format!("enc:{}", STANDARD.encode(bytes))
    }

    #[test]
    fn header_is_authenticated_and_legacy_is_readable() -> Result<()> {
        let key = rand::random();
        assert_eq!(decrypt_value(&key, &legacy(&key))?, "fixture");
        let value = encrypt_value(&key, "fixture")?;
        assert_eq!(decrypt_value(&key, &value)?, "fixture");
        let stripped = format!("enc:{}", value.rsplit(':').next().unwrap());
        for bad in [
            stripped,
            value.replace(":v1:", ":v2:"),
            value.replace(&key_id(&key), &key_id(&rand::random())),
            format!("{}{}", super::super::envelope(&key), &legacy(&key)[4..]),
            "enc:abc".to_string(),
        ] {
            assert!(decrypt_value(&key, &bad).is_err());
        }
        Ok(())
    }

    fn work() -> Result<Scratch> {
        let dir = std::env::temp_dir().join(format!("rotation-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir)?;
        for file in ["old", "new", "other"] {
            let path = dir.join(file);
            let (_, hex) = test_key_material();
            fs::write(&path, hex)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(Scratch(dir))
    }

    #[tokio::test]
    async fn rotate_every_field_twice_and_keep_pending_recipients() -> Result<()> {
        let work = work()?;
        let path = |name: &str| work.0.join(name);
        let (source, target, old, new) = (path("source"), path("target"), path("old"), path("new"));
        let original_key = load(&old)?;
        let db = init_db_with_key(
            &format!("sqlite://{}?mode=rwc", source.display()),
            Some(original_key),
        )
        .await?;
        let cipher = legacy(&original_key);
        db.set_config("sycope_login", "account").await?;
        for query in [
            "INSERT OR REPLACE INTO config(key,value) VALUES('sycope_pass',?)",
            "UPDATE ldap_config SET bind_password_enc=?",
            "INSERT INTO snmp_switches(ip,name,enabled,community_encrypted) VALUES('192.0.2.1','s',0,?)",
            "INSERT INTO firewall_targets(name,firewall_type,host,enabled,password_enc) VALUES('f','panos','192.0.2.2',0,?)",
            "INSERT INTO notification_channels(name,channel_type,enabled,config_enc) VALUES('c','email',0,?)",
            "INSERT INTO users(username,password_hash,totp_secret_enc,totp_backup_codes_enc,totp_last_timestep) VALUES('test','hash',?1,?1,42)"
        ] {
            sqlx::query(query).bind(&cipher).execute(db.pool()).await?;
        }
        sqlx::query("UPDATE oidc_config SET client_secret_enc='legacy-oidc'")
            .execute(db.pool())
            .await?;
        sqlx::query(
            "INSERT INTO publication_outbox(destination,target_id,target_hash,payload,created_at)
            VALUES('channel',1,?1,'{}',datetime('now')),('channel',1,'stale','{}',datetime('now')),
            ('webhook',1,?1,'{}',datetime('now'))",
        )
        .bind(sha256_hex(&cipher))
        .execute(db.pool())
        .await?;
        db.pool().close().await;
        let original = fs::read(&source)?;
        let before = verify_snapshot(&source, &old).await?;
        assert_eq!((before.values, before.legacy), (9, 8));
        let report = rotate_snapshot(&source, &target, &old, &new).await?;
        assert_eq!(
            (report.values, report.legacy, report.channels_updated),
            (9, 0, 1)
        );
        assert_eq!(fs::read(&source)?, original);
        assert!(verify_snapshot(&target, &old).await.is_err());
        assert!(rotate_snapshot(&source, &target, &old, &new).await.is_err());
        let next = path("next");
        rotate_snapshot(&target, &next, &new, &path("other")).await?;
        let url = format!("sqlite://{}", next.display());
        assert!(init_db_with_key(&url, Some(load(&new)?)).await.is_err());
        assert!(init_db_with_key(&url, None).await.is_err());
        let db = init_db_with_key(&url, Some(load(&path("other"))?)).await?;
        assert!(db.set_config(MARKER, "").await.is_err());
        assert_eq!(
            db.get_config("sycope_pass").await?.as_deref(),
            Some("fixture")
        );
        let stored: String = sqlx::query_scalar("SELECT config_enc FROM notification_channels")
            .fetch_one(db.pool())
            .await?;
        let hashes: Vec<String> =
            sqlx::query_scalar("SELECT target_hash FROM publication_outbox ORDER BY seq")
                .fetch_all(db.pool())
                .await?;
        assert_eq!(
            hashes,
            [
                sha256_hex(&stored),
                "stale".to_string(),
                sha256_hex(&cipher)
            ]
        );
        let user: (String, i64) =
            sqlx::query_as("SELECT password_hash,totp_last_timestep FROM users")
                .fetch_one(db.pool())
                .await?;
        assert_eq!(user, ("hash".to_string(), 42));
        db.pool().close().await;
        Ok(())
    }

    #[tokio::test]
    async fn refuse_post_commit_value_loss_and_unauthenticated_source() -> Result<()> {
        let work = work()?;
        let path = |name: &str| work.0.join(name);
        let (source, target, old, new) = (path("source"), path("target"), path("old"), path("new"));
        let original_key = load(&old)?;
        let url = format!("sqlite://{}?mode=rwc", source.display());
        let db = init_db_with_key(&url, Some(original_key)).await?;
        db.pool().close().await;
        assert!(rotate_snapshot(&source, &target, &old, &new).await.is_err());
        let db = init_db_with_key(&url, Some(original_key)).await?;
        db.set_config("sycope_login", "account").await?;
        db.set_config("sycope_pass", "fixture").await?;
        // Simulate two valid new envelopes with different plaintext than the
        // source. Authentication and row counts alone cannot detect this.
        sqlx::query(
            "CREATE TRIGGER duplicate_login AFTER INSERT ON config
            BEGIN UPDATE config SET value=(SELECT value FROM config WHERE key='sycope_login')
            WHERE key='sycope_pass'; END",
        )
        .execute(db.pool())
        .await?;
        db.pool().close().await;
        let error = rotate_snapshot(&source, &target, &old, &new)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("verification failed"));
        assert!(!target.exists());
        Ok(())
    }

    #[tokio::test]
    async fn wrong_key_and_late_transaction_failure_leave_original_and_allow_retry() -> Result<()> {
        let work = work()?;
        let path = |name: &str| work.0.join(name);
        let (source, target, old, new) = (path("source"), path("target"), path("old"), path("new"));
        let original_key = load(&old)?;
        let url = format!("sqlite://{}?mode=rwc", source.display());
        let db = init_db_with_key(&url, Some(original_key)).await?;
        db.set_config("sycope_login", "login").await?;
        sqlx::query("UPDATE oidc_config SET client_secret_enc=?")
            .bind(legacy(&original_key))
            .execute(db.pool())
            .await?;
        // Simulate an interrupted write after the config row has been changed.
        sqlx::query("CREATE TRIGGER stop_write BEFORE UPDATE ON oidc_config BEGIN SELECT RAISE(ABORT,'interrupt'); END").execute(db.pool()).await?;
        db.pool().close().await;
        let original = fs::read(&source)?;
        assert!(rotate_snapshot(&source, &target, &path("other"), &new)
            .await
            .is_err());
        assert!(rotate_snapshot(&source, &target, &old, &old).await.is_err());
        let error = rotate_snapshot(&source, &target, &old, &new)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("interrupt"));
        assert!(!target.exists());
        assert_eq!(fs::read(&source)?, original);
        let db = init_db_with_key(&url, Some(original_key)).await?;
        sqlx::query("DROP TRIGGER stop_write")
            .execute(db.pool())
            .await?;
        db.pool().close().await;
        fs::write(path("source-wal"), "pending")?;
        assert!(rotate_snapshot(&source, &target, &old, &new).await.is_err());
        fs::remove_file(path("source-wal"))?;
        rotate_snapshot(&source, &target, &old, &new).await?;
        assert_eq!(verify_snapshot(&target, &new).await?.values, 2);
        Ok(())
    }
}

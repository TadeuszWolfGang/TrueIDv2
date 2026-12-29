//! Exercise real on-disk databases, including upgrades from the pre-TTL schema.
use chrono::{DateTime, Utc};
use sqlx::{migrate::Migrator, SqlitePool};
use std::path::{Path, PathBuf};
use trueid_common::db::{init_db, Db, MappingDecision, SourcePolicyUpdate};
use trueid_common::model::{IdentityEvent, SourceType};
use trueid_common::windows::{Kind, Observation};

struct TestFile(PathBuf);

impl TestFile {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("trueid-ttl-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn url(&self) -> String {
        format!("sqlite://{}/test.db?mode=rwc", self.0.display())
    }
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn wal_readers_keep_their_snapshot_while_other_connections_commit() {
    let file = TestFile::new();
    let engine = init_db(&file.url()).await.unwrap();
    let web = trueid_common::db::open_web_db(&file.url(), None)
        .await
        .unwrap();
    for db in [&engine, &web] {
        let _first = db.pool().acquire().await.unwrap();
        let mut additional = db.pool().acquire().await.unwrap();
        let (mode, sync, wait, limit): (String, i64, i64, i64) = sqlx::query_as(
            "SELECT journal_mode, synchronous, timeout, journal_size_limit
             FROM pragma_journal_mode, pragma_synchronous, pragma_busy_timeout,
                  pragma_journal_size_limit",
        )
        .fetch_one(&mut *additional)
        .await
        .unwrap();
        assert_eq!((mode.as_str(), sync, wait), ("wal", 2, 5000));
        assert_eq!(limit, 16 * 1024 * 1024);
    }
    let mut snapshot = web.pool().begin().await.unwrap();
    const READ: &str = "SELECT value FROM config WHERE key='stale_ttl_minutes'";
    let old: String = sqlx::query_scalar(READ)
        .fetch_one(&mut *snapshot)
        .await
        .unwrap();
    engine.set_config("stale_ttl_minutes", "17").await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>(READ)
            .fetch_one(&mut *snapshot)
            .await
            .unwrap(),
        old
    );
    snapshot.commit().await.unwrap();
    assert_eq!(
        web.get_config("stale_ttl_minutes")
            .await
            .unwrap()
            .as_deref(),
        Some("17")
    );
    web.pool().close().await;
    engine.pool().close().await;
}

fn clock() -> DateTime<Utc> {
    "2026-03-02T14:00:00.500Z".parse().unwrap()
}

async fn insert_pair(pool: &SqlitePool, ip: &str, seen: &str) {
    sqlx::query(
        "INSERT INTO mappings(ip, user, source, confidence, last_seen) VALUES (?, 'alice', 'Radius', 90, ?)",
    )
    .bind(ip)
    .bind(seen)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ip_sessions(ip, user, source, session_start, last_seen) VALUES (?, 'alice', 'Radius', ?, ?)",
    )
    .bind(ip)
    .bind(seen)
    .bind(seen)
    .execute(pool)
    .await
    .unwrap();
}

async fn states(db: &Db, ip: &str) -> (bool, bool) {
    sqlx::query_as(
        "SELECT m.is_active, s.is_active FROM mappings m JOIN ip_sessions s USING(ip) WHERE m.ip = ?",
    )
    .bind(ip)
    .fetch_one(db.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn expiration_upgrades_mixed_timestamps_and_observes_exact_ttl() {
    let file = TestFile::new();
    let pool = SqlitePool::connect(&file.url()).await.unwrap();
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    Migrator::new(migrations.as_path())
        .await
        .unwrap()
        .run_to(31, &pool)
        .await
        .unwrap();
    let cases = [
        ("192.0.2.1", "2026-03-02T13:40:00+00:00", false),
        ("192.0.2.2", "2026-03-02 13:40:00", false),
        ("192.0.2.3", "2026-03-01T13:00:00Z", false),
        ("192.0.2.4", "2026-03-02T13:55:00.501Z", true),
        ("192.0.2.5", "2026-03-02 13:55:00.500", false),
        ("192.0.2.6", "2026-03-02T13:55:00.499000000+00:00", false),
        ("192.0.2.7", "2026-03-02T14:55:00.500+01:00", false),
        ("192.0.2.8", "2026-03-02 13:55:01", true),
    ];
    for (ip, seen, _) in cases {
        insert_pair(&pool, ip, seen).await;
    }
    pool.close().await;

    let db = init_db(&file.url()).await.unwrap();
    let count = db.deactivate_stale_at(5, clock()).await.unwrap();
    for (ip, seen, active) in cases {
        assert_eq!(states(&db, ip).await, (active, active), "{seen}");
    }
    assert_eq!(count, 6);
    assert_eq!(db.deactivate_stale_at(5, clock()).await.unwrap(), 0);
    db.close().await;
    let db = init_db(&file.url()).await.unwrap();
    assert_eq!(db.get_active_mappings().await.unwrap().len(), 2);
    db.close().await;
}

#[tokio::test]
async fn expiration_crosses_midnight_and_handles_legacy_mappings_without_sessions() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let now = "2026-03-03T00:02:00.250Z".parse().unwrap();
    insert_pair(db.pool(), "192.0.2.1", "2026-03-02 23:57:00.251").await;
    insert_pair(db.pool(), "192.0.2.2", "2026-03-02T23:57:00.250Z").await;
    insert_pair(db.pool(), "192.0.2.3", "invalid").await;
    sqlx::query(
        "INSERT INTO mappings(ip, user, source, confidence, last_seen) VALUES
         ('192.0.2.4', 'old', 'Manual', 90, '2026-03-02T23:40:00Z'),
         ('192.0.2.5', 'new', 'Manual', 90, '2026-03-02 23:59:59')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    assert_eq!(db.deactivate_stale_at(5, now).await.unwrap(), 3);
    assert_eq!(states(&db, "192.0.2.1").await, (true, true));
    assert_eq!(states(&db, "192.0.2.2").await, (false, false));
    assert_eq!(states(&db, "192.0.2.3").await, (false, false));
    assert!(
        !db.get_mapping("192.0.2.4")
            .await
            .unwrap()
            .unwrap()
            .is_active
    );
    assert!(
        db.get_mapping("192.0.2.5")
            .await
            .unwrap()
            .unwrap()
            .is_active
    );
    db.close().await;
}

#[tokio::test]
async fn expiration_rolls_back_sessions_if_mapping_update_fails() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let ip = "192.0.2.1";
    insert_pair(db.pool(), ip, "2026-03-02T13:40:00Z").await;
    sqlx::query(
        "CREATE TRIGGER stop_mapping BEFORE UPDATE OF is_active ON mappings
         BEGIN SELECT RAISE(ABORT, 'injected update failure'); END",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let err = db.deactivate_stale_at(5, clock()).await.unwrap_err();
    assert!(err.to_string().contains("injected update failure"));
    let reader = SqlitePool::connect(&file.url()).await.unwrap();
    let reader = Db::new(reader, None, None);
    assert_eq!(states(&reader, ip).await, (true, true));
    sqlx::query("DROP TRIGGER stop_mapping")
        .execute(db.pool())
        .await
        .unwrap();
    assert_eq!(db.deactivate_stale_at(5, clock()).await.unwrap(), 1);
    assert_eq!(states(&reader, ip).await, (false, false));
    reader.close().await;
    db.close().await;
}

#[tokio::test]
async fn expiration_allows_fresh_lower_priority_identity_and_restarts_session() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let ip = "192.0.2.1";
    insert_pair(db.pool(), ip, "2026-03-02 13:30:00").await;
    assert_eq!(db.deactivate_stale_at(5, clock()).await.unwrap(), 1);
    let mut event = IdentityEvent {
        ip: ip.parse().unwrap(),
        user: "bob".into(),
        source: SourceType::Manual,
        timestamp: clock(),
        mac: None,
        confidence_score: 80,
        raw_data: String::new(),
    };
    db.upsert_mapping_at(event.clone(), None, clock())
        .await
        .unwrap();
    let live = db.get_active_mappings().await.unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].current_users, ["bob"]);
    assert_eq!(live[0].source, SourceType::Manual);

    event.user = "alice".into();
    event.source = SourceType::Radius;
    db.upsert_mapping_at(event, None, clock()).await.unwrap();
    let started: DateTime<Utc> =
        sqlx::query_scalar("SELECT session_start FROM ip_sessions WHERE ip = ? AND user = 'alice'")
            .bind(ip)
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(started, clock());
    db.close().await;
}

#[tokio::test]
async fn expiration_promotes_a_survivor_without_inheriting_old_metadata() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let ip = "192.0.2.9";
    insert_pair(db.pool(), ip, "2026-03-02 13:30:00").await;
    // Simulate older sessions without vendor or confidence and an outdated flag.
    sqlx::query(
        "INSERT INTO ip_sessions(ip, user, source, last_seen) VALUES
         (?, 'bob', 'AdLog', '2026-03-02 13:57:00'),
         (?, 'carol', 'Manual', '2026-03-02T13:59:00Z')",
    )
    .bind(ip)
    .bind(ip)
    .execute(db.pool())
    .await
    .unwrap();
    assert_eq!(db.deactivate_stale_at(5, clock()).await.unwrap(), 0);
    let mapping = db.get_mapping(ip).await.unwrap().unwrap();
    assert!(mapping.multi_user);
    assert_eq!(mapping.current_users.len(), 2);
    assert_eq!(mapping.source, trueid_common::model::SourceType::AdLog);
    assert_eq!(mapping.confidence_score, 0);
    assert_eq!(mapping.last_seen.to_rfc3339(), "2026-03-02T13:57:00+00:00");

    let later = clock() + chrono::Duration::minutes(2);
    assert_eq!(db.deactivate_stale_at(5, later).await.unwrap(), 0);
    let mapping = db.get_mapping(ip).await.unwrap().unwrap();
    assert!(!mapping.multi_user);
    assert_eq!(mapping.current_users, ["carol"]);
    db.close().await;
}

fn observation(
    user: &str,
    source: SourceType,
    age: i64,
    mac: Option<&str>,
    score: u8,
) -> IdentityEvent {
    IdentityEvent {
        ip: "192.0.2.40".parse().unwrap(),
        user: user.into(),
        source,
        timestamp: clock() - chrono::Duration::seconds(age),
        mac: mac.map(str::to_owned),
        confidence_score: score,
        raw_data: format!("{user}/{age}/{score}"),
    }
}

async fn release_from_windows(db: &Db, hostname: &str, age: i64) {
    let event = observation(
        hostname,
        SourceType::DhcpLease,
        age,
        Some("02:AA:BB:CC:DD:01"),
        60,
    );
    let release = Observation {
        kind: Kind::Dhcp,
        agent: "ad01".into(),
        event_id: Some(12),
        record_id: Some(1),
        source_time: Some(event.timestamp),
        status: None,
        ip: event.ip.to_string(),
        user: event.user.clone(),
        raw_user: None,
        dhcp_audit: true,
        mac: event.mac.clone(),
        port: None,
        lease_seconds: Some(0),
    };
    let mut tx = db.pool().begin().await.unwrap();
    Db::record_observation_in(&mut tx, &event, None, clock(), None, Some(&release))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn windows_release_matches_imported_leases_in_either_order() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let lease = |mac, age| observation("desk", SourceType::DhcpLease, age, Some(mac), 60);
    // UDP and historical imports can leave an unseparated MAC in the session.
    db.upsert_with_defaults_at(lease("02aabbccdd01", 40), None, clock())
        .await
        .unwrap();
    assert_eq!(db.get_active_mappings().await.unwrap().len(), 1);
    release_from_windows(&db, "DESK", 20).await;
    assert!(db.get_active_mappings().await.unwrap().is_empty());
    db.close().await;

    let db = init_db(&file.url()).await.unwrap();
    // All timestamps are newer than the closed session. Only the persisted
    // release can prevent these imported renewals from reopening the lease.
    for (mac, age) in [
        ("02-aa-bb-cc-dd-01", 30),
        ("02aa.bbcc.dd01", 25),
        ("02:AA:BB:CC:DD:01", 20),
    ] {
        assert_eq!(
            db.upsert_with_defaults_at(lease(mac, age), None, clock())
                .await
                .unwrap(),
            MappingDecision::HistoryOnly
        );
    }
    assert!(db.get_active_mappings().await.unwrap().is_empty());
    // A real renewal after the release still takes effect.
    assert!(matches!(
        db.upsert_with_defaults_at(lease("02aabbccdd01", 10), None, clock())
            .await
            .unwrap(),
        MappingDecision::Changed(_)
    ));
    assert_eq!(db.count_events().await.unwrap(), 6);
    db.close().await;
}

#[tokio::test]
async fn release_before_import_applies_only_to_the_matching_dhcp_device() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let mac = "02aabbccdd01";
    let other_mac = "02aabbccdd02";
    release_from_windows(&db, "DESK", 20).await;
    for (user, source, hardware, blocked) in [
        ("desk", SourceType::DhcpLease, mac, true),
        ("desk", SourceType::DhcpLease, other_mac, false),
        ("laptop", SourceType::DhcpLease, mac, false),
        ("desk", SourceType::Radius, mac, false),
    ] {
        let event = observation(user, source, 30, Some(hardware), 60);
        let decision = db
            .upsert_with_defaults_at(event, None, clock())
            .await
            .unwrap();
        assert_eq!(decision == MappingDecision::HistoryOnly, blocked);
    }
    release_from_windows(&db, "", 10).await;
    let delayed = observation("new-host", SourceType::DhcpLease, 15, Some(mac), 60);
    assert_eq!(
        db.upsert_with_defaults_at(delayed, None, clock())
            .await
            .unwrap(),
        MappingDecision::HistoryOnly
    );
    let active: Vec<(String, String)> =
        sqlx::query_as("SELECT source,mac FROM ip_sessions WHERE is_active=1 ORDER BY source")
            .fetch_all(db.pool())
            .await
            .unwrap();
    assert_eq!(
        active,
        [
            ("DhcpLease".to_owned(), other_mac.to_owned()),
            ("Radius".to_owned(), mac.to_owned())
        ]
    );
    assert_eq!(db.count_events().await.unwrap(), 7);
}

#[tokio::test]
async fn source_priority_upgrades_existing_competition_and_rolls_back_failed_rerank() {
    let file = TestFile::new();
    let pool = SqlitePool::connect(&file.url()).await.unwrap();
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    Migrator::new(migrations.as_path())
        .await
        .unwrap()
        .run_to(33, &pool)
        .await
        .unwrap();
    sqlx::raw_sql("UPDATE config SET value = '9' WHERE key='source_priority_manual';
        INSERT INTO mappings (ip,user,source,last_seen,confidence)
          VALUES ('192.0.2.40','radius','Radius',datetime('now'),91);
        INSERT INTO ip_sessions (ip,user,source,session_start,last_seen,confidence) VALUES
          ('192.0.2.40','radius','Radius',datetime('now'),datetime('now'),91),
          ('192.0.2.40','manual','Manual',datetime('now'),datetime('now'),72),
          ('192.0.2.40','expired','AdLog',datetime('now','-1 hour'),datetime('now','-1 hour'),100);")
        .execute(&pool).await.unwrap();
    pool.close().await;
    let ip = "192.0.2.40";
    let db = init_db(&file.url()).await.unwrap();
    let before = db.source_policy().await.unwrap();
    assert_eq!(before.version, 1);
    assert_eq!(before.rule(SourceType::Manual).priority, 9);
    let owner = db.get_mapping(ip).await.unwrap().unwrap();
    assert_eq!(owner.selected_user.as_deref(), Some("manual"));
    assert_eq!(owner.current_users, ["manual", "radius"]);
    assert_eq!(owner.confidence_score, 72);
    let mut reversed = serde_json::to_value(&before).unwrap();
    reversed["sources"][0]["priority"] = 10.into();
    sqlx::query(
        "CREATE TRIGGER reject_refresh BEFORE UPDATE ON mappings
        BEGIN SELECT RAISE(ABORT, 'cannot project'); END",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let update = || SourcePolicyUpdate::parse(reversed.clone()).unwrap();
    assert!(db.replace_source_policy(update()).await.is_err());
    assert_eq!(db.source_policy().await.unwrap(), before);
    assert_eq!(db.get_mapping(ip).await.unwrap().unwrap(), owner);
    sqlx::query("DROP TRIGGER reject_refresh")
        .execute(db.pool())
        .await
        .unwrap();
    let saved = db.replace_source_policy(update()).await.unwrap().unwrap();
    db.close().await;
    let db = init_db(&file.url()).await.unwrap();
    assert_eq!(db.source_policy().await.unwrap(), saved);
    assert_eq!(
        db.get_mapping(ip)
            .await
            .unwrap()
            .unwrap()
            .selected_user
            .as_deref(),
        Some("radius")
    );
    for (user, source) in [
        ("radius", SourceType::Radius),
        ("manual", SourceType::Manual),
    ] {
        let mut event = observation(user, source, 0, None, 100);
        event.timestamp = Utc::now();
        db.upsert_with_defaults_at(event, None, Utc::now())
            .await
            .unwrap();
    }
    assert_eq!(
        db.get_mapping(ip)
            .await
            .unwrap()
            .unwrap()
            .selected_user
            .as_deref(),
        Some("radius")
    );
    db.close().await;
}

#[tokio::test]
async fn source_priority_two_writers_and_expiry_use_the_same_committed_policy() {
    let file = TestFile::new();
    let web = init_db(&file.url()).await.unwrap();
    let engine = init_db(&file.url()).await.unwrap();
    let initial = serde_json::to_value(engine.source_policy().await.unwrap()).unwrap();
    let change = |rank: u8| {
        let mut policy = initial.clone();
        policy["sources"][3]["priority"] = rank.into();
        policy["sources"][3]["default_confidence"] = (rank * 10).into();
        SourcePolicyUpdate::parse(policy).unwrap()
    };
    let (a, b) = tokio::join!(
        engine.replace_source_policy(change(8)),
        web.replace_source_policy(change(9))
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_ne!(a.is_some(), b.is_some());
    let winner = a.or(b).unwrap();
    assert_eq!(winner.version, 2);
    assert_eq!(web.source_policy().await.unwrap(), winner);
    assert_eq!(engine.source_policy().await.unwrap(), winner);
    let expected = winner.rule(SourceType::Manual).priority * 10;
    let mut next = serde_json::to_value(&winner).unwrap();
    next["vpn"][0]["priority"] = 10.into();
    web.replace_source_policy(SourcePolicyUpdate::parse(next).unwrap())
        .await
        .unwrap()
        .unwrap();
    for (user, source, age) in [
        ("manual", SourceType::Manual, 5),
        ("radius", SourceType::Radius, 1),
        ("vpn", SourceType::VpnAnyConnect, 299),
    ] {
        let event = observation(user, source, age, None, 0);
        engine
            .upsert_with_defaults_at(event, None, clock())
            .await
            .unwrap();
    }
    let ip = "192.0.2.40";
    assert_eq!(
        web.get_mapping(ip).await.unwrap().unwrap().source,
        SourceType::VpnAnyConnect
    );
    engine
        .deactivate_stale_at(5, clock() + chrono::Duration::seconds(1))
        .await
        .unwrap();
    let remaining = web.get_mapping(ip).await.unwrap().unwrap();
    assert_eq!(remaining.source, SourceType::Manual);
    assert_eq!(remaining.confidence_score, expected);
    assert_eq!(remaining.current_users, ["manual", "radius"]);
    engine.close().await;
    web.close().await;
}

#[tokio::test]
async fn late_data_duplicates_and_partial_hardware_are_order_independent() {
    // Includes two conflicting observations of the same session at the same instant.
    let samples = [
        observation("zoe", SourceType::Radius, 10, None, 91),
        observation("zoe", SourceType::Radius, 40, Some("B"), 88),
        observation("zoe", SourceType::Radius, 65, Some("A"), 99),
        observation("zoe", SourceType::Radius, 10, None, 70),
        observation("amy", SourceType::DhcpLease, 1, Some("Z"), 100),
    ];
    for order in [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [1, 3, 4, 0, 2]] {
        let file = TestFile::new();
        let db = init_db(&file.url()).await.unwrap();
        for index in order {
            let item = &samples[index];
            db.upsert_mapping_at(item.clone(), item.mac.as_deref(), clock())
                .await
                .unwrap();
        }
        let ip = "192.0.2.40";
        let owner = db.get_mapping(ip).await.unwrap().unwrap();
        assert_eq!(owner.selected_user.as_deref(), Some("zoe"));
        assert_eq!(owner.current_users, ["amy", "zoe"]);
        assert!(owner.multi_user);
        assert_eq!(owner.source, SourceType::Radius);
        assert_eq!(owner.confidence_score, 91);
        assert_eq!(owner.last_seen, samples[0].timestamp);
        assert_eq!(owner.mac.as_deref(), Some("B"));
        assert_eq!(owner.vendor.as_deref(), Some("B"));
        let session: (DateTime<Utc>, DateTime<Utc>, i64) = sqlx::query_as(
            "SELECT session_start, last_seen, confidence FROM ip_sessions WHERE ip = ? AND user = 'zoe'",
        ).bind(ip).fetch_one(db.pool()).await.unwrap();
        assert_eq!(session, (samples[2].timestamp, samples[0].timestamp, 91));
        for item in &samples {
            assert_eq!(
                db.upsert_mapping_at(item.clone(), item.mac.as_deref(), clock())
                    .await
                    .unwrap(),
                MappingDecision::Unchanged
            );
        }
        assert_eq!(db.get_mapping(ip).await.unwrap().unwrap(), owner);
        assert_eq!(db.get_events_for_ip(ip, 20).await.unwrap().len(), 10);
        db.close().await;
    }
}

#[tokio::test]
async fn ties_are_stable_across_concurrent_writes_expiration_and_reopen() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let ip = "192.0.2.40";
    let strong = observation("old", SourceType::Radius, 299, Some("old-mac"), 98);
    db.upsert_mapping_at(strong, Some("old-vendor"), clock())
        .await
        .unwrap();
    let a = observation("zoe", SourceType::AdLog, 1, Some("X"), 90);
    let b = observation("alice", SourceType::VpnFortinet, 1, None, 75);
    let c = observation("alice", SourceType::AdLog, 1, None, 70);
    let (a, b, c) = tokio::join!(
        db.upsert_mapping_at(a, None, clock()),
        db.upsert_mapping_at(b, None, clock()),
        db.upsert_mapping_at(c, None, clock()),
    );
    for decision in [a, b, c] {
        assert_eq!(decision.unwrap(), MappingDecision::Unchanged);
    }
    let prior = db.get_mapping(ip).await.unwrap().unwrap();
    assert_eq!(prior.selected_user.as_deref(), Some("old"));
    assert_eq!(prior.last_seen, clock() - chrono::Duration::seconds(299));
    assert_eq!(prior.confidence_score, 98);
    assert_eq!(prior.mac.as_deref(), Some("old-mac"));
    assert_eq!(prior.vendor.as_deref(), Some("old-vendor"));
    db.deactivate_stale_at(5, clock() + chrono::Duration::seconds(1))
        .await
        .unwrap();
    db.close().await;
    let db = init_db(&file.url()).await.unwrap();
    let winner = db.get_mapping(ip).await.unwrap().unwrap();
    assert_eq!(winner.selected_user.as_deref(), Some("alice"));
    assert_eq!(winner.source, SourceType::AdLog);
    assert_eq!(winner.confidence_score, 70);
    assert_eq!(winner.current_users, ["alice", "zoe"]);
    assert!(winner.mac.is_none() && winner.vendor.is_none());
    assert_eq!(db.get_events_for_ip(ip, 20).await.unwrap().len(), 4);
    db.close().await;
}

#[tokio::test]
async fn reuse_before_expiry_worker_and_late_replay_do_not_restore_previous_owner() {
    let file = TestFile::new();
    let db = init_db(&file.url()).await.unwrap();
    let old = observation("old", SourceType::Radius, 300, Some("old-mac"), 100);
    let new = observation("new", SourceType::Manual, 1, None, 77);
    let ip = "192.0.2.40";
    db.upsert_mapping_at(old.clone(), Some("old-vendor"), old.timestamp)
        .await
        .unwrap();
    let decision = db
        .upsert_mapping_at(new.clone(), None, clock())
        .await
        .unwrap();
    let MappingDecision::Changed(winner) = decision else {
        panic!("expected a new owner")
    };
    assert_eq!(winner.user, "new");
    assert_eq!(winner.last_seen, new.timestamp);
    assert!(winner.mac.is_none() && winner.vendor.is_none());
    assert_eq!(
        db.upsert_mapping_at(old.clone(), None, clock())
            .await
            .unwrap(),
        MappingDecision::HistoryOnly
    );
    db.set_config("stale_ttl_minutes", "60").await.unwrap();
    assert_eq!(
        db.upsert_mapping_at(old, None, clock()).await.unwrap(),
        MappingDecision::HistoryOnly
    );
    let live = db.get_mapping(ip).await.unwrap().unwrap();
    assert_eq!(live.current_users, ["new"]);
    assert!(!live.multi_user);
    assert_eq!(db.get_events_for_ip(ip, 20).await.unwrap().len(), 4);
    db.close().await;
}

#[tokio::test]
async fn failed_projection_rolls_back_the_new_event_and_session() {
    let db = init_db("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TRIGGER stop_projection BEFORE INSERT ON mappings BEGIN SELECT RAISE(ABORT, 'no projection'); END")
        .execute(db.pool()).await.unwrap();
    let incoming = observation("alice", SourceType::Radius, 1, None, 88);
    let err = db
        .upsert_mapping_at(incoming, None, clock())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no projection"));
    let counts: (i64, i64) =
        sqlx::query_as("SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM ip_sessions)")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(counts, (0, 0));
}

#[tokio::test]
async fn upgrade_from_32_keeps_legacy_owner_and_its_own_metadata() {
    let file = TestFile::new();
    let pool = SqlitePool::connect(&file.url()).await.unwrap();
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    Migrator::new(migrations.as_path())
        .await
        .unwrap()
        .run_to(32, &pool)
        .await
        .unwrap();
    insert_pair(&pool, "192.0.2.40", "2026-03-02 13:59:00").await;
    sqlx::query("UPDATE mappings SET vendor = 'legacy'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mappings(ip, user, source, confidence, last_seen) VALUES ('192.0.2.41','pat','Radius',81,'2026-03-02T13:59:00Z')")
        .execute(&pool).await.unwrap();
    pool.close().await;
    let db = init_db(&file.url()).await.unwrap();
    for (ip, owner, confidence, vendor) in [
        ("192.0.2.40", "alice", 90, Some("legacy")),
        ("192.0.2.41", "pat", 81, None),
    ] {
        let mut event = observation("weaker", SourceType::Manual, 1, Some("X"), 99);
        event.ip = ip.parse().unwrap();
        db.upsert_mapping_at(event, Some("other"), clock())
            .await
            .unwrap();
        let mapping = db.get_mapping(ip).await.unwrap().unwrap();
        assert_eq!(mapping.selected_user.as_deref(), Some(owner));
        assert_eq!(mapping.confidence_score, confidence);
        assert!(mapping.mac.is_none());
        assert_eq!(mapping.vendor.as_deref(), vendor);
        assert!(mapping.multi_user);
    }
    db.close().await;
}

#[tokio::test]
async fn late_or_future_events_do_not_create_phantom_sessions() {
    let db = init_db("sqlite::memory:").await.unwrap();
    for age in [300, 301, -1] {
        let event = observation("archived", SourceType::Radius, age, None, 100);
        assert_eq!(
            db.upsert_mapping_at(event, None, clock()).await.unwrap(),
            MappingDecision::HistoryOnly
        );
    }
    let ip = "192.0.2.40";
    assert!(db.get_mapping(ip).await.unwrap().is_none());
    assert_eq!(db.get_events_for_ip(ip, 10).await.unwrap().len(), 3);
    let next = observation("fresh", SourceType::Manual, 299, None, 90);
    db.upsert_mapping_at(next.clone(), None, clock())
        .await
        .unwrap();
    assert!(db.delete_mapping(ip).await.unwrap());
    assert_eq!(
        db.upsert_mapping_at(next, None, clock()).await.unwrap(),
        MappingDecision::HistoryOnly
    );
    assert!(db.get_mapping(ip).await.unwrap().is_none());
    let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ip_sessions WHERE is_active=1")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(active, 0);
}

#[tokio::test]
async fn upgrade_repairs_out_of_order_sessions_without_restoring_deleted_owner() {
    for version in [31, 43] {
        let file = TestFile::new();
        let pool = SqlitePool::connect(&file.url()).await.unwrap();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        Migrator::new(dir.as_path())
            .await
            .unwrap()
            .run_to(version, &pool)
            .await
            .unwrap();
        let now = Utc::now();
        let older = (now - chrono::Duration::seconds(30)).to_rfc3339();
        insert_pair(&pool, "192.0.2.1", &older).await;
        insert_pair(&pool, "192.0.2.2", &older).await;
        sqlx::query("DELETE FROM mappings WHERE ip='192.0.2.2'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO ip_sessions(ip,user,source,session_start,last_seen)
                VALUES ('192.0.2.1','newer','Radius',?1,?1)",
        )
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        if version == 43 {
            sqlx::query("UPDATE config SET value='7' WHERE key='identity_policy_version'")
                .execute(&pool)
                .await
                .unwrap();
        }
        pool.close().await;
        for _ in 0..2 {
            let db = init_db(&file.url()).await.unwrap();
            let owners: Vec<String> =
                sqlx::query_scalar("SELECT user FROM mappings WHERE is_active=1")
                    .fetch_all(db.pool())
                    .await
                    .unwrap();
            assert_eq!(owners, ["newer"]);
            let session: bool =
                sqlx::query_scalar("SELECT is_active FROM ip_sessions WHERE ip='192.0.2.2'")
                    .fetch_one(db.pool())
                    .await
                    .unwrap();
            assert!(!session);
            assert_eq!(
                db.source_policy().await.unwrap().version,
                if version == 43 { 7 } else { 1 }
            );
            db.close().await;
        }
    }
}

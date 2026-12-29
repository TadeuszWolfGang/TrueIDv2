use super::worker::Outcome;
use super::*;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use tokio::time::{timeout, Duration};
use trueid_common::db::init_db;
use trueid_common::intake::NetworkEvent;
use trueid_common::model::SourceType;

fn event(user: &str, source: SourceType) -> IdentityEvent {
    IdentityEvent {
        ip: "192.0.2.13".parse().unwrap(),
        user: user.into(),
        source,
        timestamp: Utc::now(),
        raw_data: "private-raw-input".into(),
        mac: None,
        confidence_score: 100,
    }
}

async fn fixture(db: &Db) {
    sqlx::raw_sql(
        "INSERT INTO alert_rules(id,name,rule_type,action_webhook_url,action_webhook_headers)
          VALUES (1,'changed','user_change','https://example.invalid/private-hook','private-header');
         INSERT INTO notification_channels(id,name,channel_type,config_enc) VALUES
          (1,'mail','email','private-channel'),(2,'chat','slack','private-channel'),
          (3,'meeting','teams','private-channel'),(4,'remote','webhook','private-channel');
         INSERT INTO alert_rule_channels SELECT 1,id FROM notification_channels;
         INSERT INTO siem_targets(name,format,transport,host,port) VALUES ('syslog','json','udp','127.0.0.1',514);")
        .execute(db.pool()).await.unwrap();
}

async fn pending(db: &Db) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM publication_outbox")
        .fetch_one(db.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn rollback_at_last_recipient_leaves_no_state_or_publication() {
    let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
    fixture(&db).await;
    let seed = event("old", SourceType::Manual);
    db.upsert_mapping(seed, None).await.unwrap();
    let (sender, mut receiver) = broadcast::channel(16);
    let worker = Worker::new(db.clone(), sender).unwrap();
    // Fail after conflicts, both mappings, alert history and other recipients.
    sqlx::raw_sql(
        "CREATE TRIGGER reject_intent BEFORE INSERT ON publication_outbox
        WHEN NEW.destination='siem' AND NEW.alert_history_id IS NOT NULL
        BEGIN SELECT RAISE(ABORT,'full'); END;",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let incoming = event("new", SourceType::Radius);
    assert!(ingest(&db, &incoming, None, None).await.is_err());
    let counts: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM events),(SELECT count(*) FROM ip_sessions),
        (SELECT count(*) FROM conflicts),(SELECT count(*) FROM alert_history),
        (SELECT count(*) FROM alert_cooldowns),(SELECT count(*) FROM publication_outbox)",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(counts, (1, 1, 0, 0, 0, 0));
    assert_eq!(
        db.get_mapping("192.0.2.13")
            .await
            .unwrap()
            .unwrap()
            .selected_user
            .as_deref(),
        Some("old")
    );
    assert!(!worker.step(Queue::Live).await.unwrap());
    assert!(!worker.step(Queue::Notifications).await.unwrap());
    assert!(receiver.try_recv().is_err());
    sqlx::query("DROP TRIGGER reject_intent")
        .execute(db.pool())
        .await
        .unwrap();
    ingest(&db, &incoming, None, None).await.unwrap();
    let relation:(String,String,i64)=sqlx::query_as(
        "SELECT c.user_old,c.user_new,c.event_id FROM conflicts c JOIN alert_history a ON a.event_id=c.event_id
         JOIN events e ON e.id=c.event_id").fetch_one(db.pool()).await.unwrap();
    assert_eq!(relation, ("old".into(), "new".into(), 2));
    assert_eq!(pending(&db).await, 11);
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM publication_outbox WHERE payload LIKE '%private-%'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(leaked, 0);
    for _ in 0..3 {
        assert!(worker.step(Queue::Live).await.unwrap());
    }
    assert!(matches!(
        receiver.try_recv().unwrap(),
        LiveEvent::ConflictDetected {
            event_id: Some(2),
            ..
        }
    ));
    assert!(matches!(
        receiver.try_recv().unwrap(),
        LiveEvent::MappingUpdate {
            event_id: Some(2),
            ..
        }
    ));
    assert!(matches!(
        receiver.try_recv().unwrap(),
        LiveEvent::AlertFired {
            event_id: Some(2),
            ..
        }
    ));
}

#[tokio::test]
async fn weaker_observation_is_a_conflict_but_not_an_owner_change() {
    let db = init_db("sqlite::memory:").await.unwrap();
    fixture(&db).await;
    db.upsert_mapping(event("strong", SourceType::Radius), None)
        .await
        .unwrap();
    let weak = event("weak", SourceType::Manual);
    assert_eq!(
        ingest(&db, &weak, None, Some(91)).await.unwrap(),
        MappingDecision::Unchanged
    );
    assert_eq!(pending(&db).await, 2);
    let alerts: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_history")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(alerts, 0);
    let payloads: Vec<String> = sqlx::query_scalar("SELECT payload FROM publication_outbox")
        .fetch_all(db.pool())
        .await
        .unwrap();
    assert!(payloads.iter().all(|body| matches!(
        serde_json::from_str::<Notice>(body),
        Ok(Notice::Conflict(_))
    )));
    ingest(&db, &weak, None, None).await.unwrap();
    let mut expired = event("expired", SourceType::AdLog);
    expired.timestamp -= chrono::Duration::minutes(20);
    assert_eq!(
        ingest(&db, &expired, None, None).await.unwrap(),
        MappingDecision::HistoryOnly
    );
    assert_eq!(pending(&db).await, 2);
    assert_eq!(
        db.get_events_for_ip("192.0.2.13", 10).await.unwrap().len(),
        4
    );
}

#[tokio::test]
async fn cooldown_applies_to_every_destination_even_without_history() {
    for log in [false, true] {
        let db = init_db("sqlite::memory:").await.unwrap();
        fixture(&db).await;
        sqlx::query("UPDATE alert_rules SET action_log=?")
            .bind(log)
            .execute(db.pool())
            .await
            .unwrap();
        let now = Utc::now();
        let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
        let rules = alerts::load_rules_in(&mut tx).await.unwrap();
        let e = event("new", SourceType::Radius);
        db_seed_for_test(&mut tx).await;
        let before = PriorState::read(&mut tx, &e, now, false).await.unwrap();
        let firing = alerts::evaluate(&e, &[], &rules, &before, Some("new"))
            .pop()
            .unwrap();
        for ms in [0, 299999, 300000] {
            let batch = Batch {
                event_id: Some(1),
                now: now + chrono::Duration::milliseconds(ms),
                targets: siem::targets(&mut tx, None).await.unwrap(),
            };
            batch
                .stage(&mut tx, Notice::Alert(firing.clone()))
                .await
                .unwrap();
            let counts:Vec<(String,i64,i64)>=sqlx::query_as(
                "SELECT destination,target_id,count(*) FROM publication_outbox GROUP BY 1,2 ORDER BY 1,2")
                .fetch_all(&mut *tx).await.unwrap();
            let expected = if ms == 300000 { 2 } else { 1 };
            assert_eq!(counts.len(), 7);
            assert!(counts.iter().all(|(_, _, count)| *count == expected));
        }
        tx.commit().await.unwrap();
        let statuses: Vec<String> =
            sqlx::query_scalar("SELECT webhook_status FROM alert_history ORDER BY id")
                .fetch_all(db.pool())
                .await
                .unwrap();
        if log {
            assert_eq!(statuses, ["pending", "skipped", "pending"]);
        } else {
            assert!(statuses.is_empty());
        }
    }
}

async fn db_seed_for_test(tx: &mut SqliteConnection) {
    sqlx::query("INSERT INTO mappings(ip,user,source,last_seen,confidence) VALUES ('192.0.2.13','old','Manual',datetime('now'),91)")
        .execute(tx).await.unwrap();
}

#[tokio::test]
async fn restart_and_missing_ack_reuse_the_same_external_id() {
    let dir = std::env::temp_dir().join(format!(
        "trueid-queue-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    std::fs::create_dir(&dir).unwrap();
    let url = format!("sqlite://{}/queue.db?mode=rwc", dir.display());
    let db = init_db(&url).await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sqlx::query(
        "INSERT INTO siem_targets(name,format,transport,host,port)
        VALUES ('test','json','udp','127.0.0.1',?)",
    )
    .bind(i64::from(socket.local_addr().unwrap().port()))
    .execute(db.pool())
    .await
    .unwrap();
    ingest(&db, &event("owner", SourceType::Radius), None, None)
        .await
        .unwrap();
    assert_eq!(pending(&db).await, 2);
    db.close().await;
    let db = Arc::new(init_db(&url).await.unwrap());
    let (sender, mut receiver) = broadcast::channel(4);
    let worker = Worker::new(db.clone(), sender).unwrap();
    assert!(worker.step(Queue::Live).await.unwrap());
    let LiveEvent::MappingUpdate {
        user, delivery_id, ..
    } = receiver.try_recv().unwrap()
    else {
        panic!()
    };
    assert_eq!(user, "owner");
    assert_eq!(delivery_id.len(), 32);
    let id: String = sqlx::query_scalar("SELECT delivery_id FROM publication_outbox")
        .fetch_one(db.pool())
        .await
        .unwrap();
    // The local UDP sink accepts the message, but acknowledgement in SQLite fails.
    sqlx::raw_sql(
        "CREATE TRIGGER fail_ack BEFORE DELETE ON publication_outbox
        BEGIN SELECT RAISE(ABORT,'ack lost'); END;",
    )
    .execute(db.pool())
    .await
    .unwrap();
    assert!(worker.step(Queue::Siem).await.is_err());
    assert!(!worker.step(Queue::Siem).await.unwrap());
    sqlx::raw_sql("DROP TRIGGER fail_ack; UPDATE publication_outbox SET ready_at=0;")
        .execute(db.pool())
        .await
        .unwrap();
    assert!(worker.step(Queue::Siem).await.unwrap());
    let mut accepted = HashSet::new();
    for _ in 0..2 {
        let mut buf = [0; 4096];
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let line = std::str::from_utf8(&buf[..n]).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap();
        assert_eq!(json["delivery_id"], id);
        accepted.insert(json["delivery_id"].as_str().unwrap().to_owned());
    }
    assert_eq!(accepted.len(), 1);
    assert_eq!(pending(&db).await, 0);
    let sent: i64 = sqlx::query_scalar("SELECT events_forwarded FROM siem_targets")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(sent, 1);
    db.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
async fn stale_attempt_cannot_ack_a_retry_or_retarget_a_queued_alert() {
    let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
    fixture(&db).await;
    sqlx::query("DELETE FROM siem_targets")
        .execute(db.pool())
        .await
        .unwrap();
    db.upsert_mapping(event("old", SourceType::Manual), None)
        .await
        .unwrap();
    ingest(&db, &event("new", SourceType::Radius), None, None)
        .await
        .unwrap();
    let worker = Worker::new(db.clone(), broadcast::channel(4).0).unwrap();
    let stale = worker.claim(Queue::Notifications).await.unwrap().unwrap();
    assert_eq!(stale.destination, "webhook");
    sqlx::query("UPDATE publication_outbox SET ready_at=0 WHERE destination='webhook'")
        .execute(db.pool())
        .await
        .unwrap();
    let retry = worker.claim(Queue::Notifications).await.unwrap().unwrap();
    assert_eq!(stale.id, retry.id);
    worker.finish(&stale, Outcome::Sent(None)).await.unwrap();
    worker.finish(&retry, Outcome::Retry).await.unwrap();
    let queued: i64 =
        sqlx::query_scalar("SELECT attempts FROM publication_outbox WHERE delivery_id=?")
            .bind(&retry.id)
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(queued, 2);
    sqlx::raw_sql(
        "UPDATE alert_rules SET action_webhook_url='https://example.invalid/replacement';
        UPDATE notification_channels SET enabled=0; UPDATE publication_outbox SET ready_at=0;",
    )
    .execute(db.pool())
    .await
    .unwrap();
    for _ in 0..5 {
        assert!(worker.step(Queue::Notifications).await.unwrap());
    }
    assert!(!worker.step(Queue::Notifications).await.unwrap());
    let skipped: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_deliveries WHERE status='skipped'")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(skipped, 4);
    let status: String = sqlx::query_scalar("SELECT webhook_status FROM alert_history")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(status, "skipped");
}
#[tokio::test]
async fn source_down_edge_survives_write_failure_and_uses_same_cooldown() {
    let db = init_db("sqlite::memory:").await.unwrap();
    sqlx::raw_sql(r#"INSERT INTO alert_rules (name,rule_type,conditions,cooldown_seconds,action_log)
        VALUES ('down','source_down','{"source":"RADIUS","silence_seconds":60}',300,0);
        CREATE TRIGGER reject_source BEFORE INSERT ON publication_outbox BEGIN SELECT RAISE(ABORT,'full'); END;"#)
        .execute(db.pool()).await.unwrap();
    let now = Utc::now();
    let mut adapters = [AdapterStatus {
        name: "RADIUS".into(),
        status: "idle".into(),
        bind: String::new(),
        protocol: "UDP".into(),
        last_event_at: Some(now - chrono::Duration::seconds(120)),
        events_total: 1,
    }];
    let mut state = HashMap::new();
    assert!(check_sources(&db, &adapters, &mut state, now)
        .await
        .is_err());
    assert!(state.is_empty());
    assert_eq!(pending(&db).await, 0);
    sqlx::query("DROP TRIGGER reject_source")
        .execute(db.pool())
        .await
        .unwrap();
    check_sources(&db, &adapters, &mut state, now)
        .await
        .unwrap();
    assert_eq!(pending(&db).await, 1);
    adapters[0].last_event_at = Some(now);
    check_sources(&db, &adapters, &mut state, now)
        .await
        .unwrap();
    check_sources(
        &db,
        &adapters,
        &mut state,
        now + chrono::Duration::seconds(61),
    )
    .await
    .unwrap();
    assert_eq!(pending(&db).await, 1);
}

#[tokio::test]
async fn upgrade_respects_last_real_alert_not_the_latest_skipped_entry() {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    let migrations =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/common/migrations");
    let migrator = sqlx::migrate::Migrator::new(migrations.as_path())
        .await
        .unwrap();
    migrator.run_to(34, &pool).await.unwrap();
    sqlx::raw_sql("INSERT INTO alert_rules (id,name,rule_type) VALUES(1,'old','user_change');
        INSERT INTO alert_history (rule_id,rule_name,rule_type,severity,webhook_status,fired_at) VALUES
        (1,'old','user_change','warning','sent',datetime('now','-2 minutes')),
        (1,'old','user_change','warning','skipped',datetime('now','-15 seconds'));")
        .execute(&pool).await.unwrap();
    migrator.run(&pool).await.unwrap();
    let age: i64 = sqlx::query_scalar("SELECT unixepoch()-last_ms/1000 FROM alert_cooldowns")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!((120..130).contains(&age));
}

fn xml_delivery(
    ad: bool,
    id: u32,
    status: &str,
    at: chrono::DateTime<Utc>,
    (hostname, mac): (&str, &str),
    record: u64,
) -> (String, NetworkEvent) {
    use crate::tls_listener::Feed;
    use net_identity_agent::{
        collector::{ad_events, dhcp_events},
        transport::syslog,
    };
    let xml = format!(
        r#"<Event><System><EventID>{id}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{}"/></System>
        <EventData><Data Name="IPAddress">192.0.2.13</Data><Data Name="IpAddress">::ffff:192.0.2.13</Data>
        <Data Name="HostName">{hostname}</Data><Data Name="MACAddress">{mac}</Data>
        <Data Name="TargetUserName">Alice &amp; Bob</Data>{status}</EventData></Event>"#,
        at.to_rfc3339()
    );
    let (feed, evidence) = if ad {
        (
            Feed::Ad,
            syslog::ad_observation("dc", ad_events::parse_ad_xml(&xml).unwrap()),
        )
    } else {
        (
            Feed::Dhcp,
            syslog::dhcp_observation("dhcp", dhcp_events::parse_dhcp_xml(&xml).unwrap()),
        )
    };
    let frame = syslog::windows_frame(evidence).unwrap().bytes;
    let (raw, len) = syslog::parse_octet_frame(&frame).unwrap();
    assert_eq!(frame.len(), len);
    let (token, raw) = trueid_common::windows::split_delivery(&raw).unwrap();
    let parsed = crate::tls_parsers::parse_network_event(raw, feed)
        .unwrap()
        .unwrap();
    assert_eq!(parsed.event.timestamp, at);
    (token.to_owned(), parsed)
}

async fn submit_delivery(db: &Db, token: &str, input: &NetworkEvent) -> Result<MappingDecision> {
    let (committed, mut ack) = tokio::sync::oneshot::channel();
    let receipt = CommitReceipt {
        id: token.to_owned(),
        committed,
    };
    let result = ingest_observation(
        db,
        &input.event,
        None,
        None,
        input.windows.as_deref(),
        Some(receipt),
    )
    .await;
    if result.is_ok() {
        ack.try_recv().expect("missing commit signal");
    } else {
        assert_eq!(
            ack.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
    }
    result
}

async fn ingest_xml(
    db: &Db,
    ad: bool,
    id: u32,
    status: &str,
    at: chrono::DateTime<Utc>,
    host: (&str, &str),
    record: u64,
) {
    let (token, parsed) = xml_delivery(ad, id, status, at, host, record);
    submit_delivery(db, &token, &parsed).await.unwrap();
}

#[tokio::test]
async fn lost_ack_replay_skips_publication_and_rejects_mismatched_payload() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let at = Utc::now() - chrono::Duration::seconds(3);
    let (token, input) = xml_delivery(true, 4624, "", at, ("", ""), 27);
    let (committed, ack) = tokio::sync::oneshot::channel();
    drop(ack);
    let receipt = CommitReceipt {
        id: token.clone(),
        committed,
    };
    let decision = ingest_observation(
        &db,
        &input.event,
        None,
        None,
        input.windows.as_deref(),
        Some(receipt),
    )
    .await
    .unwrap();
    assert!(matches!(decision, MappingDecision::Changed(_)));
    assert_eq!(pending(&db).await, 1);
    assert_eq!(
        submit_delivery(&db, &token, &input).await.unwrap(),
        MappingDecision::HistoryOnly
    );
    let (_, other) = xml_delivery(true, 4624, "", at, ("", ""), 28);
    assert!(submit_delivery(&db, &token, &other).await.is_err());
    assert_eq!(pending(&db).await, 1);
    assert_eq!(
        db.get_events_for_ip("192.0.2.13", 10).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn denied_replay_keeps_one_history_row_per_delivery_id() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let at = Utc::now() - chrono::Duration::seconds(3);
    let (token, input) = xml_delivery(true, 4625, "", at, ("", ""), 30);
    let (other_token, _) = xml_delivery(true, 4625, "", at, ("", ""), 30);
    for id in [&token, &token, &other_token] {
        assert_eq!(
            submit_delivery(&db, id, &input).await.unwrap(),
            MappingDecision::HistoryOnly
        );
    }
    assert_eq!(
        db.get_events_for_ip("192.0.2.13", 10).await.unwrap().len(),
        2
    );
    assert_eq!(pending(&db).await, 0);
}

#[tokio::test]
async fn failed_commit_drops_ack_and_allows_retry_with_same_delivery_id() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let at = Utc::now() - chrono::Duration::seconds(3);
    let (token, input) = xml_delivery(true, 4624, "", at, ("", ""), 29);
    // A deferred violation fails COMMIT itself, after publication was staged.
    sqlx::raw_sql(
        "CREATE TABLE missing_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE deferred_failure(id INTEGER REFERENCES missing_parent(id)
            DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_commit AFTER INSERT ON publication_outbox
            BEGIN INSERT INTO deferred_failure VALUES(1); END;",
    )
    .execute(db.pool())
    .await
    .unwrap();
    assert!(submit_delivery(&db, &token, &input).await.is_err());
    assert_eq!(pending(&db).await, 0);
    assert!(db
        .get_events_for_ip("192.0.2.13", 10)
        .await
        .unwrap()
        .is_empty());
    assert!(db.get_mapping("192.0.2.13").await.unwrap().is_none());
    sqlx::query("DROP TRIGGER reject_commit")
        .execute(db.pool())
        .await
        .unwrap();
    assert!(matches!(
        submit_delivery(&db, &token, &input).await.unwrap(),
        MappingDecision::Changed(_)
    ));
    assert_eq!(pending(&db).await, 1);
    assert_eq!(
        db.get_events_for_ip("192.0.2.13", 10).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn windows_denials_and_legacy_frames_cannot_publish_or_create_sessions() {
    let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
    let at = Utc::now() - chrono::Duration::seconds(3);
    for (record, (id, status)) in [
        (4625, ""),
        (4768, r#"<Data Name="Status">0x18</Data>"#),
        (4769, ""),
        (4769, r#"<Data Name="Status">bad</Data>"#),
    ]
    .into_iter()
    .enumerate()
    {
        ingest_xml(&db, true, id, status, at, ("", ""), record as u64).await;
    }
    for (feed, raw) in [
        (
            crate::tls_listener::Feed::Ad,
            "AD_LOGON user=legacy ip=192.0.2.13 event_id=4624 status=0x0",
        ),
        (
            crate::tls_listener::Feed::Dhcp,
            "DHCP_LEASE hostname=legacy ip=192.0.2.13",
        ),
    ] {
        let parsed = crate::tls_parsers::parse_network_event(&format!("TrueID-Agent: {raw}"), feed)
            .unwrap()
            .unwrap();
        ingest_observation(
            &db,
            &parsed.event,
            None,
            None,
            parsed.windows.as_deref(),
            None,
        )
        .await
        .unwrap();
    }
    assert_eq!(pending(&db).await, 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ip_sessions")
            .fetch_one(db.pool())
            .await
            .unwrap(),
        0
    );
    let (tx, mut rx) = broadcast::channel(10);
    let worker = Worker::new(db.clone(), tx).unwrap();
    ingest_xml(&db, true, 4624, "", at, ("", ""), 42).await;
    assert!(worker.step(Queue::Live).await.unwrap());
    assert!(
        matches!(rx.try_recv().unwrap(),LiveEvent::MappingUpdate{user,..} if user=="Alice & Bob")
    );
    let history = db.get_events_for_ip("192.0.2.13", 10).await.unwrap();
    assert_eq!(history.len(), 7);
    let latest = history
        .iter()
        .find(|r| r.windows_event_id == Some(4624) && r.agent.as_deref() == Some("dc"))
        .unwrap();
    assert_eq!(latest.windows_record_id.as_deref(), Some("42"));
    assert_eq!(latest.timestamp, at);
    assert_eq!(
        history
            .iter()
            .filter(|r| r.outcome.as_deref() == Some("success"))
            .count(),
        1
    );
}

#[tokio::test]
async fn windows_release_matches_lease_and_cannot_revoke_radius_or_reopen_by_replay() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let desk = ("desk", "02:00:00:00:00:01");
    let at = Utc::now() - chrono::Duration::seconds(20);
    db.upsert_mapping(event("radius", SourceType::Radius), None)
        .await
        .unwrap();
    let active = || {
        sqlx::query_scalar::<_, String>(
            "SELECT user FROM ip_sessions WHERE is_active=1 ORDER BY user",
        )
        .fetch_all(db.pool())
    };
    ingest_xml(&db, false, 15, "", at, desk, 1).await;
    assert_eq!(active().await.unwrap(), ["radius"]);
    ingest_xml(&db, false, 10, "", at, desk, 2).await;
    ingest_xml(
        &db,
        false,
        11,
        "",
        at + chrono::Duration::seconds(1),
        desk,
        3,
    )
    .await;
    ingest_xml(&db, false, 12, "", at, desk, 4).await;
    ingest_xml(
        &db,
        false,
        12,
        "",
        at + chrono::Duration::seconds(2),
        ("desk", "02:00:00:00:00:02"),
        5,
    )
    .await;
    assert_eq!(active().await.unwrap(), ["desk", "radius"]);
    ingest_xml(
        &db,
        false,
        12,
        "",
        at + chrono::Duration::seconds(3),
        desk,
        6,
    )
    .await;
    ingest_xml(&db, false, 10, "", at, desk, 2).await;
    assert_eq!(active().await.unwrap(), ["radius"]);
    let owner: (String, bool) =
        sqlx::query_as("SELECT user,multi_user FROM mappings WHERE is_active=1")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(owner, ("radius".into(), false));
    assert_eq!(
        db.get_events_for_ip("192.0.2.13", 10).await.unwrap().len(),
        8
    );
}

#[tokio::test]
async fn windows_named_release_blocks_only_matching_replays() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let mac = "02:00:00:00:00:01";
    let base = Utc::now() - chrono::Duration::seconds(20);
    let at = |seconds| base + chrono::Duration::seconds(seconds);

    // The release arrived before both assignments. A shared IP and MAC
    // do not make a release naming DESK applicable to laptop.
    ingest_xml(&db, false, 12, "", at(3), ("DESK", mac), 3).await;
    ingest_xml(&db, false, 10, "", at(1), ("desk", mac), 1).await;
    assert_eq!(pending(&db).await, 0);
    ingest_xml(&db, false, 10, "", at(2), ("laptop", mac), 2).await;
    let owner = db.get_mapping("192.0.2.13").await.unwrap().unwrap();
    assert_eq!(owner.selected_user.as_deref(), Some("laptop"));
    assert_eq!(owner.current_users, ["laptop"]);

    // An unnamed release still blocks a delayed renewal, even if a named
    // release for this host is older than that renewal.
    ingest_xml(&db, false, 12, "", at(6), ("", mac), 6).await;
    ingest_xml(&db, false, 12, "", at(4), ("laptop", mac), 4).await;
    ingest_xml(&db, false, 11, "", at(5), ("laptop", mac), 5).await;
    let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ip_sessions WHERE is_active=1")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(active, 0);
    ingest_xml(&db, false, 10, "", at(7), ("laptop", mac), 7).await;
    let owner = db.get_mapping("192.0.2.13").await.unwrap().unwrap();
    assert_eq!(owner.selected_user.as_deref(), Some("laptop"));
    assert_eq!(
        db.get_events_for_ip("192.0.2.13", 10).await.unwrap().len(),
        7
    );
}

#[tokio::test]
async fn windows_delayed_releases_preserve_a_new_hostname_or_mac() {
    let db = init_db("sqlite::memory:").await.unwrap();
    let mac = "02:00:00:00:00:01";
    let other = "02:00:00:00:00:02";
    let base = Utc::now() - chrono::Duration::seconds(20);
    let at = |seconds| base + chrono::Duration::seconds(seconds);

    ingest_xml(&db, false, 10, "", at(1), ("desk", mac), 1).await;
    ingest_xml(&db, false, 10, "", at(3), ("laptop", mac), 3).await;
    ingest_xml(&db, false, 12, "", at(2), ("DESK", mac), 2).await;
    let owner = db.get_mapping("192.0.2.13").await.unwrap().unwrap();
    assert_eq!(owner.current_users, ["laptop"]);
    assert_eq!(owner.mac.as_deref(), Some(mac));

    ingest_xml(&db, false, 10, "", at(5), ("laptop", other), 5).await;
    ingest_xml(&db, false, 12, "", at(4), ("laptop", mac), 4).await;
    ingest_xml(&db, false, 12, "", at(6), ("laptop", mac), 6).await;
    let owner = db.get_mapping("192.0.2.13").await.unwrap().unwrap();
    assert_eq!(owner.selected_user.as_deref(), Some("laptop"));
    assert_eq!(owner.current_users, ["laptop"]);
    assert_eq!(owner.mac.as_deref(), Some(other));
}

#[tokio::test]
async fn siem_head_on_one_recipient_does_not_block_udp() {
    let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sqlx::query(
        "INSERT INTO siem_targets(id,name,format,transport,host,port,queue_limit)
      VALUES (1,'slow','json','tcp','127.0.0.1',1,2), (2,'healthy','json','udp','127.0.0.1',?,8)",
    )
    .bind(i64::from(socket.local_addr().unwrap().port()))
    .execute(db.pool())
    .await
    .unwrap();
    let worker = Worker::new(db.clone(), broadcast::channel(16).0).unwrap();
    let mut slow = None;
    let mut peer = None;
    for i in 1..=6 {
        let mut input = event("owner", SourceType::Radius);
        input.ip = format!("192.0.2.{i}").parse().unwrap();
        ingest(&db, &input, None, None).await.unwrap();
        if i == 1 {
            // Hold an outstanding lease just as a stalled TCP write does.
            slow = worker.claim(Queue::Siem).await.unwrap();
            assert!(slow.is_some());
        }
        let start = std::time::Instant::now();
        assert!(worker.step(Queue::Siem).await.unwrap());
        let mut buf = [0; 4096];
        let (size, from) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(std::str::from_utf8(&buf[..size])
            .unwrap()
            .contains(&input.ip.to_string()));
        assert_eq!(*peer.get_or_insert(from), from);
    }
    worker.finish(&slow.unwrap(), Outcome::Retry).await.unwrap();
    let totals:Vec<(i64,i64,i64,i64)>=sqlx::query_as(
        "SELECT events_forwarded,events_pending,events_rejected,failed_attempts FROM siem_targets ORDER BY id")
        .fetch_all(db.pool()).await.unwrap();
    assert_eq!(totals, [(0, 2, 4, 1), (6, 0, 0, 0)]);
}

//! Alert rule evaluation and webhook delivery.

use anyhow::Result;
use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(test)]
use sqlx::SqlitePool;
use sqlx::{Row, SqliteConnection};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use tokio::time::{timeout, Duration};
use tracing::{info, warn};

use trueid_common::model::{AdapterStatus, IdentityEvent};

use crate::conflicts::ConflictRecord;
use crate::conflicts::PriorState;
use crate::webhook_guard::resolve_webhook_target;

/// Alert rule loaded from the `alert_rules` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub rule_type: String,
    pub severity: String,
    pub conditions: Option<String>,
    pub action_webhook_url: Option<String>,
    pub action_webhook_headers: Option<String>,
    pub action_log: bool,
    pub cooldown_seconds: i64,
}

/// Alert instance prepared for delivery and history insert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertFiring {
    pub rule_id: i64,
    pub rule_name: String,
    pub rule_type: String,
    pub severity: String,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub user_name: Option<String>,
    pub source: String,
    pub details: String,
    #[serde(skip)]
    pub webhook_url: Option<String>,
    #[serde(skip)]
    pub webhook_headers: Option<String>,
    pub action_log: bool,
    pub cooldown_seconds: i64,
}

const SOURCE_DOWN_ADAPTERS: [&str; 6] = [
    "RADIUS",
    "AD Syslog",
    "DHCP Syslog",
    "VPN Syslog",
    "AD TLS",
    "DHCP TLS",
];
const DEFAULT_SOURCE_DOWN_SILENCE_SECONDS: i64 = 300;
const MIN_SOURCE_DOWN_SILENCE_SECONDS: i64 = 60;
const MAX_SOURCE_DOWN_SILENCE_SECONDS: i64 = 3600;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SourceDownConditions {
    source: String,
    #[serde(default = "default_source_down_silence_seconds")]
    silence_seconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceDownRuleState {
    adapter_name: String,
    state: SourceDownState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceDownState {
    Unknown,
    Up,
    Down,
}

fn default_source_down_silence_seconds() -> i64 {
    DEFAULT_SOURCE_DOWN_SILENCE_SECONDS
}

fn parse_source_down_conditions(raw: Option<&str>) -> Result<SourceDownConditions, String> {
    let value = raw
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "source_down rule requires JSON conditions".to_string())?;
    let mut parsed: SourceDownConditions = serde_json::from_str(value)
        .map_err(|_| "source_down conditions must be valid JSON".to_string())?;
    parsed.source = parsed.source.trim().to_string();
    if !SOURCE_DOWN_ADAPTERS.contains(&parsed.source.as_str()) {
        return Err("source_down conditions.source must be a supported adapter name".to_string());
    }
    if !(MIN_SOURCE_DOWN_SILENCE_SECONDS..=MAX_SOURCE_DOWN_SILENCE_SECONDS)
        .contains(&parsed.silence_seconds)
    {
        return Err("source_down conditions.silence_seconds must be in 60..=3600".to_string());
    }
    Ok(parsed)
}

fn build_source_down_details(
    adapter: &AdapterStatus,
    silence_seconds: i64,
    observed_silence_seconds: i64,
    now: DateTime<Utc>,
) -> String {
    json!({
        "adapter_name": adapter.name,
        "adapter_protocol": adapter.protocol,
        "adapter_bind": adapter.bind,
        "adapter_status": adapter.status,
        "last_event_at": adapter.last_event_at.map(|ts| ts.to_rfc3339()),
        "silence_seconds": silence_seconds,
        "observed_silence_seconds": observed_silence_seconds,
        "evaluated_at": now.to_rfc3339(),
    })
    .to_string()
}

/// Evaluates source_down rules against adapter activity snapshots.
///
/// Rules are edge-triggered per rule ID. The first observed stale transition after activity
/// generates one alert. Recovery only resets state and logs an info line in v1.
pub(crate) fn evaluate_source_down_rules(
    adapter_stats: &[AdapterStatus],
    rules: &[AlertRule],
    state: &mut HashMap<i64, SourceDownRuleState>,
    now: DateTime<Utc>,
) -> Vec<AlertFiring> {
    let active_rule_ids = rules
        .iter()
        .filter(|rule| rule.rule_type == "source_down")
        .map(|rule| rule.id)
        .collect::<HashSet<_>>();
    state.retain(|rule_id, _| active_rule_ids.contains(rule_id));

    let mut firings = Vec::new();

    for rule in rules.iter().filter(|rule| rule.rule_type == "source_down") {
        let conditions = match parse_source_down_conditions(rule.conditions.as_deref()) {
            Ok(parsed) => parsed,
            Err(err) => {
                warn!(rule_id = rule.id, error = %err, "Skipping invalid source_down rule");
                state.remove(&rule.id);
                continue;
            }
        };

        let Some(adapter) = adapter_stats
            .iter()
            .find(|adapter| adapter.name == conditions.source)
        else {
            warn!(
                rule_id = rule.id,
                source = %conditions.source,
                "Skipping source_down rule for unknown adapter"
            );
            state.remove(&rule.id);
            continue;
        };

        let entry = state.entry(rule.id).or_insert_with(|| SourceDownRuleState {
            adapter_name: conditions.source.clone(),
            state: SourceDownState::Unknown,
        });
        if entry.adapter_name != conditions.source {
            *entry = SourceDownRuleState {
                adapter_name: conditions.source.clone(),
                state: SourceDownState::Unknown,
            };
        }

        let Some(last_event_at) = adapter.last_event_at else {
            entry.state = SourceDownState::Unknown;
            continue;
        };

        let observed_silence_seconds = (now - last_event_at).num_seconds().max(0);
        let next_state = if observed_silence_seconds >= conditions.silence_seconds {
            SourceDownState::Down
        } else {
            SourceDownState::Up
        };

        match (entry.state, next_state) {
            (SourceDownState::Unknown, SourceDownState::Up)
            | (SourceDownState::Up, SourceDownState::Up) => {
                entry.state = SourceDownState::Up;
            }
            (SourceDownState::Unknown, SourceDownState::Down)
            | (SourceDownState::Up, SourceDownState::Down) => {
                entry.state = SourceDownState::Down;
                firings.push(AlertFiring {
                    rule_id: rule.id,
                    rule_name: rule.name.clone(),
                    rule_type: rule.rule_type.clone(),
                    severity: rule.severity.clone(),
                    ip: None,
                    mac: None,
                    user_name: None,
                    source: adapter.name.clone(),
                    details: build_source_down_details(
                        adapter,
                        conditions.silence_seconds,
                        observed_silence_seconds,
                        now,
                    ),
                    webhook_url: rule.action_webhook_url.clone(),
                    webhook_headers: rule.action_webhook_headers.clone(),
                    action_log: rule.action_log,
                    cooldown_seconds: rule.cooldown_seconds.clamp(0, 86_400),
                });
            }
            (SourceDownState::Down, SourceDownState::Down) => {}
            (SourceDownState::Down, SourceDownState::Up) => {
                entry.state = SourceDownState::Up;
                info!(
                    rule_id = rule.id,
                    source = %adapter.name,
                    last_event_at = %last_event_at.to_rfc3339(),
                    "source_down recovery detected"
                );
            }
            (_, SourceDownState::Unknown) => {}
        }
    }

    firings
}

#[cfg(test)]
pub async fn load_rules(pool: &SqlitePool) -> Result<Vec<AlertRule>> {
    load_rules_in(&mut *pool.acquire().await?).await
}

pub async fn load_rules_in(conn: &mut SqliteConnection) -> Result<Vec<AlertRule>> {
    let rows = sqlx::query(
        "SELECT id, name, enabled, rule_type, severity, conditions,
                action_webhook_url, action_webhook_headers, action_log, cooldown_seconds
         FROM alert_rules
         WHERE enabled = true
         ORDER BY id ASC",
    )
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(AlertRule {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                enabled: row.try_get("enabled")?,
                rule_type: row.try_get("rule_type")?,
                severity: row.try_get("severity")?,
                conditions: row.try_get("conditions")?,
                action_webhook_url: row.try_get("action_webhook_url")?,
                action_webhook_headers: row.try_get("action_webhook_headers")?,
                action_log: row.try_get("action_log")?,
                cooldown_seconds: row.try_get("cooldown_seconds")?,
            })
        })
        .collect()
}

#[cfg(test)]
pub async fn evaluate_event(
    pool: &SqlitePool,
    event: &IdentityEvent,
    conflicts: &[ConflictRecord],
    rules: &[AlertRule],
) -> Vec<AlertFiring> {
    let before = PriorState::read(&mut pool.acquire().await.unwrap(), event, Utc::now(), true)
        .await
        .unwrap();
    evaluate(event, conflicts, rules, &before, Some(&event.user))
}

/// A conflicting observation need not have changed the selected user.
pub fn evaluate(
    event: &IdentityEvent,
    conflicts: &[ConflictRecord],
    rules: &[AlertRule],
    before: &PriorState,
    selected: Option<&str>,
) -> Vec<AlertFiring> {
    let mut firings = Vec::new();
    let ip = event.ip.to_string();
    let source = format!("{:?}", event.source);
    for rule in rules {
        let should_fire = match rule.rule_type.as_str() {
            "new_mac" => before.new_mac(event),
            "ip_conflict" => conflicts
                .iter()
                .any(|c| c.conflict_type == "ip_user_change" || c.conflict_type == "duplicate_mac"),
            "user_change" => {
                selected == Some(event.user.as_str())
                    && before.owner.as_ref().is_some_and(|old| old != &event.user)
            }
            "new_subnet" => before.new_subnet,
            _ => false,
        };

        if !should_fire {
            continue;
        }

        let details = json!({
            "event_timestamp": event.timestamp.to_rfc3339(),
            "event_ip": ip,
            "event_user": event.user,
            "event_mac": event.mac,
            "event_source": source,
            "conflicts": conflicts,
            "conditions": rule.conditions,
        })
        .to_string();

        firings.push(AlertFiring {
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            rule_type: rule.rule_type.clone(),
            severity: rule.severity.clone(),
            ip: Some(event.ip.to_string()),
            mac: event.mac.clone(),
            user_name: Some(event.user.clone()),
            source: format!("{:?}", event.source),
            details,
            webhook_url: rule.action_webhook_url.clone(),
            webhook_headers: rule.action_webhook_headers.clone(),
            action_log: rule.action_log,
            cooldown_seconds: rule.cooldown_seconds.clamp(0, 86_400),
        });
    }

    firings
}

/// Reserve a cooldown slot under the same writer lock as all destinations.
/// A rejected candidate cannot advance the stored time.
async fn reserve(conn: &mut SqliteConnection, f: &AlertFiring, now: DateTime<Utc>) -> Result<bool> {
    let result = sqlx::query(
        "INSERT INTO alert_cooldowns(rule_id,ip,mac,username,source,last_ms)
         VALUES (?,?,?,?,?,?)
         ON CONFLICT(rule_id,ip,mac,username,source) DO UPDATE SET last_ms=excluded.last_ms
         WHERE ?7=0 OR last_ms <= excluded.last_ms - ?7",
    )
    .bind(f.rule_id)
    .bind(f.ip.as_deref().unwrap_or_default())
    .bind(f.mac.as_deref().unwrap_or_default())
    .bind(f.user_name.as_deref().unwrap_or_default())
    .bind(&f.source)
    .bind(now.timestamp_millis())
    .bind(f.cooldown_seconds.clamp(0, 86400) * 1000)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub struct AlertDecision {
    pub publish: bool,
    pub history_id: Option<i64>,
}

pub async fn record(
    conn: &mut SqliteConnection,
    f: &AlertFiring,
    event_id: Option<i64>,
    now: DateTime<Utc>,
) -> Result<AlertDecision> {
    let publish = reserve(conn, f, now).await?;
    let status = if !publish {
        "skipped"
    } else if f.webhook_url.as_ref().is_some_and(|v| !v.is_empty()) {
        "pending"
    } else {
        "no_webhook"
    };
    let history_id = if f.action_log {
        Some(sqlx::query_scalar(
            "INSERT INTO alert_history (rule_id,rule_name,rule_type,severity,ip,mac,user_name,source,details,
                webhook_status,fired_at,event_id)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id")
            .bind(f.rule_id).bind(&f.rule_name).bind(&f.rule_type).bind(&f.severity)
            .bind(&f.ip).bind(&f.mac).bind(&f.user_name).bind(&f.source).bind(&f.details)
            .bind(status).bind(now).bind(event_id).fetch_one(conn).await?)
    } else {
        None
    };
    Ok(AlertDecision {
        publish,
        history_id,
    })
}

/// Sends webhook for a single firing with a strict 5-second timeout.
///
/// Parameters: `client` - HTTP client, `url` - webhook URL, `firing` - alert data.
/// Returns: `(webhook_status, webhook_response)` for history storage.
pub async fn send_webhook(
    client: &reqwest::Client,
    url: &str,
    firing: &AlertFiring,
    delivery_id: &str,
    created_at: DateTime<Utc>,
) -> (String, Option<String>) {
    let resolved_target = match resolve_webhook_target(url).await {
        Ok(target) => target,
        Err(err) => {
            warn!("Alert webhook destination rejected");
            return ("failed".to_string(), Some(truncate_to_500(err)));
        }
    };
    let pinned_client = if resolved_target.requires_dns_pinning {
        match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&resolved_target.host, &resolved_target.addrs)
            .build()
        {
            Ok(pinned) => Some(pinned),
            Err(err) => {
                warn!("Alert webhook pinned client build failed");
                return (
                    "failed".to_string(),
                    Some(truncate_to_500(format!(
                        "webhook client initialization failed: {err}"
                    ))),
                );
            }
        }
    } else {
        None
    };
    let request = pinned_client.as_ref().unwrap_or(client).post(url);
    post_alert(request, firing, delivery_id, created_at).await
}

async fn post_alert(
    request: reqwest::RequestBuilder,
    firing: &AlertFiring,
    delivery_id: &str,
    created_at: DateTime<Utc>,
) -> (String, Option<String>) {
    let details_json = serde_json::from_str::<Value>(&firing.details)
        .unwrap_or_else(|_| json!({ "raw": firing.details }));
    let payload = json!({
        "alert": firing.rule_name,
        "type": firing.rule_type,
        "severity": firing.severity,
        "ip": firing.ip,
        "user": firing.user_name,
        "mac": firing.mac,
        "source": firing.source,
        "details": details_json,
        "timestamp": created_at.to_rfc3339(),
        "delivery_id":delivery_id,
    });

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(extra) = build_extra_headers(firing.webhook_headers.as_deref()) {
        for (key, value) in extra {
            headers.insert(key, value);
        }
    }

    let request = request
        .headers(headers)
        .header("Idempotency-Key", delivery_id)
        .json(&payload);
    let response = timeout(Duration::from_secs(5), request.send()).await;

    match response {
        Ok(Ok(resp)) if !resp.status().is_success() => {
            ("failed".into(), Some(format!("HTTP {}", resp.status())))
        }
        Ok(Ok(resp)) => {
            let body = match timeout(Duration::from_secs(5), resp.text()).await {
                Ok(Ok(text)) => truncate_response(text),
                Ok(Err(_)) => {
                    warn!("Alert webhook response read failed");
                    None
                }
                Err(_) => {
                    warn!("Alert webhook response timeout");
                    None
                }
            };
            ("sent".to_string(), body)
        }
        Ok(Err(e)) => {
            warn!("Alert webhook send failed");
            ("failed".to_string(), Some(truncate_to_500(e.to_string())))
        }
        Err(_) => {
            warn!("Alert webhook timeout");
            ("failed".to_string(), Some("timeout".to_string()))
        }
    }
}

/// Parses optional JSON header map for webhook requests.
///
/// Parameters: `raw` - optional JSON object string.
/// Returns: parsed header entries or `None` on invalid input.
fn build_extra_headers(raw: Option<&str>) -> Option<Vec<(HeaderName, HeaderValue)>> {
    let Some(raw_json) = raw else {
        return Some(Vec::new());
    };
    let value = serde_json::from_str::<Value>(raw_json).ok()?;
    let map = value.as_object()?;
    let mut headers = Vec::new();
    for (k, v) in map {
        let Some(vs) = v.as_str() else {
            continue;
        };
        let Ok(name) = HeaderName::from_str(k) else {
            continue;
        };
        if name == HOST || name == "idempotency-key" {
            continue;
        }
        let Ok(val) = HeaderValue::from_str(vs) else {
            continue;
        };
        headers.push((name, val));
    }
    Some(headers)
}

/// Truncates response body text to 500 characters for DB storage.
///
/// Parameters: `text` - raw response body.
/// Returns: optional truncated body.
fn truncate_response(text: String) -> Option<String> {
    if text.is_empty() {
        None
    } else {
        Some(truncate_to_500(text))
    }
}

/// Truncates string to max 500 UTF-8 characters.
///
/// Parameters: `text` - source text.
/// Returns: truncated text.
fn truncate_to_500(text: String) -> String {
    text.chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueid_common::db::init_db;

    fn sample_firing() -> AlertFiring {
        AlertFiring {
            rule_id: 1,
            rule_name: "test-rule".to_string(),
            rule_type: "new_mac".to_string(),
            severity: "warning".to_string(),
            ip: None,
            mac: Some("AA:BB:CC:DD:EE:FF".to_string()),
            user_name: Some("alice".to_string()),
            source: "AdLog".to_string(),
            details: "{\"ok\":true}".to_string(),
            webhook_url: Some("https://example.com/hook".to_string()),
            webhook_headers: None,
            action_log: true,
            cooldown_seconds: 300,
        }
    }

    #[test]
    fn test_build_extra_headers_drops_host_header() {
        let headers = build_extra_headers(Some(r#"{"Host":"internal.local","X-Test":"ok"}"#))
            .expect("headers should parse");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, HeaderName::from_static("x-test"));
        assert_eq!(headers[0].1, HeaderValue::from_static("ok"));
    }

    #[tokio::test]
    async fn webhook_retries_send_one_id_and_one_timestamp_after_lost_success() {
        use axum::{http::StatusCode, routing::post, Json, Router};
        use std::sync::{Arc, Mutex};
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = received.clone();
        let app = Router::new().route(
            "/",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let sink = sink.clone();
                async move {
                    let mut requests = sink.lock().unwrap();
                    let keys: Vec<_> = headers
                        .get_all("idempotency-key")
                        .iter()
                        .map(|h| h.to_str().unwrap().to_owned())
                        .collect();
                    requests.push((keys, body));
                    if requests.len() == 1 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut firing = sample_firing();
        firing.webhook_headers = Some(r#"{"Idempotency-Key":"override"}"#.into());
        let created = Utc::now();
        for expected in ["failed", "sent"] {
            let (status, _) = post_alert(client.post(&url), &firing, "stable-id", created).await;
            assert_eq!(status, expected);
        }
        task.abort();
        let requests = received.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[0].0, ["stable-id"]);
        assert_eq!(requests[0].1["delivery_id"], "stable-id");
    }

    #[tokio::test]
    async fn test_send_webhook_blocks_loopback_destination() {
        let client = reqwest::Client::builder()
            .build()
            .expect("build client failed");
        let firing = sample_firing();
        let (status, response) = send_webhook(
            &client,
            "http://127.0.0.1:18080/hook",
            &firing,
            "test",
            Utc::now(),
        )
        .await;

        assert_eq!(status, "failed");
        assert!(
            response
                .unwrap_or_default()
                .contains("blocked webhook destination"),
            "expected loopback block response"
        );
    }

    #[tokio::test]
    async fn test_cooldown_key_uses_user_mac_and_source() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        sqlx::query(
            "INSERT INTO alert_rules (id, name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES (1, 'test-rule', 1, 'new_mac', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .expect("insert alert rule failed");
        let mut firing = sample_firing();
        assert!(
            reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap()
        );
        firing.user_name = Some("bob".to_string());
        assert!(
            reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap(),
            "different user should not share cooldown bucket"
        );

        firing.user_name = Some("alice".to_string());
        assert!(
            !reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap(),
            "same rule/user/mac/source should stay on cooldown"
        );
    }

    // ── Phase 1: evaluate_event rule type coverage ──

    fn test_event(ip: &str, user: &str, mac: Option<&str>) -> IdentityEvent {
        IdentityEvent {
            source: trueid_common::model::SourceType::AdLog,
            ip: ip.parse::<std::net::IpAddr>().expect("ip parse failed"),
            user: user.to_string(),
            timestamp: chrono::Utc::now(),
            raw_data: format!("test event for {ip}"),
            mac: mac.map(|m| m.to_string()),
            confidence_score: 90,
        }
    }

    fn make_rule(id: i64, name: &str, rule_type: &str) -> AlertRule {
        AlertRule {
            id,
            name: name.to_string(),
            enabled: true,
            rule_type: rule_type.to_string(),
            severity: "warning".to_string(),
            conditions: None,
            action_webhook_url: None,
            action_webhook_headers: None,
            action_log: true,
            cooldown_seconds: 300,
        }
    }

    fn make_source_down_rule(
        id: i64,
        name: &str,
        adapter_name: &str,
        silence_seconds: i64,
    ) -> AlertRule {
        let mut rule = make_rule(id, name, "source_down");
        rule.conditions = Some(
            json!({
                "source": adapter_name,
                "silence_seconds": silence_seconds,
            })
            .to_string(),
        );
        rule
    }

    fn adapter_status(
        name: &str,
        last_event_at: Option<DateTime<Utc>>,
        status: &str,
    ) -> AdapterStatus {
        AdapterStatus {
            name: name.to_string(),
            protocol: "UDP".to_string(),
            bind: "0.0.0.0:0".to_string(),
            status: status.to_string(),
            last_event_at,
            events_total: 0,
        }
    }

    #[tokio::test]
    async fn test_new_mac_fires_when_mac_unseen() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "new-mac-rule", "new_mac")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "new_mac");
        assert_eq!(firings[0].rule_name, "new-mac-rule");
    }

    #[tokio::test]
    async fn test_new_mac_does_not_fire_when_mac_exists() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(
            test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01")),
            None,
        )
        .await
        .unwrap();

        let event = test_event("10.0.0.2", "bob", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "new-mac-rule", "new_mac")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert!(
            firings.is_empty(),
            "existing active MAC should not trigger new_mac"
        );
    }

    #[tokio::test]
    async fn test_new_mac_does_not_fire_without_mac() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", None);
        let rules = vec![make_rule(1, "new-mac-rule", "new_mac")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert!(
            firings.is_empty(),
            "event without MAC should not trigger new_mac"
        );
    }

    #[tokio::test]
    async fn test_ip_conflict_fires_on_ip_user_change() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "conflict-rule", "ip_conflict")];

        let conflicts = vec![ConflictRecord {
            id: 1,
            conflict_type: "ip_user_change".to_string(),
            severity: "warning".to_string(),
            ip: Some("10.0.0.1".to_string()),
            mac: None,
            user_old: Some("bob".to_string()),
            user_new: Some("alice".to_string()),
            source: "AdLog".to_string(),
            details: None,
            detected_at: chrono::Utc::now(),
            resolved_at: None,
            resolved_by: None,
        }];

        let firings = evaluate_event(db.pool(), &event, &conflicts, &rules).await;

        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "ip_conflict");
    }

    #[tokio::test]
    async fn test_ip_conflict_fires_on_duplicate_mac() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "conflict-rule", "ip_conflict")];

        let conflicts = vec![ConflictRecord {
            id: 1,
            conflict_type: "duplicate_mac".to_string(),
            severity: "critical".to_string(),
            ip: Some("10.0.0.1".to_string()),
            mac: Some("AA:BB:CC:DD:EE:01".to_string()),
            user_old: None,
            user_new: Some("alice".to_string()),
            source: "AdLog".to_string(),
            details: None,
            detected_at: chrono::Utc::now(),
            resolved_at: None,
            resolved_by: None,
        }];

        let firings = evaluate_event(db.pool(), &event, &conflicts, &rules).await;

        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "ip_conflict");
    }

    #[tokio::test]
    async fn test_ip_conflict_ignores_mac_ip_conflict_type() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "conflict-rule", "ip_conflict")];

        let conflicts = vec![ConflictRecord {
            id: 1,
            conflict_type: "mac_ip_conflict".to_string(),
            severity: "info".to_string(),
            ip: Some("10.0.0.1".to_string()),
            mac: Some("AA:BB:CC:DD:EE:01".to_string()),
            user_old: None,
            user_new: Some("alice".to_string()),
            source: "AdLog".to_string(),
            details: None,
            detected_at: chrono::Utc::now(),
            resolved_at: None,
            resolved_by: None,
        }];

        let firings = evaluate_event(db.pool(), &event, &conflicts, &rules).await;

        assert!(
            firings.is_empty(),
            "mac_ip_conflict (info) alone should not trigger ip_conflict rule"
        );
    }

    #[tokio::test]
    async fn test_user_change_fires_when_user_differs_from_mapping() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(
            test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01")),
            None,
        )
        .await
        .unwrap();

        let event = test_event("10.0.0.1", "bob", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "user-change-rule", "user_change")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "user_change");
    }

    #[tokio::test]
    async fn test_user_change_does_not_fire_for_same_user() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(
            test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01")),
            None,
        )
        .await
        .unwrap();

        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "user-change-rule", "user_change")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert!(
            firings.is_empty(),
            "same user should not trigger user_change"
        );
    }

    #[tokio::test]
    async fn test_user_change_does_not_fire_for_unknown_ip() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.99", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "user-change-rule", "user_change")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert!(
            firings.is_empty(),
            "unmapped IP should not trigger user_change"
        );
    }

    #[tokio::test]
    async fn test_new_subnet_fires_for_empty_subnet() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("192.168.1.50", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "new-subnet-rule", "new_subnet")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "new_subnet");
    }

    #[tokio::test]
    async fn test_new_subnet_does_not_fire_when_subnet_has_mappings() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(
            test_event("192.168.1.10", "existing-user", Some("BB:CC:DD:EE:FF:01")),
            None,
        )
        .await
        .unwrap();

        let event = test_event("192.168.1.50", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "new-subnet-rule", "new_subnet")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert!(
            firings.is_empty(),
            "subnet with existing mappings should not trigger new_subnet"
        );
    }

    #[test]
    fn test_source_down_never_fires_for_never_seen_adapter() {
        let now = Utc::now();
        let rules = vec![make_source_down_rule(1, "source-down-rule", "AD TLS", 300)];
        let adapters = vec![adapter_status("AD TLS", None, "idle")];
        let mut state = HashMap::new();

        let firings = evaluate_source_down_rules(&adapters, &rules, &mut state, now);

        assert!(firings.is_empty());
        assert_eq!(state.get(&1).unwrap().state, SourceDownState::Unknown);
    }

    #[test]
    fn test_source_down_fires_once_after_silence_threshold() {
        let now = Utc::now();
        let rules = vec![make_source_down_rule(1, "source-down-rule", "AD TLS", 300)];
        let adapters = vec![adapter_status(
            "AD TLS",
            Some(now - chrono::Duration::seconds(301)),
            "idle",
        )];
        let mut state = HashMap::new();

        let first = evaluate_source_down_rules(&adapters, &rules, &mut state, now);
        let second = evaluate_source_down_rules(&adapters, &rules, &mut state, now);

        assert_eq!(first.len(), 1);
        assert_eq!(first[0].source, "AD TLS");
        assert_eq!(first[0].rule_type, "source_down");
        assert!(first[0].ip.is_none());
        assert_eq!(state.get(&1).unwrap().state, SourceDownState::Down);
        assert!(
            second.is_empty(),
            "down adapter should not retrigger without recovery"
        );
    }

    #[test]
    fn test_source_down_recovers_and_rearms_after_new_activity() {
        let now = Utc::now();
        let rules = vec![make_source_down_rule(
            1,
            "source-down-rule",
            "DHCP TLS",
            300,
        )];
        let mut state = HashMap::new();

        let down_snapshot = vec![adapter_status(
            "DHCP TLS",
            Some(now - chrono::Duration::seconds(305)),
            "idle",
        )];
        let recovery_snapshot = vec![adapter_status(
            "DHCP TLS",
            Some(now - chrono::Duration::seconds(5)),
            "active",
        )];
        let down_again_snapshot = vec![adapter_status(
            "DHCP TLS",
            Some(now - chrono::Duration::seconds(400)),
            "idle",
        )];

        let first = evaluate_source_down_rules(&down_snapshot, &rules, &mut state, now);
        let recovery = evaluate_source_down_rules(
            &recovery_snapshot,
            &rules,
            &mut state,
            now + chrono::Duration::seconds(10),
        );
        let second = evaluate_source_down_rules(
            &down_again_snapshot,
            &rules,
            &mut state,
            now + chrono::Duration::seconds(500),
        );

        assert_eq!(first.len(), 1);
        assert!(recovery.is_empty(), "recovery only resets state in v1");
        assert_eq!(state.get(&1).unwrap().state, SourceDownState::Down);
        assert_eq!(second.len(), 1, "adapter should rearm after recovery");
    }

    #[test]
    fn test_source_down_rule_source_change_resets_state_for_new_adapter() {
        let now = Utc::now();
        let stale_ad_snapshot = vec![
            adapter_status("AD TLS", Some(now - chrono::Duration::seconds(305)), "idle"),
            adapter_status(
                "DHCP TLS",
                Some(now - chrono::Duration::seconds(5)),
                "active",
            ),
        ];
        let stale_dhcp_snapshot = vec![
            adapter_status("AD TLS", Some(now - chrono::Duration::seconds(305)), "idle"),
            adapter_status(
                "DHCP TLS",
                Some(now - chrono::Duration::seconds(400)),
                "idle",
            ),
        ];
        let mut state = HashMap::new();

        let initial_rule = vec![make_source_down_rule(1, "source-down-rule", "AD TLS", 300)];
        let initial =
            evaluate_source_down_rules(&stale_ad_snapshot, &initial_rule, &mut state, now);

        let switched_rule = vec![make_source_down_rule(
            1,
            "source-down-rule",
            "DHCP TLS",
            300,
        )];
        let after_switch = evaluate_source_down_rules(
            &stale_ad_snapshot,
            &switched_rule,
            &mut state,
            now + chrono::Duration::seconds(10),
        );

        assert_eq!(initial.len(), 1, "initial stale adapter should fire once");
        assert!(
            after_switch.is_empty(),
            "switch to active adapter should reset state"
        );
        assert_eq!(state.get(&1).unwrap().adapter_name, "DHCP TLS");
        assert_eq!(state.get(&1).unwrap().state, SourceDownState::Up);

        let after_new_silence = evaluate_source_down_rules(
            &stale_dhcp_snapshot,
            &switched_rule,
            &mut state,
            now + chrono::Duration::seconds(500),
        );

        assert_eq!(
            after_new_silence.len(),
            1,
            "new adapter should be able to fire after becoming stale"
        );
        assert_eq!(after_new_silence[0].source, "DHCP TLS");
        assert_eq!(state.get(&1).unwrap().state, SourceDownState::Down);
    }

    #[test]
    fn test_source_down_invalid_conditions_are_skipped() {
        let now = Utc::now();
        let mut bad_rule = make_rule(1, "bad-source-down", "source_down");
        bad_rule.conditions = Some("{\"source\":\"Unknown Adapter\"}".to_string());
        let adapters = vec![adapter_status(
            "AD TLS",
            Some(now - chrono::Duration::seconds(600)),
            "idle",
        )];
        let mut state = HashMap::new();

        let firings = evaluate_source_down_rules(&adapters, &[bad_rule], &mut state, now);

        assert!(firings.is_empty());
        assert!(state.is_empty());
    }

    #[tokio::test]
    async fn test_unknown_rule_type_never_fires() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let rules = vec![make_rule(1, "bogus-rule", "nonexistent_type")];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert!(firings.is_empty(), "unknown rule type should never fire");
    }

    // ── Phase 1: multiple rules fire independently ──

    #[tokio::test]
    async fn test_multiple_rules_fire_independently() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        db.upsert_mapping(
            test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01")),
            None,
        )
        .await
        .unwrap();

        let event = test_event("10.0.0.1", "bob", Some("FF:EE:DD:CC:BB:AA"));
        let conflicts = vec![ConflictRecord {
            id: 1,
            conflict_type: "ip_user_change".to_string(),
            severity: "warning".to_string(),
            ip: Some("10.0.0.1".to_string()),
            mac: None,
            user_old: Some("alice".to_string()),
            user_new: Some("bob".to_string()),
            source: "AdLog".to_string(),
            details: None,
            detected_at: chrono::Utc::now(),
            resolved_at: None,
            resolved_by: None,
        }];
        let rules = vec![
            make_rule(1, "new-mac-rule", "new_mac"),
            make_rule(2, "conflict-rule", "ip_conflict"),
            make_rule(3, "user-change-rule", "user_change"),
        ];

        let firings = evaluate_event(db.pool(), &event, &conflicts, &rules).await;

        let types: Vec<&str> = firings.iter().map(|f| f.rule_type.as_str()).collect();
        assert!(
            types.contains(&"new_mac"),
            "new_mac should fire for unseen MAC"
        );
        assert!(
            types.contains(&"ip_conflict"),
            "ip_conflict should fire for ip_user_change"
        );
        assert!(
            types.contains(&"user_change"),
            "user_change should fire for different user"
        );
    }

    // ── Phase 1: firing details and metadata ──

    #[tokio::test]
    async fn test_firing_metadata_correctness() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = test_event("10.0.0.1", "alice", Some("AA:BB:CC:DD:EE:01"));
        let mut rule = make_rule(42, "test-meta", "new_mac");
        rule.severity = "critical".to_string();
        rule.cooldown_seconds = 120;
        let rules = vec![rule];

        let firings = evaluate_event(db.pool(), &event, &[], &rules).await;

        assert_eq!(firings.len(), 1);
        let f = &firings[0];
        assert_eq!(f.rule_id, 42);
        assert_eq!(f.rule_name, "test-meta");
        assert_eq!(f.severity, "critical");
        assert_eq!(f.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(f.mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
        assert_eq!(f.user_name.as_deref(), Some("alice"));
        assert_eq!(f.cooldown_seconds, 120);

        let details: serde_json::Value = serde_json::from_str(&f.details).unwrap();
        assert_eq!(details["event_ip"], "10.0.0.1");
        assert_eq!(details["event_user"], "alice");
    }

    // ── Phase 1: cooldown edge cases ──

    #[tokio::test]
    async fn test_cooldown_different_source_not_shared() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        sqlx::query(
            "INSERT INTO alert_rules (id, name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES (1, 'test-rule', 1, 'new_mac', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();
        let mut firing = sample_firing();
        assert!(
            reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap()
        );
        firing.source = "Radius".to_string();
        assert!(
            reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap(),
            "different source should not share cooldown bucket"
        );
    }

    #[tokio::test]
    async fn test_cooldown_different_mac_not_shared() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        sqlx::query(
            "INSERT INTO alert_rules (id, name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES (1, 'test-rule', 1, 'new_mac', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();
        let mut firing = sample_firing();
        assert!(
            reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap()
        );
        firing.mac = Some("11:22:33:44:55:66".to_string());
        assert!(
            reserve(&mut db.pool().acquire().await.unwrap(), &firing, Utc::now())
                .await
                .unwrap(),
            "different MAC should not share cooldown bucket"
        );
    }

    // ── Phase 1: webhook security ──
    // (is_forbidden_webhook_ip coverage moved to webhook_guard tests)

    // ── Phase 1: build_extra_headers edge cases ──

    #[test]
    fn test_build_extra_headers_none_input() {
        let headers = build_extra_headers(None);
        assert!(headers.is_some());
        assert!(headers.unwrap().is_empty());
    }

    #[test]
    fn test_build_extra_headers_invalid_json() {
        let headers = build_extra_headers(Some("not json"));
        assert!(headers.is_none());
    }

    #[test]
    fn test_build_extra_headers_skips_non_string_values() {
        let headers =
            build_extra_headers(Some(r#"{"X-Valid":"ok","X-Num":42}"#)).expect("should parse");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0.as_str(), "x-valid");
    }

    // ── Phase 1: load_rules from database ──

    #[tokio::test]
    async fn test_load_rules_returns_only_enabled() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('enabled-rule', 1, 'new_mac', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('disabled-rule', 0, 'new_mac', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();

        let rules = load_rules(db.pool()).await.unwrap();

        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "enabled-rule");
    }

    #[tokio::test]
    async fn test_load_rules_empty_table() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        let rules = load_rules(db.pool()).await.unwrap();

        assert!(rules.is_empty());
    }
}

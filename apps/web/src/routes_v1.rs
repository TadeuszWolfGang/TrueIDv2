//! Legacy v1 and lookup handlers used by dashboard and regressions.

use anyhow::Result;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::sync::Arc;
use tracing::warn;
use trueid_common::db::{Db, KEY_CHECK_HEADER, KEY_CHECK_MARKER, MAPPING_SELECT};
use trueid_common::model::DeviceMapping;
use trueid_common::pagination::PaginationParams;

use crate::routes_proxy::proxy_to_engine;
use crate::AppState;

/// Extracts the DB handle from state or returns a 503 JSON response.
///
/// Parameters: `state` - shared app state.
/// Returns: database handle or HTTP error tuple when DB is unavailable.
pub(crate) fn require_db(
    state: &AppState,
) -> Result<&Arc<Db>, (StatusCode, Json<serde_json::Value>)> {
    state.db.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "Database unavailable",
                "hint": "Run 'cargo run -p trueid-engine' to initialize the database, then restart the web server.",
                "docs": "See README.md for setup instructions."
            })),
        )
    })
}

/// Health endpoint.
///
/// Parameters: none.
/// Returns: HTTP 200 status code.
pub(crate) async fn health() -> StatusCode {
    StatusCode::OK
}

/// Only publish aggregate readiness. Keep diagnostics behind existing access controls.
pub(crate) async fn ready(State(s): State<AppState>) -> impl IntoResponse {
    let (code, status) = if check_dependencies(&s).await.is_ok() {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    };
    (
        code,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"status":status})),
    )
}

async fn check_dependencies(s: &AppState) -> Result<()> {
    use std::time::Duration;
    // Bound public probe concurrency and avoid queuing behind other probes.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    static CLIENT: std::sync::LazyLock<reqwest::Result<reqwest::Client>> =
        std::sync::LazyLock::new(|| {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(1500))
                .build()
        });
    let _slot = SLOTS.try_acquire()?;
    let db =
        s.db.as_ref()
            .ok_or_else(|| anyhow::anyhow!("no database"))?;
    tokio::time::timeout(Duration::from_millis(500), db.check_ready()).await??;
    let client = CLIENT
        .as_ref()
        .map_err(|_| anyhow::anyhow!("probe unavailable"))?;
    let mut request = client.get(format!(
        "{}/engine/ready",
        s.engine_url.trim_end_matches('/')
    ));
    if let Some(token) = &s.engine_service_token {
        request = request.header("X-Service-Token", token);
    }
    // Never send the key itself, a stable fingerprint or an integration secret.
    if db.encryption_key_present().is_some() {
        let mut check =
            axum::http::HeaderValue::from_str(&db.encrypt_config_value(KEY_CHECK_MARKER)?)?;
        check.set_sensitive(true);
        request = request.header(KEY_CHECK_HEADER, check);
    } else {
        anyhow::ensure!(s.dev_mode);
    }
    let response = request.send().await?;
    anyhow::ensure!(response.status() == StatusCode::OK);
    let report = response.json::<serde_json::Value>().await?;
    anyhow::ensure!(report["status"] == "ready");
    Ok(())
}

/// Proxies v1 stats endpoint to engine.
///
/// Parameters: `s` - shared app state.
/// Returns: proxied stats response.
pub(crate) async fn api_v1_stats(
    State(s): State<AppState>,
) -> Result<impl IntoResponse, StatusCode> {
    proxy_to_engine(&s, reqwest::Method::GET, "/engine/status/stats", None).await
}

/// Query params for mappings list.
#[derive(Deserialize)]
pub(crate) struct MappingsQuery {
    source: Option<String>,
    search: Option<String>,
    active: Option<bool>,
    page: Option<i64>,
    per_page: Option<i64>,
    sort: Option<String>,
    order: Option<String>,
}

/// Paginated mappings response.
#[derive(Serialize)]
pub(crate) struct PaginatedMappings {
    data: Vec<DeviceMapping>,
    snapshot: String,
    total: i64,
    page: i64,
    per_page: i64,
}

/// Lists mappings with filters and pagination.
///
/// Parameters: `q` - filter and pagination query, `s` - shared app state.
/// Returns: paginated mappings payload or structured HTTP error.
pub(crate) async fn api_v1_mappings(
    Query(q): Query<MappingsQuery>,
    State(s): State<AppState>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(&s)?;
    let pagination = PaginationParams {
        page: q.page.map(|v| v as u32),
        limit: q.per_page.map(|v| v as u32),
    };
    let page = i64::from(pagination.page_or(1));
    let per_page = i64::from(pagination.limit_or(50, 200));
    let offset = pagination.offset(50, 200);

    let sort_col = match q.sort.as_deref() {
        Some("ip") => "m.ip",
        Some("user") => "m.user",
        Some("confidence") => "m.confidence",
        Some("source") => "m.source",
        _ => "m.last_seen_utc",
    };
    let order = if q.order.as_deref() == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };

    let mut conditions = Vec::new();
    let mut binds: Vec<String> = Vec::new();

    if let Some(ref src) = q.source {
        conditions.push("m.source = ?");
        binds.push(src.clone());
    }
    if let Some(active) = q.active {
        if active {
            conditions.push("m.is_active = true");
        } else {
            conditions.push("m.is_active = false");
        }
    }
    if let Some(ref search) = q.search {
        conditions.push("(m.ip LIKE ? OR m.user LIKE ? OR m.mac LIKE ? OR m.vendor LIKE ?)");
        let like = format!("%{}%", search);
        binds.push(like.clone());
        binds.push(like.clone());
        binds.push(like.clone());
        binds.push(like);
    }

    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) as c FROM mappings m {}", where_clause);
    let data_sql = format!(
        "{MAPPING_SELECT}
         FROM mappings m
         LEFT JOIN subnets s ON m.subnet_id = s.id
         LEFT JOIN dns_cache d ON m.ip = d.ip
         {where_clause} ORDER BY {sort_col} {order}, m.ip ASC LIMIT ? OFFSET ?",
    );

    let failure = |e: sqlx::Error| {
        warn!(error = %e, "Mappings snapshot failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error":"query failed"})),
        )
    };
    let mut tx = db.pool().begin().await.map_err(failure)?;
    let snapshot: String =
        sqlx::query_scalar("SELECT version FROM mapping_snapshot WHERE singleton=1")
            .fetch_one(&mut *tx)
            .await
            .map_err(failure)?;

    let total: i64 = {
        let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str()));
        for b in &binds {
            q = q.bind(b.clone());
        }
        q.fetch_one(&mut *tx).await.map_err(|e| {
            warn!(error = %e, "Mappings count query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "query failed"})),
            )
        })?
    };

    let rows = {
        let mut q = sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str()));
        for b in &binds {
            q = q.bind(b.clone());
        }
        q = q.bind(per_page).bind(offset);
        q.fetch_all(&mut *tx).await.map_err(|e| {
            warn!(error = %e, "Mappings data query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "query failed"})),
            )
        })?
    };

    let mut data = Vec::with_capacity(rows.len());
    for row in rows {
        let mapping = DeviceMapping::from_row(&row).map_err(|e| {
            warn!(error = %e, "Mappings row decode failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "query failed"})),
            )
        })?;
        data.push(mapping);
    }

    tx.commit().await.map_err(failure)?;
    Ok(Json(PaginatedMappings {
        snapshot,
        data,
        total,
        page,
        per_page,
    }))
}

/// Query params for events list.
#[derive(Deserialize)]
pub(crate) struct EventsQuery {
    after_id: Option<i64>,
    source: Option<String>,
    ip: Option<String>,
    user: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<i64>,
}

/// Lists events with filters.
///
/// Parameters: `q` - filter query, `s` - shared app state.
/// Returns: event array or structured HTTP error.
pub(crate) async fn api_v1_events(
    Query(q): Query<EventsQuery>,
    State(s): State<AppState>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(&s)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    if let Some(after) = q.after_id {
        if after < 0
            || q.ip.is_some()
            || q.user.is_some()
            || q.source.is_some()
            || q.since.is_some()
            || q.until.is_some()
        {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"invalid event cursor or filters"})),
            ));
        }
        let page = event_page(db, after, limit).await.map_err(|e| {
            warn!(error=%e,"Event cursor query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"event cursor failed"})),
            )
        })?;
        return page.map(Json).ok_or((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error":"event_history_gap"})),
        ));
    }
    let since_dt = q
        .since
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).single().unwrap());

    let mut conditions = vec!["timestamp > ?".to_string()];
    let mut str_binds: Vec<String> = Vec::new();

    if let Some(ref src) = q.source {
        conditions.push("source = ?".into());
        str_binds.push(src.clone());
    }
    if let Some(ref ip) = q.ip {
        conditions.push("ip = ?".into());
        str_binds.push(ip.clone());
    }
    if let Some(ref user) = q.user {
        conditions.push("user = ?".into());
        str_binds.push(user.clone());
    }

    let q_until = q.until;
    if q_until.is_some() {
        conditions.push("timestamp < ?".into());
    }

    let where_clause = format!("WHERE {}", conditions.join(" AND "));
    let sql = format!(
        "SELECT id, ip, user, source, timestamp, raw_data, windows_event_id, windows_record_id, event_kind, outcome, agent, source_time, received_at, source_status FROM events {} ORDER BY timestamp DESC LIMIT ?",
        where_clause,
    );

    let pool = db.pool();
    let rows = {
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(since_dt);
        for b in &str_binds {
            q = q.bind(b.clone());
        }
        if let Some(until_ts) = q_until {
            let until_dt = Utc
                .timestamp_opt(until_ts, 0)
                .single()
                .unwrap_or_else(Utc::now);
            q = q.bind(until_dt);
        }
        q = q.bind(limit);
        q.fetch_all(pool).await.map_err(|e| {
            warn!(error = %e, "Events query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "query failed"})),
            )
        })?
    };

    let mut results = Vec::with_capacity(rows.len());
    for r in rows {
        results.push(trueid_common::model::StoredEvent {
            id: r.try_get("id").unwrap_or(0),
            ip: r.try_get("ip").unwrap_or_default(),
            user: r.try_get("user").unwrap_or_default(),
            source: r.try_get("source").unwrap_or_default(),
            timestamp: r.try_get("timestamp").unwrap_or_else(|_| Utc::now()),
            raw_data: r.try_get("raw_data").unwrap_or_default(),
            windows_event_id: r.try_get("windows_event_id").unwrap_or_default(),
            windows_record_id: r.try_get("windows_record_id").unwrap_or_default(),
            event_kind: r.try_get("event_kind").unwrap_or_default(),
            outcome: r.try_get("outcome").unwrap_or_default(),
            agent: r.try_get("agent").unwrap_or_default(),
            source_time: r.try_get("source_time").unwrap_or_default(),
            received_at: r.try_get("received_at").unwrap_or_default(),
            source_status: r.try_get("source_status").unwrap_or_default(),
        });
    }

    Ok(Json(serde_json::json!(results)))
}

/// Read the cursor anchor, high-water mark and page in one SQLite snapshot.
/// Never infer completeness from a short page after retention or restore.
async fn event_page(db: &Db, after: i64, limit: i64) -> Result<Option<serde_json::Value>> {
    let mut tx = db.pool().begin().await?;
    let high: i64 = sqlx::query_scalar(
        "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='events'),0)",
    )
    .fetch_one(&mut *tx)
    .await?;
    if high < after {
        return Ok(None);
    }
    let rows=sqlx::query("SELECT id,ip,user,source,timestamp,raw_data FROM events WHERE id>=? ORDER BY id ASC LIMIT ?")
        .bind(after).bind(limit+i64::from(after>0)).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    let expected = (high - after).min(limit);
    if rows.len() as i64 != expected + i64::from(after > 0) {
        return Ok(None);
    }
    let mut data = Vec::new();
    let mut anchor = String::new();
    let mut next = after.max(1);
    for row in rows {
        let id: i64 = row.try_get("id")?;
        if id != next {
            return Ok(None);
        }
        next = next.saturating_add(1);
        let mut item = serde_json::json!({
            "id":id,"ip":row.try_get::<String,_>("ip")?,
            "user":row.try_get::<String,_>("user")?,"source":row.try_get::<String,_>("source")?,
            "timestamp":row.try_get::<chrono::DateTime<Utc>,_>("timestamp")?,
            "raw_data":row.try_get::<String,_>("raw_data")?
        });
        let token = trueid_common::db_auth::sha256_hex(&item.to_string());
        if id == after {
            anchor = token;
        } else {
            item["receipt"] = serde_json::Value::String(token);
            data.push(item);
        }
    }
    Ok(Some(
        serde_json::json!({"high_water":high,"anchor":anchor,"data":data}),
    ))
}

/// Lookup endpoint response.
#[derive(Serialize)]
pub(crate) struct LookupDetailResponse {
    mapping: Option<DeviceMapping>,
    recent_events: Vec<trueid_common::model::StoredEvent>,
}

/// Returns mapping and recent events for an IP.
///
/// Parameters: `ip` - lookup key, `s` - shared app state.
/// Returns: mapping details and recent events.
pub(crate) async fn lookup(
    Path(ip): Path<String>,
    State(s): State<AppState>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(&s)?;
    let mapping = db.get_mapping(&ip).await.map_err(|e| {
        warn!(error = %e, %ip, "Lookup failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "query failed"})),
        )
    })?;
    let events = db.get_events_for_ip(&ip, 20).await.unwrap_or_default();
    Ok(Json(LookupDetailResponse {
        mapping,
        recent_events: events,
    }))
}

/// Query params for recent mappings endpoint.
#[derive(Deserialize)]
pub(crate) struct RecentQuery {
    limit: Option<i64>,
}

/// Returns most recent mappings.
///
/// Parameters: `query` - optional result limit, `s` - shared app state.
/// Returns: recent mapping list or structured HTTP error.
pub(crate) async fn recent(
    Query(query): Query<RecentQuery>,
    State(s): State<AppState>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(&s)?;
    let limit = query.limit.unwrap_or(50).max(1);
    match db.get_recent_mappings(limit).await {
        Ok(mappings) => Ok(Json(mappings)),
        Err(err) => {
            warn!(error = %err, "Recent mappings query failed");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "query failed"})),
            ))
        }
    }
}

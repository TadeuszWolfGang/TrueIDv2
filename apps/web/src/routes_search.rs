//! Unified v2 search and export endpoints.

use axum::body::{Body, Bytes};
use axum::{
    extract::{Query, State},
    http::{
        header::{CONTENT_DISPOSITION, CONTENT_TYPE},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use tracing::warn;

use crate::error::{self, ApiError};
use crate::helpers;
use crate::middleware::AuthUser;
use crate::AppState;
use trueid_common::db::MAPPING_SELECT;
use trueid_common::model::{DeviceMapping, StoredEvent};
use trueid_common::pagination::PaginationParams;

const DEFAULT_PAGE: u32 = 1;
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
const EXPORT_MAPPINGS_MAX_ROWS: i64 = 100_000;
const EXPORT_EVENTS_MAX_ROWS: i64 = 100_000;
const EXPORT_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Raw bind parameter for dynamic SQL queries.
#[derive(Debug, Clone)]
enum BindParam {
    Text(String),
    DateTime(DateTime<Utc>),
    I64(i64),
}

/// Scope selector for unified search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchScope {
    All,
    Mappings,
    Events,
}

/// Query parameters for unified search endpoint.
#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub format: Option<String>,
    pub cursor: Option<String>,
    pub q: Option<String>,
    pub ip: Option<String>,
    pub user: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub source: Option<String>,
    pub active: Option<bool>,
    #[serde(rename = "from")]
    pub from_ts: Option<String>,
    #[serde(rename = "to")]
    pub to_ts: Option<String>,
    pub scope: Option<String>,
    pub page: Option<u32>,
    pub limit: Option<u32>,
    pub sort: Option<String>,
    pub order: Option<String>,
}

/// Paginated section for a single entity type.
#[derive(Debug, Serialize)]
struct SearchSection<T> {
    data: Vec<T>,
    total: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<MappingStats>,
}

#[derive(Default, Debug, Serialize)]
struct MappingStats {
    active: i64,
    source_counts: std::collections::BTreeMap<String, i64>,
}

/// Response model for `/api/v2/search`.
#[derive(Debug, Serialize)]
struct SearchResponse {
    mappings: Option<SearchSection<DeviceMapping>>,
    events: Option<SearchSection<StoredEvent>>,
    page: u32,
    limit: u32,
    query_time_ms: u128,
}

/// Parses RFC3339 or naive datetime string into UTC timestamp.
///
/// Parameters: `raw` - datetime string from query parameter.
/// Returns: parsed timestamp or `None` when unsupported format.
fn parse_datetime(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        return Some(DateTime::from_naive_utc_and_offset(dt, Utc));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return Some(DateTime::from_naive_utc_and_offset(dt, Utc));
    }
    None
}

/// Parses optional datetime query parameter and returns API error on invalid value.
///
/// Parameters: `raw` - optional raw query value, `field_name` - parameter name,
/// `request_id` - request identifier for consistent API errors.
/// Returns: parsed optional UTC datetime.
fn parse_datetime_param(
    raw: &Option<String>,
    field_name: &str,
    request_id: &str,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    match raw {
        Some(value) => parse_datetime(value).map(Some).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                error::INVALID_INPUT,
                &format!("Invalid datetime for '{field_name}'"),
            )
            .with_request_id(request_id)
        }),
        None => Ok(None),
    }
}

/// Parses search scope query parameter.
///
/// Parameters: `raw` - optional scope string.
/// Returns: parsed scope or validation error.
fn parse_scope(raw: Option<&str>, request_id: &str) -> Result<SearchScope, ApiError> {
    match raw {
        None | Some("all") => Ok(SearchScope::All),
        Some("mappings") => Ok(SearchScope::Mappings),
        Some("events") => Ok(SearchScope::Events),
        Some(_) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "Invalid 'scope' value. Use: all, mappings, events",
        )
        .with_request_id(request_id)),
    }
}

/// Parses export format (`json` or `csv`) with default `json`.
///
/// Parameters: `raw` - optional format string.
/// Returns: normalized format value.
fn parse_export_format(raw: Option<&str>, request_id: &str) -> Result<&'static str, ApiError> {
    match raw {
        None | Some("json") => Ok("json"),
        Some("csv") => Ok("csv"),
        Some(_) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "Invalid 'format' value. Use: json or csv",
        )
        .with_request_id(request_id)),
    }
}

/// Returns normalized order direction (`ASC` or `DESC`).
///
/// Parameters: `raw` - optional order value.
/// Returns: SQL-safe order direction.
fn parse_order(raw: Option<&str>) -> &'static str {
    if raw == Some("asc") {
        "ASC"
    } else {
        "DESC"
    }
}

/// Maps sort key to safe mappings column.
///
/// Parameters: `raw` - optional sort field from query.
/// Returns: SQL-safe column name for mappings.
fn mappings_sort_column(raw: Option<&str>) -> &'static str {
    match raw {
        Some("ip") => "m.ip",
        Some("user") => "m.user",
        Some("source") => "m.source",
        Some("last_seen") => "m.last_seen_utc",
        _ => "m.last_seen_utc",
    }
}

/// Maps sort key to safe events column.
///
/// Parameters: `raw` - optional sort field from query.
/// Returns: SQL-safe column name for events.
fn events_sort_column(raw: Option<&str>) -> &'static str {
    match raw {
        Some("ip") => "ip",
        Some("user") => "user",
        Some("source") => "source",
        Some("timestamp") => "timestamp",
        _ => "timestamp",
    }
}

/// Applies dynamic bind list to a SQLx query.
///
/// Parameters: `query` - SQLx raw query, `binds` - parameters in placeholder order.
/// Returns: query with all bind values attached.
fn apply_binds<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
    binds: &'q [BindParam],
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments> {
    for bind in binds {
        query = match bind {
            BindParam::Text(v) => query.bind(v),
            BindParam::DateTime(v) => query.bind(v),
            BindParam::I64(v) => query.bind(v),
        };
    }
    query
}

/// Match both persisted wire labels and historical Rust variant names.
fn source_pair(source: &str) -> (&str, &str) {
    match source {
        "vpn_anyconnect" | "VpnAnyConnect" => ("vpn_anyconnect", "VpnAnyConnect"),
        "vpn_globalprotect" | "VpnGlobalProtect" => ("vpn_globalprotect", "VpnGlobalProtect"),
        "vpn_fortinet" | "VpnFortinet" => ("vpn_fortinet", "VpnFortinet"),
        "Dhcp" | "DhcpLease" => ("Dhcp", "DhcpLease"),
        other => (other, other),
    }
}

fn build_mappings_filters(
    q: &SearchQuery,
    from_dt: Option<DateTime<Utc>>,
    to_dt: Option<DateTime<Utc>>,
) -> (Vec<String>, Vec<BindParam>) {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();

    if let Some(search) = &q.q {
        conditions
            .push("(m.ip LIKE ? OR m.user LIKE ? OR m.mac LIKE ? OR m.vendor LIKE ?)".to_string());
        let like = format!("%{search}%");
        binds.push(BindParam::Text(like.clone()));
        binds.push(BindParam::Text(like.clone()));
        binds.push(BindParam::Text(like.clone()));
        binds.push(BindParam::Text(like));
    }
    if let Some(ip) = &q.ip {
        conditions.push("m.ip = ?".to_string());
        binds.push(BindParam::Text(ip.clone()));
    }
    if let Some(user) = &q.user {
        conditions.push("m.user = ?".to_string());
        binds.push(BindParam::Text(user.clone()));
    }
    if let Some(mac) = &q.mac {
        conditions.push("m.mac = ?".to_string());
        binds.push(BindParam::Text(mac.clone()));
    }
    if let Some(vendor) = &q.vendor {
        conditions.push("m.vendor LIKE ?".to_string());
        binds.push(BindParam::Text(format!("%{vendor}%")));
    }
    if let Some(source) = &q.source {
        conditions.push("m.source IN (?,?)".to_string());
        let (a, b) = source_pair(source);
        binds.extend([BindParam::Text(a.to_owned()), BindParam::Text(b.to_owned())]);
    }
    if let Some(active) = q.active {
        if active {
            conditions.push("m.is_active = true".to_string());
        } else {
            conditions.push("m.is_active = false".to_string());
        }
    }
    if let Some(from) = from_dt {
        conditions.push("m.last_seen_utc >= strftime('%Y-%m-%dT%H:%M:%fZ', ?)".to_string());
        binds.push(BindParam::DateTime(from));
    }
    if let Some(to) = to_dt {
        conditions.push("m.last_seen_utc <= strftime('%Y-%m-%dT%H:%M:%fZ', ?)".to_string());
        binds.push(BindParam::DateTime(to));
    }

    (conditions, binds)
}

/// Builds events filter SQL and bind values.
///
/// Parameters: `q` - search query, `from_dt`/`to_dt` - parsed time range.
/// Returns: tuple of conditions and bind parameters.
fn build_events_filters(
    q: &SearchQuery,
    from_dt: Option<DateTime<Utc>>,
    to_dt: Option<DateTime<Utc>>,
) -> (Vec<String>, Vec<BindParam>) {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();

    if let Some(search) = &q.q {
        conditions.push("(ip LIKE ? OR user LIKE ?)".to_string());
        let like = format!("%{search}%");
        binds.push(BindParam::Text(like.clone()));
        binds.push(BindParam::Text(like));
    }
    if let Some(ip) = &q.ip {
        conditions.push("ip = ?".to_string());
        binds.push(BindParam::Text(ip.clone()));
    }
    if let Some(user) = &q.user {
        conditions.push("user = ?".to_string());
        binds.push(BindParam::Text(user.clone()));
    }
    if let Some(source) = &q.source {
        conditions.push("source IN (?,?)".to_string());
        let (a, b) = source_pair(source);
        binds.extend([BindParam::Text(a.to_owned()), BindParam::Text(b.to_owned())]);
    }
    if let Some(from) = from_dt {
        conditions.push("timestamp >= ?".to_string());
        binds.push(BindParam::DateTime(from));
    }
    if let Some(to) = to_dt {
        conditions.push("timestamp <= ?".to_string());
        binds.push(BindParam::DateTime(to));
    }

    (conditions, binds)
}

/// Escapes CSV field according to RFC4180-compatible minimal rules.
///
/// Parameters: `value` - raw field value.
/// Returns: escaped value safe for CSV output.
fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Converts source enum into stable storage/API string representation.
///
/// Parameters: `source` - source enum from mapping record.
/// Returns: canonical source label string.
fn source_to_str(source: trueid_common::model::SourceType) -> &'static str {
    match source {
        trueid_common::model::SourceType::Radius => "Radius",
        trueid_common::model::SourceType::AdLog => "AdLog",
        trueid_common::model::SourceType::DhcpLease => "DhcpLease",
        trueid_common::model::SourceType::Manual => "Manual",
        trueid_common::model::SourceType::VpnAnyConnect => "vpn_anyconnect",
        trueid_common::model::SourceType::VpnGlobalProtect => "vpn_globalprotect",
        trueid_common::model::SourceType::VpnFortinet => "vpn_fortinet",
    }
}

/// Performs unified v2 search over mappings/events based on scope and filters.
///
/// Parameters: `auth` - authenticated user context, `q` - filter/query params, `state` - app state.
/// Returns: paginated search result with total counts and query duration.
pub async fn search(
    auth: AuthUser,
    Query(q): Query<SearchQuery>,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, &auth.request_id)?;

    let scope = parse_scope(q.scope.as_deref(), &auth.request_id)?;
    let from_dt = parse_datetime_param(&q.from_ts, "from", &auth.request_id)?;
    let to_dt = parse_datetime_param(&q.to_ts, "to", &auth.request_id)?;
    let pagination = PaginationParams {
        page: q.page,
        limit: q.limit,
    };
    let page = pagination.page_or(DEFAULT_PAGE);
    let limit = pagination.limit_or(DEFAULT_LIMIT, MAX_LIMIT);
    let offset = pagination.offset(DEFAULT_LIMIT, MAX_LIMIT);
    let order = parse_order(q.order.as_deref());
    let start = Instant::now();
    let pool = db.pool();

    let mut mappings: Option<SearchSection<DeviceMapping>> = None;
    let mut events: Option<SearchSection<StoredEvent>> = None;

    if scope == SearchScope::All || scope == SearchScope::Mappings {
        let (conditions, mut binds) = build_mappings_filters(&q, from_dt, to_dt);
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let failure = |e: sqlx::Error| {
            warn!(error=%e,"Search mappings snapshot failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                error::INTERNAL_ERROR,
                "Failed to read mappings",
            )
            .with_request_id(&auth.request_id)
        };
        let mut tx = pool.begin().await.map_err(failure)?;
        let count_sql=format!("SELECT m.source,COUNT(*) AS c, SUM(m.is_active) AS active FROM mappings m {where_clause} GROUP BY m.source");
        let data_sql = format!(
            "{MAPPING_SELECT}
             FROM mappings m
             LEFT JOIN subnets s ON m.subnet_id = s.id
             LEFT JOIN dns_cache d ON m.ip = d.ip
             {where_clause} ORDER BY {} {}, m.ip ASC LIMIT ? OFFSET ?",
            mappings_sort_column(q.sort.as_deref()),
            order
        );

        let mut stats = MappingStats::default();
        let mut total = 0;
        for row in apply_binds(sqlx::query(sqlx::AssertSqlSafe(count_sql.as_str())), &binds)
            .fetch_all(&mut *tx)
            .await
            .map_err(failure)?
        {
            let count: i64 = row.try_get("c").map_err(failure)?;
            let raw: String = row.try_get("source").map_err(failure)?;
            *stats
                .source_counts
                .entry(source_pair(&raw).1.to_owned())
                .or_default() += count;
            total += count;
            stats.active += row.try_get::<i64, _>("active").map_err(failure)?;
        }

        binds.push(BindParam::I64(i64::from(limit)));
        binds.push(BindParam::I64(offset));
        let rows = apply_binds(sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str())), &binds)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| {
                warn!(error = %e, "Search mappings data query failed");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error::INTERNAL_ERROR,
                    "Failed to execute mappings query",
                )
                .with_request_id(&auth.request_id)
            })?;

        let mut data = Vec::with_capacity(rows.len());
        for row in rows {
            let mapping = DeviceMapping::from_row(&row).map_err(|e| {
                warn!(error = %e, "Search mappings row decode failed");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error::INTERNAL_ERROR,
                    "Failed to decode mappings row",
                )
                .with_request_id(&auth.request_id)
            })?;
            data.push(mapping);
        }

        tx.commit().await.map_err(failure)?;
        mappings = Some(SearchSection {
            data,
            total,
            stats: Some(stats),
        });
    }

    if scope == SearchScope::All || scope == SearchScope::Events {
        let (conditions, mut binds) = build_events_filters(&q, from_dt, to_dt);
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let count_sql = format!("SELECT COUNT(*) as c FROM events {where_clause}");
        let data_sql = format!(
            "SELECT id, ip, user, source, timestamp, raw_data, windows_event_id, windows_record_id, event_kind, outcome, agent, source_time, received_at, source_status \
             FROM events {where_clause} ORDER BY {} {}, id DESC LIMIT ? OFFSET ?",
            events_sort_column(q.sort.as_deref()),
            order
        );

        let total: i64 = apply_binds(sqlx::query(sqlx::AssertSqlSafe(count_sql.as_str())), &binds)
            .fetch_one(pool)
            .await
            .map_err(|e| {
                warn!(error = %e, "Search events count query failed");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error::INTERNAL_ERROR,
                    "Failed to execute events count query",
                )
                .with_request_id(&auth.request_id)
            })?
            .try_get("c")
            .unwrap_or(0);

        binds.push(BindParam::I64(i64::from(limit)));
        binds.push(BindParam::I64(offset));
        let rows = apply_binds(sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str())), &binds)
            .fetch_all(pool)
            .await
            .map_err(|e| {
                warn!(error = %e, "Search events data query failed");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error::INTERNAL_ERROR,
                    "Failed to execute events query",
                )
                .with_request_id(&auth.request_id)
            })?;

        let mut data = Vec::with_capacity(rows.len());
        for row in rows {
            data.push(StoredEvent {
                id: row.try_get("id").unwrap_or(0),
                ip: row.try_get("ip").unwrap_or_default(),
                user: row.try_get("user").unwrap_or_default(),
                source: row.try_get("source").unwrap_or_default(),
                timestamp: row.try_get("timestamp").unwrap_or_else(|_| Utc::now()),
                raw_data: row.try_get("raw_data").unwrap_or_default(),
                windows_event_id: row.try_get("windows_event_id").unwrap_or_default(),
                windows_record_id: row.try_get("windows_record_id").unwrap_or_default(),
                event_kind: row.try_get("event_kind").unwrap_or_default(),
                outcome: row.try_get("outcome").unwrap_or_default(),
                agent: row.try_get("agent").unwrap_or_default(),
                source_time: row.try_get("source_time").unwrap_or_default(),
                received_at: row.try_get("received_at").unwrap_or_default(),
                source_status: row.try_get("source_status").unwrap_or_default(),
            });
        }

        events = Some(SearchSection {
            data,
            total,
            stats: None,
        });
    }

    Ok(Json(SearchResponse {
        mappings,
        events,
        page,
        limit,
        query_time_ms: start.elapsed().as_millis(),
    }))
}

pub async fn export_mappings(
    auth: AuthUser,
    Query(q): Query<SearchQuery>,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    export(auth, q, state, true).await
}

pub async fn export_events(
    auth: AuthUser,
    Query(q): Query<SearchQuery>,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    export(auth, q, state, false).await
}

fn mapping_csv(row: &DeviceMapping) -> String {
    let user = row.selected_user.as_deref().unwrap_or_default();
    let current_users = row.current_users.join(";");
    let groups = row.groups.as_ref().map(|g| g.join(";")).unwrap_or_default();
    format!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
        csv_escape(&row.ip),
        csv_escape(user),
        csv_escape(row.mac.as_deref().unwrap_or("")),
        csv_escape(source_to_str(row.source)),
        csv_escape(&row.last_seen.to_rfc3339()),
        row.confidence_score,
        row.is_active,
        csv_escape(row.vendor.as_deref().unwrap_or("")),
        row.subnet_id.map(|v| v.to_string()).unwrap_or_default(),
        csv_escape(row.subnet_name.as_deref().unwrap_or("")),
        csv_escape(row.hostname.as_deref().unwrap_or("")),
        csv_escape(row.device_type.as_deref().unwrap_or("")),
        row.multi_user,
        csv_escape(&current_users),
        csv_escape(&groups),
    )
}

fn event_csv(row: &StoredEvent) -> String {
    format!(
        "{},{},{},{},{},{}\n",
        row.id,
        csv_escape(&row.ip),
        csv_escape(&row.user),
        csv_escape(&row.source),
        csv_escape(&row.timestamp.to_rfc3339()),
        csv_escape(&row.raw_data),
    )
}

type Output = mpsc::Sender<std::io::Result<Bytes>>;

struct Export {
    sql: String,
    binds: Vec<BindParam>,
    mappings: bool,
    json: bool,
}

impl Export {
    async fn stream(
        self,
        mut tx: sqlx::Transaction<'static, sqlx::Sqlite>,
        send: &Output,
        send_timeout: Duration,
    ) -> anyhow::Result<()> {
        let header=match (self.json,self.mappings) {
            (true,_)=>"[",
            (false,true)=>"ip,user,mac,source,last_seen,confidence,is_active,vendor,subnet_id,subnet_name,hostname,device_type,multi_user,current_users,groups\n",
            (false,false)=>"id,ip,user,source,timestamp,raw_data\n",
        };
        let mut buf = header.as_bytes().to_vec();
        let mut rows = apply_binds(
            sqlx::query(sqlx::AssertSqlSafe(self.sql.as_str())),
            &self.binds,
        )
        .fetch(&mut *tx);
        let mut first = true;
        while let Some(row) = rows.next().await {
            let r = row?;
            if self.json && !first {
                buf.push(b',');
            }
            first = false;
            if self.mappings {
                let item = DeviceMapping::from_row(&r)?;
                if self.json {
                    serde_json::to_writer(&mut buf, &item)?;
                } else {
                    buf.extend(mapping_csv(&item).as_bytes());
                }
            } else {
                let item = StoredEvent {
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
                };
                if self.json {
                    serde_json::to_writer(&mut buf, &item)?;
                } else {
                    buf.extend(event_csv(&item).as_bytes());
                }
            }
            if buf.len() >= 64 * 1024 {
                // A stalled download must not hold its SQLite read transaction
                // indefinitely and prevent WAL reuse. Limit each blocked send,
                // leaving the total duration of a progressing export unrestricted.
                let chunk = Ok(Bytes::from(std::mem::take(&mut buf)));
                match send.send_timeout(chunk, send_timeout).await {
                    Ok(()) => {}
                    Err(mpsc::error::SendTimeoutError::Closed(_)) => return Ok(()),
                    Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                        anyhow::bail!("Export consumer stalled")
                    }
                }
            }
        }
        drop(rows);
        tx.commit().await?;
        if self.json {
            buf.push(b']');
        }
        let _ = send.send(Ok(Bytes::from(buf))).await;
        Ok(())
    }
}

async fn export(
    auth: AuthUser,
    mut q: SearchQuery,
    state: AppState,
    mappings: bool,
) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, &auth.request_id)?;
    let format = parse_export_format(q.format.as_deref(), &auth.request_id)?;
    let from = parse_datetime_param(&q.from_ts, "from", &auth.request_id)?;
    let to = parse_datetime_param(&q.to_ts, "to", &auth.request_id)?;
    let (kind, cap, (conditions, mut binds)) = if mappings {
        (
            "mappings",
            EXPORT_MAPPINGS_MAX_ROWS,
            build_mappings_filters(&q, from, to),
        )
    } else {
        (
            "events",
            EXPORT_EVENTS_MAX_ROWS,
            build_events_filters(&q, from, to),
        )
    };
    let cursor = q.cursor.take();
    let details = format!("format={format}, continuation={}", cursor.is_some());
    helpers::audit(
        db,
        &auth,
        if mappings {
            "export_mappings"
        } else {
            "export_events"
        },
        None,
        Some(&details),
    )
    .await;
    let failure = |e: sqlx::Error| {
        warn!(error=%e,"Export preparation failed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error::INTERNAL_ERROR,
            "Export query failed",
        )
        .with_request_id(&auth.request_id)
    };
    let stale = || {
        ApiError::new(
            StatusCode::CONFLICT,
            error::CONFLICT,
            "Expired or mismatched export cursor. Restart the export.",
        )
        .with_request_id(&auth.request_id)
    };
    let mut tx = db.pool().begin().await.map_err(failure)?;
    let revision:String=sqlx::query_scalar(
      "SELECT e.version || CASE WHEN e.kind='mappings' THEN m.version ELSE '' END FROM export_revision e CROSS JOIN mapping_snapshot m WHERE e.kind=?")
        .bind(kind).fetch_one(&mut *tx).await.map_err(failure)?;
    let token = |offset: i64| {
        format!(
            "{}.{}",
            offset,
            trueid_common::db_auth::sha256_hex(&format!("{revision}:{kind}:{q:?}:{offset}"))
        )
    };
    let offset = if let Some(cursor) = cursor {
        let n = cursor
            .split_once('.')
            .and_then(|(n, _)| n.parse::<i64>().ok())
            .ok_or_else(stale)?;
        if n <= 0 || n % cap != 0 || cursor != token(n) {
            return Err(stale());
        }
        n
    } else {
        0
    };
    let clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };
    let table = if mappings { "mappings m" } else { "events" };
    let count_sql = format!("SELECT COUNT(*) AS c FROM {table} {clause}");
    let total: i64 = apply_binds(sqlx::query(sqlx::AssertSqlSafe(count_sql.as_str())), &binds)
        .fetch_one(&mut *tx)
        .await
        .map_err(failure)?
        .try_get("c")
        .map_err(failure)?;
    let truncated = total - offset > cap;
    let sql = if mappings {
        format!("{MAPPING_SELECT} FROM mappings m LEFT JOIN subnets s ON m.subnet_id=s.id LEFT JOIN dns_cache d ON m.ip=d.ip {clause} ORDER BY m.last_seen_utc DESC,m.ip ASC LIMIT ? OFFSET ?")
    } else {
        format!("SELECT id,ip,user,source,timestamp,raw_data,windows_event_id,windows_record_id,event_kind,outcome,agent,source_time,received_at,source_status FROM events {clause} ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?")
    };
    binds.extend([BindParam::I64(cap), BindParam::I64(offset)]);
    let mut headers = HeaderMap::new();
    let json = format == "json";
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(if json { "application/json" } else { "text/csv" }),
    );
    let date = Utc::now().format("%Y%m%d").to_string();
    let suffix = if truncated {
        "-partial"
    } else if offset > 0 {
        "-continuation"
    } else {
        ""
    };
    let attachment = format!("attachment; filename=\"trueid-{kind}-{date}{suffix}.{format}\"");
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_str(&attachment).map_err(|_| stale())?,
    );
    if truncated {
        headers.insert("x-trueid-truncated", HeaderValue::from_static("true"));
        headers.insert(
            "x-trueid-next",
            HeaderValue::from_str(&token(offset + cap)).map_err(|_| stale())?,
        );
    }
    // Do not write an audit row while using the same single-connection pool for a read.
    let (send, recv) = mpsc::channel(2);
    let job = Export {
        sql,
        binds,
        mappings,
        json,
    };
    tokio::spawn(async move {
        if let Err(e) = job.stream(tx, &send, EXPORT_SEND_TIMEOUT).await {
            warn!(error=%e,"Export stream failed");
            let _ = send
                .send(Err(std::io::Error::other("Export interrupted")))
                .await;
        }
    });
    Ok((headers, Body::from_stream(ReceiverStream::new(recv))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_export_releases_reader_before_consumer_resumes() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let tx = pool.begin().await.unwrap();
        // One chunk fills the channel and the second must time out.
        let job = Export {
            sql: "SELECT column1 AS id, '10.0.0.1' AS ip, 'alice' AS user, 'Manual' AS source,
                  '2026-01-01T00:00:00Z' AS timestamp, hex(zeroblob(35000)) AS raw_data,
                  NULL AS windows_event_id, NULL AS windows_record_id, NULL AS event_kind,
                  NULL AS outcome, NULL AS agent, NULL AS source_time, NULL AS received_at,
                  NULL AS source_status FROM (VALUES (1), (2))"
                .into(),
            binds: vec![],
            mappings: false,
            json: true,
        };
        let (send, mut recv) = mpsc::channel(1);
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            job.stream(tx, &send, Duration::from_millis(50)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.to_string(), "Export consumer stalled");
        tokio::time::timeout(Duration::from_secs(5), pool.begin_with("BEGIN IMMEDIATE"))
            .await
            .unwrap()
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert!(recv.try_recv().unwrap().is_ok());
    }
}

//! Engine Admin API — internal HTTP handlers on :8080.
//!
//! Exposes status, configuration, and manual mapping endpoints.
//! Only accessible from localhost (127.0.0.1) or within Docker network.

use axum::{
    extract::{Path, Request, State},
    http::StatusCode,
    middleware as axum_mw,
    response::sse::{Event, KeepAlive, Sse},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::Utc;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;
use tokio::sync::RwLock;
use tokio_stream::wrappers::BroadcastStream;
use tracing::{info, warn};
use trueid_common::db::{Db, SourcePolicyUpdate, KEY_CHECK_HEADER, KEY_CHECK_MARKER};
use trueid_common::live_event::LiveEvent;
use trueid_common::model::{AdapterStatus, IdentityEvent, SourceType};

/// Shared state for the engine admin API.
#[derive(Clone)]
pub struct EngineAdminState {
    pub dev_mode: bool,
    pub db: Arc<Db>,
    pub readiness: Arc<crate::readiness::Readiness>,
    pub vendors: Arc<HashMap<String, String>>,
    pub adapter_stats: Arc<RwLock<Vec<AdapterStatus>>>,
    /// Runtime config values cached in env at startup.
    pub runtime_env: Arc<RuntimeEnv>,
    /// Shared service token for web↔engine auth. None = unprotected (dev).
    pub service_token: Option<String>,
    /// Engine process start time used for uptime metrics.
    pub start_time: Instant,
    /// Broadcast channel for real-time events exposed over SSE.
    pub live_tx: broadcast::Sender<LiveEvent>,
}

/// Snapshot of engine environment at startup (read-only diagnostics).
#[derive(Debug, Clone, Serialize)]
pub struct RuntimeEnv {
    pub database_url: String,
    pub radius_bind: String,
    pub radius_secret_set: bool,
    pub ad_syslog_bind: String,
    pub dhcp_syslog_bind: String,
    pub ad_tls_bind: String,
    pub dhcp_tls_bind: String,
    pub tls_enabled: bool,
    pub tls_ca_exists: bool,
    pub tls_cert_exists: bool,
    pub tls_key_exists: bool,
    pub oui_csv_path: String,
    pub admin_http_bind: String,
}

/// Middleware that verifies X-Service-Token header against the configured secret.
///
/// If no service_token is configured (dev mode), all requests pass through.
async fn service_token_guard(
    State(state): State<EngineAdminState>,
    req: Request,
    next: axum_mw::Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    if let Some(ref expected) = state.service_token {
        let provided = req
            .headers()
            .get("x-service-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !trueid_common::constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "Invalid service token",
                    "code": "INVALID_SERVICE_TOKEN"
                })),
            ));
        }
    }
    Ok(next.run(req).await)
}

/// Builds the admin API router with all E1-E12 handlers.
pub fn admin_router(state: EngineAdminState) -> Router {
    let public_routes = Router::new().route("/engine/metrics", get(metrics_handler));
    let protected_routes = Router::new()
        .route("/engine/ready", get(ready))
        .route("/engine/status/stats", get(stats))
        .route("/engine/status/adapters", get(adapters_status))
        .route("/engine/status/agents", get(agents_list))
        .route("/engine/status/runtime-config", get(runtime_config))
        .route("/engine/config/ttl", get(get_ttl).put(set_ttl))
        .route(
            "/engine/config/source-priority",
            get(get_source_priority).put(set_source_priority),
        )
        .route(
            "/engine/config/sycope",
            get(get_sycope_config).put(set_sycope_config),
        )
        .route("/engine/mappings", post(create_manual_mapping))
        .route("/engine/mappings/{ip}", delete(delete_mapping))
        .route("/engine/ldap/sync", post(force_ldap_sync))
        .route(
            "/engine/notifications/channels/{id}/test",
            post(test_notification_channel),
        )
        .route("/engine/retention/run", post(run_retention_now))
        .route(
            "/engine/reports/schedules/{id}/send-now",
            post(run_report_schedule_now),
        )
        .route("/engine/events/stream", get(sse_stream))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            service_token_guard,
        ));
    Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .with_state(state)
}

/// Converts a live event to SSE event name.
///
/// Parameters: `event` - live event payload.
/// Returns: SSE event type string.
fn live_event_kind(event: &LiveEvent) -> &'static str {
    match event {
        LiveEvent::MappingUpdate { .. } => "mapping",
        LiveEvent::ConflictDetected { .. } => "conflict",
        LiveEvent::AlertFired { .. } => "alert",
        LiveEvent::FirewallPush { .. } => "firewall",
        LiveEvent::AdapterStatus { .. } => "adapter",
        LiveEvent::Heartbeat { .. } => "heartbeat",
    }
}

/// Streams engine live events as server-sent events.
///
/// Parameters: `s` - shared admin API state with broadcast sender.
/// Returns: SSE stream with JSON payloads.
/// Global concurrent SSE stream cap on the engine (resource-exhaustion guard).
static ENGINE_SSE_STREAMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const MAX_ENGINE_SSE_STREAMS: usize = 64;

/// Stream wrapper releasing the global SSE slot when the client disconnects.
struct CountedSseStream<S> {
    inner: std::pin::Pin<Box<S>>,
}

impl<S: futures::Stream> futures::Stream for CountedSseStream<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl<S> Drop for CountedSseStream<S> {
    fn drop(&mut self) {
        ENGINE_SSE_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

async fn sse_stream(State(s): State<EngineAdminState>) -> axum::response::Response {
    if ENGINE_SSE_STREAMS.fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        >= MAX_ENGINE_SSE_STREAMS
    {
        ENGINE_SSE_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        warn!("SSE stream refused: engine concurrent stream limit reached");
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            axum::Json(serde_json::json!({
                "error": "Too many concurrent event streams"
            })),
        )
            .into_response();
    }
    let stream = BroadcastStream::new(s.live_tx.subscribe()).filter_map(|msg| async move {
        let event = match msg {
            Ok(event) => event,
            Err(_) => return None,
        };
        let json = match serde_json::to_string(&event) {
            Ok(json) => json,
            Err(_) => return None,
        };
        Some(Ok::<_, std::convert::Infallible>(
            Event::default().event(live_event_kind(&event)).data(json),
        ))
    });
    let stop = s.readiness.intake.clone();
    let stream = stream.take_until(async move { stop.stopped().await });
    let counted = CountedSseStream {
        inner: Box::pin(stream),
    };
    Sse::new(counted)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Independent of web startup. Always require the same token as admin operations.
async fn ready(
    State(s): State<EngineAdminState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    // The local Docker probe has no peer. Web additionally proves that
    // both services loaded the same key before reporting public readiness.
    let key_ok = match headers.get(KEY_CHECK_HEADER) {
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|v| s.db.decrypt_config_value(v).ok())
            .is_some_and(|text| text == KEY_CHECK_MARKER),
        None => s.dev_mode || s.db.encryption_key_present().is_some(),
    };
    let ready = key_ok
        && matches!(
            tokio::time::timeout(std::time::Duration::from_secs(1), s.db.check_ready()).await,
            Ok(Ok(()))
        )
        && s.readiness.ready();
    let (code, status) = if ready {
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

/// Returns Prometheus metrics in text exposition format.
async fn metrics_handler(State(s): State<EngineAdminState>) -> impl IntoResponse {
    let adapters = s.adapter_stats.read().await.clone();
    let mut body = crate::metrics::generate_metrics(&adapters, s.db.pool(), s.start_time).await;
    crate::metrics::append_intake(&mut body, &s.readiness.intake.counts());
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

// ── E1: Stats ───────────────────────────────────────────────

#[derive(Serialize)]
struct StatsResponse {
    total_mappings: i64,
    active_mappings: i64,
    inactive_mappings: i64,
    total_events: i64,
    events_by_source: HashMap<String, i64>,
    last_event_at: Option<String>,
    oui_vendors_loaded: usize,
}

async fn stats(State(s): State<EngineAdminState>) -> Result<impl IntoResponse, StatusCode> {
    let total = s.db.count_mappings(None).await.unwrap_or(0);
    let active = s.db.count_mappings(Some(true)).await.unwrap_or(0);
    let events = s.db.count_events().await.unwrap_or(0);
    let by_source = s.db.count_events_by_source().await.unwrap_or_default();
    let last = s.db.get_last_event_timestamp().await.ok().flatten();
    Ok(Json(StatsResponse {
        total_mappings: total,
        active_mappings: active,
        inactive_mappings: total - active,
        total_events: events,
        events_by_source: by_source,
        last_event_at: last.map(|t| t.to_rfc3339()),
        oui_vendors_loaded: s.vendors.len(),
    }))
}

// ── E2: Adapter Status ──────────────────────────────────────

async fn adapters_status(State(s): State<EngineAdminState>) -> impl IntoResponse {
    let mut adapters = s.adapter_stats.read().await.clone();
    s.readiness.annotate(&mut adapters);
    Json(serde_json::json!({ "adapters": adapters }))
}

// ── E3: Agents ──────────────────────────────────────────────

async fn agents_list(State(s): State<EngineAdminState>) -> Result<impl IntoResponse, StatusCode> {
    match s.db.get_agents().await {
        Ok(agents) => Ok(Json(serde_json::json!({ "agents": agents }))),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// ── E4: Runtime Config ──────────────────────────────────────

async fn runtime_config(State(s): State<EngineAdminState>) -> impl IntoResponse {
    let env = &s.runtime_env;
    Json(serde_json::json!({
        "database_url": env.database_url,
        "listeners": {
            "radius_bind": env.radius_bind,
            "radius_secret": "***",
            "ad_syslog_bind": env.ad_syslog_bind,
            "dhcp_syslog_bind": env.dhcp_syslog_bind,
            "ad_tls_bind": env.ad_tls_bind,
            "dhcp_tls_bind": env.dhcp_tls_bind,
        },
        "tls": {
            "enabled": env.tls_enabled,
            "ca_cert_exists": env.tls_ca_exists,
            "server_cert_exists": env.tls_cert_exists,
            "server_key_exists": env.tls_key_exists,
        },
        "enrichment": {
            "oui_csv_path": env.oui_csv_path,
            "oui_vendors_loaded": s.vendors.len(),
        },
        "admin_http_bind": env.admin_http_bind,
    }))
}

// ── E5/E6: TTL Config ───────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct TtlConfig {
    stale_ttl_minutes: i64,
    janitor_interval_secs: i64,
}

async fn get_ttl(State(s): State<EngineAdminState>) -> impl IntoResponse {
    let ttl = s.db.get_config_i64("stale_ttl_minutes", 5).await;
    let interval = s.db.get_config_i64("janitor_interval_secs", 60).await;
    Json(TtlConfig {
        stale_ttl_minutes: ttl,
        janitor_interval_secs: interval,
    })
}

async fn set_ttl(
    State(s): State<EngineAdminState>,
    Json(body): Json<TtlConfig>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    if !(1..=1440).contains(&body.stale_ttl_minutes) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "stale_ttl_minutes must be 1..1440"})),
        ));
    }
    if !(10..=3600).contains(&body.janitor_interval_secs) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "janitor_interval_secs must be 10..3600"})),
        ));
    }
    let _ =
        s.db.set_config("stale_ttl_minutes", &body.stale_ttl_minutes.to_string())
            .await;
    let _ =
        s.db.set_config(
            "janitor_interval_secs",
            &body.janitor_interval_secs.to_string(),
        )
        .await;
    info!(
        ttl = body.stale_ttl_minutes,
        interval = body.janitor_interval_secs,
        "TTL config updated"
    );
    Ok(Json(body))
}

// ── E7/E8: Source Priority ──────────────────────────────────

fn policy_db_error(error: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    warn!(%error, "Source policy database operation failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error":"source policy unavailable"})),
    )
}

async fn get_source_priority(
    State(s): State<EngineAdminState>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    s.db.source_policy()
        .await
        .map(Json)
        .map_err(policy_db_error)
}

async fn set_source_priority(
    State(s): State<EngineAdminState>,
    Json(body): Json<serde_json::Value>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let update = SourcePolicyUpdate::parse(body).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":error.to_string()})),
        )
    })?;
    let saved = s
        .db
        .replace_source_policy(update)
        .await
        .map_err(policy_db_error)?
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error":"source policy changed, reload before saving"})),
            )
        })?;
    info!(version = saved.version, "Source priority config updated");
    Ok(Json(saved))
}

// ── E9: Manual Mapping ──────────────────────────────────────

#[derive(Deserialize)]
struct CreateMappingRequest {
    ip: String,
    user: String,
    mac: Option<String>,
    confidence_score: Option<u8>,
}

async fn create_manual_mapping(
    State(s): State<EngineAdminState>,
    Json(body): Json<CreateMappingRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let ip: IpAddr = body.ip.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid IP address"})),
        )
    })?;
    if body.user.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "user must not be empty"})),
        ));
    }
    if body.confidence_score.is_some_and(|score| score > 100) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"confidence_score must be 0..100"})),
        ));
    }
    let vendor = body
        .mac
        .as_deref()
        .and_then(|m| crate::resolve_vendor(m, &s.vendors));
    let event = IdentityEvent {
        source: SourceType::Manual,
        ip,
        user: body.user.clone(),
        timestamp: Utc::now(),
        raw_data: format!("Manual mapping via admin API: ip={} user={}", ip, body.user),
        mac: body.mac.clone(),
        confidence_score: body.confidence_score.unwrap_or_default(),
    };
    crate::publication::ingest(&s.db, &event, vendor.as_deref(), body.confidence_score)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database write failed"})),
            )
        })?;
    info!(ip = %ip, user = %body.user, "Manual mapping created");
    let mapping = s.db.get_mapping(&ip.to_string()).await.ok().flatten();
    Ok((StatusCode::CREATED, Json(mapping)))
}

// ── E10: Delete Mapping ─────────────────────────────────────

async fn delete_mapping(
    State(s): State<EngineAdminState>,
    Path(ip): Path<String>,
) -> Result<StatusCode, StatusCode> {
    match s.db.delete_mapping(&ip).await {
        Ok(true) => {
            info!(ip = %ip, "Mapping deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Forces immediate LDAP group sync cycle.
async fn force_ldap_sync(
    State(s): State<EngineAdminState>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    match crate::ldap_sync::force_sync_once(s.db.clone()).await {
        Ok(count) => Ok(Json(serde_json::json!({
            "status": "ok",
            "synced_users": count
        }))),
        Err(e) => Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "status": "error",
                "message": e.to_string()
            })),
        )),
    }
}

// ── E11/E12: Sycope Config ─────────────────────────────────

async fn get_sycope_config(State(s): State<EngineAdminState>) -> impl IntoResponse {
    let db = &s.db;
    let enabled = db
        .get_config("sycope_enabled")
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        == "true";
    let host = db
        .get_config("sycope_host")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let (Ok(login), Ok(password)) = (
        db.get_config("sycope_login").await,
        db.get_config("sycope_pass").await,
    ) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "Sycope credentials unavailable"})),
        )
            .into_response();
    };
    let lookup = db
        .get_config("sycope_lookup_name")
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "TrueID_Enrichment".into());
    let interval = db.get_config_i64("sycope_sync_interval_seconds", 300).await;
    let evt_idx = db
        .get_config("sycope_enable_event_index")
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        == "true";
    let idx_name = db
        .get_config("sycope_index_name")
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "trueid_events".into());
    let sync = db.get_sync_status("sycope").await.ok().flatten();

    Json(serde_json::json!({
        "enabled": enabled,
        "sycope_host": host,
        "sycope_login": login.unwrap_or_default(),
        "sycope_pass_set": password.is_some_and(|p| !p.is_empty()),
        "lookup_name": lookup,
        "sync_interval_seconds": interval,
        "enable_event_index": evt_idx,
        "index_name": idx_name,
        "last_sync": sync,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SycopeConfigRequest {
    enabled: Option<bool>,
    sycope_host: Option<String>,
    sycope_login: Option<String>,
    sycope_pass: Option<String>,
    lookup_name: Option<String>,
    sync_interval_seconds: Option<i64>,
    enable_event_index: Option<bool>,
    index_name: Option<String>,
}

async fn set_sycope_config(
    State(s): State<EngineAdminState>,
    Json(body): Json<SycopeConfigRequest>,
) -> axum::response::Response {
    let db = &s.db;
    // Sensitive keys fail closed when CONFIG_ENCRYPTION_KEY is absent.
    let sensitive = [
        body.sycope_login.as_deref().filter(|v| !v.is_empty()),
        body.sycope_pass.as_deref().filter(|v| !v.is_empty()),
    ];
    if sensitive.iter().any(|v| v.is_some()) && db.encryption_key_present().is_none() {
        warn!("Refusing Sycope config update: CONFIG_ENCRYPTION_KEY not set");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "CONFIG_ENCRYPTION_KEY is not set — cannot securely store Sycope credentials"
            })),
        )
            .into_response();
    }
    if let Some(v) = body.enabled {
        let _ = db.set_config("sycope_enabled", &v.to_string()).await;
    }
    if let Some(ref v) = body.sycope_host {
        let _ = db.set_config("sycope_host", v).await;
    }
    if let Some(ref v) = body.sycope_login {
        if !v.is_empty() {
            if let Err(err) = db.set_config("sycope_login", v).await {
                warn!(error = %err, "Failed to store sycope_login");
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "Failed to store Sycope credentials securely"
                    })),
                )
                    .into_response();
            }
        }
    }
    if let Some(ref v) = body.sycope_pass {
        if !v.is_empty() {
            if let Err(err) = db.set_config("sycope_pass", v).await {
                warn!(error = %err, "Failed to store sycope_pass");
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "Failed to store Sycope credentials securely"
                    })),
                )
                    .into_response();
            }
        }
    }
    if let Some(ref v) = body.lookup_name {
        let _ = db.set_config("sycope_lookup_name", v).await;
    }
    if let Some(v) = body.sync_interval_seconds {
        let _ = db
            .set_config("sycope_sync_interval_seconds", &v.to_string())
            .await;
    }
    if let Some(v) = body.enable_event_index {
        let _ = db
            .set_config("sycope_enable_event_index", &v.to_string())
            .await;
    }
    if let Some(ref v) = body.index_name {
        let _ = db.set_config("sycope_index_name", v).await;
    }
    info!("Sycope config updated");
    get_sycope_config(State(s)).await.into_response()
}

/// Sends test message to a notification channel.
///
/// Parameters: `s` - admin state, `id` - notification channel id.
/// Returns: JSON status payload.
async fn test_notification_channel(
    State(s): State<EngineAdminState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let dispatcher = crate::notifications::NotificationDispatcher::new(s.db.clone());
    match dispatcher.send_test_channel(id).await {
        Ok(()) => Json(serde_json::json!({ "success": true })),
        Err(_) => {
            warn!(channel_id = id, "Notification channel test failed");
            Json(serde_json::json!({
                "success": false,
                "error": "Channel unavailable. Check its configuration, encryption key and destination."
            }))
        }
    }
}

/// Runs all enabled retention policies immediately.
///
/// Parameters: `s` - shared admin state.
/// Returns: JSON array of per-policy execution results.
async fn run_retention_now(State(s): State<EngineAdminState>) -> impl IntoResponse {
    let executor = crate::retention::RetentionExecutor::from_db(s.db.as_ref()).await;
    match executor.run_all().await {
        Some(results) => (
            StatusCode::OK,
            Json(serde_json::json!({"results": results})),
        ),
        None => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error":"retention already running"})),
        ),
    }
}

/// Runs one report schedule immediately and delivers via configured channels.
///
/// Parameters: `s` - shared admin state, `id` - report schedule id.
/// Returns: JSON status payload.
async fn run_report_schedule_now(
    State(s): State<EngineAdminState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match crate::report_scheduler::run_schedule_now_by_id(s.db.clone(), id).await {
        Ok(result) => Json(serde_json::json!({
            "success": result.success,
            "delivered": result.delivered,
            "attempted": result.attempted
        })),
        Err(e) => {
            warn!(error = %e, schedule_id = id, "Report schedule send-now failed");
            Json(serde_json::json!({
                "success": false,
                "error": e.to_string(),
                "delivered": 0,
                "attempted": 0
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::util::ServiceExt;
    use trueid_common::db::init_db;
    use trueid_common::live_event::LiveEvent;

    fn test_state(db: Arc<Db>, service_token: Option<&str>) -> EngineAdminState {
        let (live_tx, _) = tokio::sync::broadcast::channel::<LiveEvent>(16);
        EngineAdminState {
            dev_mode: true,
            db,
            readiness: Arc::default(),
            vendors: Arc::new(HashMap::new()),
            adapter_stats: Arc::new(RwLock::new(vec![])),
            runtime_env: Arc::new(RuntimeEnv {
                database_url: "sqlite::memory:".to_string(),
                radius_bind: "0.0.0.0:1813".to_string(),
                radius_secret_set: true,
                ad_syslog_bind: "0.0.0.0:5514".to_string(),
                dhcp_syslog_bind: "0.0.0.0:5516".to_string(),
                ad_tls_bind: "0.0.0.0:5615".to_string(),
                dhcp_tls_bind: "0.0.0.0:5617".to_string(),
                tls_enabled: false,
                tls_ca_exists: false,
                tls_cert_exists: false,
                tls_key_exists: false,
                oui_csv_path: "./data/oui.csv".to_string(),
                admin_http_bind: "127.0.0.1:8080".to_string(),
            }),
            service_token: service_token.map(|s| s.to_string()),
            start_time: Instant::now(),
            live_tx,
        }
    }

    async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn unreadable_sycope_password_is_not_reported_as_unset() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        sqlx::query(
            "INSERT OR REPLACE INTO config(key,value) VALUES ('sycope_pass','enc:private')",
        )
        .execute(db.pool())
        .await
        .unwrap();
        let response = get_sycope_config(State(test_state(db, None)))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({"error": "Sycope credentials unavailable"})
        );
    }

    // ── Phase 2: service token guard ──

    #[tokio::test]
    async fn test_protected_route_rejects_missing_token() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, Some("s3cret-token")));

        let req = HttpRequest::builder()
            .uri("/engine/status/stats")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = body_json(resp).await;
        assert_eq!(json["code"], "INVALID_SERVICE_TOKEN");
    }

    #[tokio::test]
    async fn test_protected_route_rejects_wrong_token() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, Some("s3cret-token")));

        let req = HttpRequest::builder()
            .uri("/engine/status/stats")
            .header("x-service-token", "wrong-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_protected_route_accepts_correct_token() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, Some("s3cret-token")));

        let req = HttpRequest::builder()
            .uri("/engine/status/stats")
            .header("x-service-token", "s3cret-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_dev_mode_no_token_passes_through() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, None));

        let req = HttpRequest::builder()
            .uri("/engine/status/stats")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_metrics_endpoint_is_public() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, Some("s3cret-token")));

        let req = HttpRequest::builder()
            .uri("/engine/metrics")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        // Metrics should be accessible without token
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── Phase 2: stats endpoint ──

    #[tokio::test]
    async fn test_stats_returns_counts() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        // Seed a mapping
        let event = IdentityEvent {
            source: SourceType::Radius,
            ip: "10.0.0.1".parse().unwrap(),
            user: "alice".to_string(),
            timestamp: Utc::now(),
            raw_data: "test".to_string(),
            mac: Some("AA:BB:CC:DD:EE:01".to_string()),
            confidence_score: 100,
        };
        db.upsert_mapping(event, None).await.unwrap();

        let app = admin_router(test_state(db, None));
        let req = HttpRequest::builder()
            .uri("/engine/status/stats")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let json = body_json(resp).await;
        assert_eq!(json["total_mappings"], 1);
        assert_eq!(json["active_mappings"], 1);
        assert_eq!(json["total_events"], 1);
    }

    // ── Phase 2: TTL config CRUD ──

    #[tokio::test]
    async fn test_ttl_config_get_defaults() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, None));

        let req = HttpRequest::builder()
            .uri("/engine/config/ttl")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let json = body_json(resp).await;
        assert_eq!(json["stale_ttl_minutes"], 5);
        assert_eq!(json["janitor_interval_secs"], 60);
    }

    #[tokio::test]
    async fn test_ttl_config_put_and_get() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let state = test_state(db, None);

        // PUT new TTL
        let put_app = admin_router(state.clone());
        let req = HttpRequest::builder()
            .method("PUT")
            .uri("/engine/config/ttl")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "stale_ttl_minutes": 30,
                    "janitor_interval_secs": 120
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = put_app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // GET should reflect new values
        let get_app = admin_router(state);
        let req = HttpRequest::builder()
            .uri("/engine/config/ttl")
            .body(Body::empty())
            .unwrap();
        let resp = get_app.oneshot(req).await.unwrap();
        let json = body_json(resp).await;
        assert_eq!(json["stale_ttl_minutes"], 30);
        assert_eq!(json["janitor_interval_secs"], 120);
    }

    // ── Phase 2: manual mapping CRUD ──

    #[tokio::test]
    async fn test_create_manual_mapping() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db.clone(), None));

        let req = HttpRequest::builder()
            .method("POST")
            .uri("/engine/mappings")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "ip": "192.168.1.100",
                    "user": "manual-user",
                    "mac": "11:22:33:44:55:66"
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let mapping = db.get_mapping("192.168.1.100").await.unwrap().unwrap();
        assert_eq!(mapping.source, SourceType::Manual);
    }

    #[tokio::test]
    async fn manual_entry_returns_the_actual_owner_without_refreshing_it() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let seen = Utc::now() - chrono::Duration::minutes(1);
        db.upsert_mapping(
            IdentityEvent {
                ip: "192.0.2.55".parse().unwrap(),
                user: "zoe".into(),
                source: SourceType::Radius,
                timestamp: seen,
                raw_data: String::new(),
                mac: None,
                confidence_score: 83,
            },
            None,
        )
        .await
        .unwrap();
        let app = admin_router(test_state(db.clone(), None));
        let req = HttpRequest::builder()
            .method("POST")
            .uri("/engine/mappings")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"ip":"192.0.2.55","user":"amy","mac":"00:00:00:00:00:11"}"#,
            ))
            .unwrap();
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let mapping = body_json(response).await;
        assert_eq!(mapping["selected_user"], "zoe");
        let notification: String =
            sqlx::query_scalar("SELECT payload FROM publication_outbox WHERE destination='sse'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert!(notification.contains("ip_user_change"));
        assert_eq!(mapping["last_seen"], serde_json::json!(seen));
        assert_eq!(mapping["confidence_score"], 83);
        assert!(mapping["mac"].is_null());
        assert_eq!(mapping["current_users"], serde_json::json!(["amy", "zoe"]));
        assert_eq!(
            db.get_events_for_ip("192.0.2.55", 10).await.unwrap().len(),
            2
        );
    }

    #[tokio::test]
    async fn test_delete_mapping() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let event = IdentityEvent {
            source: SourceType::Radius,
            ip: "10.0.0.1".parse().unwrap(),
            user: "alice".to_string(),
            timestamp: Utc::now(),
            raw_data: "test".to_string(),
            mac: None,
            confidence_score: 100,
        };
        db.upsert_mapping(event, None).await.unwrap();
        assert!(
            db.get_mapping("10.0.0.1").await.unwrap().is_some(),
            "mapping should exist after upsert"
        );

        // Delete via Db method directly (bypasses router)
        let deleted = db.delete_mapping("10.0.0.1").await.unwrap();
        assert!(deleted, "delete_mapping should return true");
        assert!(db.get_mapping("10.0.0.1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_delete_mapping_via_api() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let event = IdentityEvent {
            source: SourceType::Radius,
            ip: "10.0.0.1".parse().unwrap(),
            user: "alice".to_string(),
            timestamp: Utc::now(),
            raw_data: "test".to_string(),
            mac: None,
            confidence_score: 100,
        };
        db.upsert_mapping(event, None).await.unwrap();

        let app = admin_router(test_state(db.clone(), None));
        let req = HttpRequest::builder()
            .method("DELETE")
            .uri("/engine/mappings/10.0.0.1")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        // Must be the handler's 204: a router-level 404 here means the `{ip}`
        // capture is not being matched (axum < 0.8 treated `{ip}` as a literal).
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(db.get_mapping("10.0.0.1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_path_param_routes_reach_handlers() {
        // Both handlers always answer 200 + JSON (success=false for unknown ids),
        // so any 404 would come from the router, not from the handler.
        for uri in [
            "/engine/notifications/channels/999999/test",
            "/engine/reports/schedules/999999/send-now",
        ] {
            let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
            let app = admin_router(test_state(db, None));
            let req = HttpRequest::builder()
                .method("POST")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "route not matched: {uri}");
            let json = body_json(resp).await;
            assert_eq!(json["success"], false, "unexpected body for {uri}: {json}");
        }
    }

    #[tokio::test]
    async fn test_delete_nonexistent_mapping_returns_404() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, None));

        let req = HttpRequest::builder()
            .method("DELETE")
            .uri("/engine/mappings/10.99.99.99")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // ── Phase 2: runtime config ──

    #[tokio::test]
    async fn test_runtime_config_exposes_env() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, None));

        let req = HttpRequest::builder()
            .uri("/engine/status/runtime-config")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let json = body_json(resp).await;
        assert_eq!(json["listeners"]["radius_bind"], "0.0.0.0:1813");
        assert_eq!(json["tls"]["enabled"], false);
    }

    // ── Phase 2: source priority config ──

    async fn policy_request(
        app: &Router,
        body: Option<serde_json::Value>,
        status: StatusCode,
    ) -> serde_json::Value {
        let req = HttpRequest::builder()
            .method(if body.is_some() { "PUT" } else { "GET" })
            .uri("/engine/config/source-priority")
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), status);
        body_json(resp).await
    }

    #[tokio::test]
    async fn source_priority_put_controls_manual_entry_and_existing_sessions() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db.clone(), None));
        let original = policy_request(&app, None, StatusCode::OK).await;
        let mut legacy = serde_json::json!({"sources":original["sources"]});
        legacy["sources"][3]["priority"] = 9.into();
        legacy["sources"][3]["default_confidence"] = 71.into();
        policy_request(&app, Some(legacy), StatusCode::OK).await;
        let ip = "192.0.2.90";
        db.upsert_mapping(
            IdentityEvent {
                source: SourceType::Radius,
                ip: ip.parse().unwrap(),
                user: "radius".into(),
                timestamp: Utc::now(),
                raw_data: String::new(),
                mac: None,
                confidence_score: 83,
            },
            None,
        )
        .await
        .unwrap();
        let post = |body: serde_json::Value| {
            HttpRequest::builder()
                .method("POST")
                .uri("/engine/mappings")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let resp = app
            .clone()
            .oneshot(post(serde_json::json!({"ip":ip,"user":"manual"})))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let data = body_json(resp).await;
        assert_eq!(data["selected_user"], "manual");
        assert_eq!(data["confidence_score"], 71);
        let resp = app
            .clone()
            .oneshot(post(
                serde_json::json!({"ip":"192.0.2.91","user":"override","confidence_score":45}),
            ))
            .await
            .unwrap();
        assert_eq!(body_json(resp).await["confidence_score"], 45);
        let invalid = post(serde_json::json!({"ip":ip,"user":"invalid","confidence_score":101}));
        assert_eq!(
            app.clone().oneshot(invalid).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        policy_request(
            &app,
            Some(serde_json::json!({"sources":original["sources"]})),
            StatusCode::OK,
        )
        .await;
        let winner = db.get_mapping(ip).await.unwrap().unwrap();
        assert_eq!(winner.selected_user.as_deref(), Some("radius"));
        assert_eq!(winner.confidence_score, 83);
        assert_eq!(db.get_events_for_ip(ip, 10).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn source_priority_rejects_malformed_and_partially_written_policies() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db.clone(), None));
        let original = policy_request(&app, None, StatusCode::OK).await;
        let mut valid = original.clone();
        valid["sources"][0]["priority"] = 10.into();
        valid["sources"][0]["default_confidence"] = 42.into();
        for (path, value) in [
            ("/sources/3/priority", 11.into()),
            ("/sources/3/priority", (-1).into()),
            ("/sources/3/default_confidence", 101.into()),
            ("/sources/3/name", "Radius".into()),
            ("/sources/3/name", "typo".into()),
            ("/sources/3/name", "VpnFortinet".into()),
            (
                "/sources",
                serde_json::json!(&valid["sources"].as_array().unwrap()[..3]),
            ),
            ("/vpn/2/name", "vpn_anyconnect".into()),
            ("/vpn/2/name", "Manual".into()),
            ("/vpn/2/priority", 1.5.into()),
            ("/vpn", serde_json::json!([])),
            ("/vpn", serde_json::Value::Null),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = value;
            policy_request(&app, Some(bad), StatusCode::BAD_REQUEST).await;
            assert_eq!(policy_request(&app, None, StatusCode::OK).await, original);
        }
        sqlx::query(
            "CREATE TRIGGER reject_final_write BEFORE UPDATE ON config
            WHEN NEW.key = 'default_confidence_vpn_fortinet'
            BEGIN SELECT RAISE(ABORT, 'unwritable'); END",
        )
        .execute(db.pool())
        .await
        .unwrap();
        policy_request(&app, Some(valid), StatusCode::INTERNAL_SERVER_ERROR).await;
        assert_eq!(policy_request(&app, None, StatusCode::OK).await, original);
        sqlx::query("DELETE FROM config WHERE key='source_priority_radius'")
            .execute(db.pool())
            .await
            .unwrap();
        policy_request(&app, None, StatusCode::INTERNAL_SERVER_ERROR).await;
    }

    #[tokio::test]
    async fn source_priority_legacy_updates_preserve_vpn_and_stale_edits_fail() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, None));
        let mut policy = policy_request(&app, None, StatusCode::OK).await;
        policy["vpn"][2]["priority"] = 10.into();
        policy["vpn"][2]["default_confidence"] = 0.into();
        policy["sources"].as_array_mut().unwrap().reverse();
        let saved = policy_request(&app, Some(policy.clone()), StatusCode::OK).await;
        assert_eq!(saved["version"], 2);
        assert_eq!(saved["vpn"], policy["vpn"]);
        policy_request(&app, Some(policy), StatusCode::CONFLICT).await;
        assert_eq!(policy_request(&app, None, StatusCode::OK).await, saved);
        let mut legacy = serde_json::json!({"sources":saved["sources"]});
        legacy["sources"][3]["priority"] = 9.into();
        let res = policy_request(&app, Some(legacy), StatusCode::OK).await;
        assert_eq!(res["vpn"], saved["vpn"]);
        assert_eq!(res["sources"][3]["priority"], 9);
        assert_eq!(res["version"], 3);
    }

    #[tokio::test]
    async fn test_source_priority_get_defaults() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let app = admin_router(test_state(db, None));

        let req = HttpRequest::builder()
            .uri("/engine/config/source-priority")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let json = body_json(resp).await;
        let sources = json["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 4);

        let radius = sources.iter().find(|s| s["name"] == "Radius").unwrap();
        assert!(radius["priority"].as_i64().unwrap() > 0);
    }

    // ── Phase 4: SSE live event streaming ──

    /// Starts admin router on an OS-assigned port and returns the base URL.
    async fn spawn_sse_server(state: EngineAdminState) -> (String, tokio::task::JoinHandle<()>) {
        let app = admin_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind SSE test server");
        let addr = listener.local_addr().expect("read local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    fn sse_admin_state(db: Arc<Db>, live_tx: broadcast::Sender<LiveEvent>) -> EngineAdminState {
        EngineAdminState {
            dev_mode: true,
            db,
            readiness: Arc::default(),
            vendors: Arc::new(HashMap::new()),
            adapter_stats: Arc::new(RwLock::new(vec![])),
            runtime_env: Arc::new(RuntimeEnv {
                database_url: "sqlite::memory:".to_string(),
                radius_bind: "0.0.0.0:1813".to_string(),
                radius_secret_set: true,
                ad_syslog_bind: "0.0.0.0:5514".to_string(),
                dhcp_syslog_bind: "0.0.0.0:5516".to_string(),
                ad_tls_bind: "0.0.0.0:5615".to_string(),
                dhcp_tls_bind: "0.0.0.0:5617".to_string(),
                tls_enabled: false,
                tls_ca_exists: false,
                tls_cert_exists: false,
                tls_key_exists: false,
                oui_csv_path: "./data/oui.csv".to_string(),
                admin_http_bind: "127.0.0.1:8080".to_string(),
            }),
            service_token: None,
            start_time: Instant::now(),
            live_tx,
        }
    }

    #[derive(Debug)]
    struct ParsedSseEvent {
        event: String,
        data: Value,
    }

    fn parse_sse_block(block: &str) -> Option<ParsedSseEvent> {
        let mut event = None;
        let mut data = None;
        for line in block.lines().filter(|line| !line.is_empty()) {
            if let Some(value) = line.strip_prefix("event: ") {
                event = Some(value.to_string());
            } else if let Some(value) = line.strip_prefix("data: ") {
                data = Some(value);
            }
        }

        let event = event?;
        let data = serde_json::from_str(data?).ok()?;
        Some(ParsedSseEvent { event, data })
    }

    async fn collect_sse_events(
        resp: &mut reqwest::Response,
        expected_events: usize,
        timeout: std::time::Duration,
    ) -> Vec<ParsedSseEvent> {
        let mut buffer = String::new();
        let mut parsed = Vec::with_capacity(expected_events);

        let result = tokio::time::timeout(timeout, async {
            while parsed.len() < expected_events {
                let Some(chunk) = resp.chunk().await.expect("chunk read error") else {
                    panic!(
                        "SSE stream closed before collecting {expected_events} events; parsed={parsed:#?}"
                    );
                };
                buffer.push_str(&String::from_utf8_lossy(&chunk));
                buffer = buffer.replace("\r\n", "\n");

                while let Some(separator) = buffer.find("\n\n") {
                    let block = buffer[..separator].to_string();
                    buffer.drain(..separator + 2);
                    if let Some(event) = parse_sse_block(&block) {
                        parsed.push(event);
                        if parsed.len() == expected_events {
                            return;
                        }
                    }
                }
            }
        })
        .await;

        assert!(
            result.is_ok(),
            "timed out waiting for {expected_events} SSE events; parsed={parsed:#?}; buffer={buffer}"
        );
        parsed
    }

    #[tokio::test]
    async fn test_sse_stream_receives_mapping_event() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let (live_tx, _) = broadcast::channel::<LiveEvent>(16);
        let tx = live_tx.clone();

        let (base_url, _server) = spawn_sse_server(sse_admin_state(db, live_tx)).await;

        // Send event after a short delay so the SSE client can connect
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            tx.send(LiveEvent::MappingUpdate {
                delivery_id: "test".into(),
                event_id: Some(1),
                ip: "10.0.0.1".to_string(),
                user: "alice".to_string(),
                mac: Some("AA:BB:CC:DD:EE:FF".to_string()),
                source: "Radius".to_string(),
                timestamp: Utc::now(),
            })
            .expect("broadcast send must succeed");
        });

        // Read SSE stream via real HTTP with chunked reading (SSE never closes)
        let client = reqwest::Client::builder().build().unwrap();
        let mut resp = client
            .get(format!("{base_url}/engine/events/stream"))
            .send()
            .await
            .expect("SSE HTTP request must succeed");

        assert_eq!(resp.status(), 200);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.contains("text/event-stream"),
            "expected text/event-stream, got: {ct}"
        );

        let events = collect_sse_events(&mut resp, 1, std::time::Duration::from_secs(3)).await;
        let event = &events[0];
        assert_eq!(event.event, "mapping");
        assert_eq!(event.data["type"], "mapping_update");
        assert_eq!(event.data["ip"], "10.0.0.1");
        assert_eq!(event.data["user"], "alice");
        assert_eq!(event.data["source"], "Radius");
        assert_eq!(event.data["mac"], "AA:BB:CC:DD:EE:FF");
        assert!(event.data["timestamp"].is_string());
    }

    #[tokio::test]
    async fn test_sse_stream_receives_multiple_event_types() {
        let db = Arc::new(init_db("sqlite::memory:").await.unwrap());
        let (live_tx, _) = broadcast::channel::<LiveEvent>(16);
        let tx = live_tx.clone();

        let (base_url, _server) = spawn_sse_server(sse_admin_state(db, live_tx)).await;

        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            tx.send(LiveEvent::MappingUpdate {
                delivery_id: "test".into(),
                event_id: Some(1),
                ip: "10.0.0.1".to_string(),
                user: "alice".to_string(),
                mac: None,
                source: "Radius".to_string(),
                timestamp: Utc::now(),
            })
            .expect("mapping send");
            tx.send(LiveEvent::ConflictDetected {
                delivery_id: "test".into(),
                event_id: Some(1),
                id: 1,
                conflict_type: "ip_user_change".to_string(),
                severity: "warning".to_string(),
                ip: Some("10.0.0.1".to_string()),
                user_old: Some("bob".to_string()),
                user_new: Some("alice".to_string()),
                detected_at: Utc::now(),
            })
            .expect("conflict send");
            tx.send(LiveEvent::AlertFired {
                delivery_id: "test".into(),
                event_id: Some(1),
                rule_name: "test-rule".to_string(),
                rule_type: "ip_conflict".to_string(),
                severity: "critical".to_string(),
                ip: Some("10.0.0.1".to_string()),
                user: Some("alice".to_string()),
                fired_at: Utc::now(),
            })
            .expect("alert send");
        });

        let client = reqwest::Client::builder().build().unwrap();
        let mut resp = client
            .get(format!("{base_url}/engine/events/stream"))
            .send()
            .await
            .expect("SSE request");

        assert_eq!(resp.status(), 200);

        let events = collect_sse_events(&mut resp, 3, std::time::Duration::from_secs(3)).await;
        assert_eq!(events[0].event, "mapping");
        assert_eq!(events[0].data["type"], "mapping_update");
        assert_eq!(events[0].data["ip"], "10.0.0.1");

        assert_eq!(events[1].event, "conflict");
        assert_eq!(events[1].data["type"], "conflict_detected");
        assert_eq!(events[1].data["conflict_type"], "ip_user_change");
        assert_eq!(events[1].data["severity"], "warning");
        assert_eq!(events[1].data["ip"], "10.0.0.1");

        assert_eq!(events[2].event, "alert");
        assert_eq!(events[2].data["type"], "alert_fired");
        assert_eq!(events[2].data["rule_type"], "ip_conflict");
        assert_eq!(events[2].data["severity"], "critical");
        assert_eq!(events[2].data["ip"], "10.0.0.1");
        assert_eq!(events[2].data["user"], "alice");
    }
}

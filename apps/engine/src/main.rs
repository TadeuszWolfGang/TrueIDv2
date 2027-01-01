//! TrueID Engine — ingestion + admin API process.
//!
//! Starts RADIUS, AD syslog and DHCP syslog adapters (UDP, legacy),
//! optional TLS syslog listeners (secure), processes incoming identity
//! events and persists them to SQLite. Exposes an internal Admin HTTP
//! API on a separate port for configuration and monitoring.

mod adapter_status;
mod admin_api;
mod alerts;
mod conflicts;
mod dns_resolver;
mod fingerprints;
mod firewall_push;
mod geo_resolver;
mod ldap_sync;
mod live_bus;
mod metrics;
mod notifications;
mod publication;
mod readiness;
mod report_generator;
mod report_scheduler;
mod retention;
mod scheduler;
mod shutdown;
mod siem_forwarder;
mod snmp_poller;
mod subnet_discovery;
mod subnets;
mod tls_listener;
mod tls_parsers;
mod vendor;
mod vpn_adapters;
mod webhook_guard;

use anyhow::Result;
use axum::Router;
use chrono::Utc;
use net_identity_adapter_ad_logs::AdLogsAdapter;
use net_identity_adapter_dhcp_logs::DhcpLogsAdapter;
use net_identity_adapter_radius::RadiusAdapter;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{self, Receiver};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinSet;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use trueid_common::db::{Db, MappingDecision};
use trueid_common::intake::{EventSender, Intake, NetworkEvent};
use trueid_common::live_event::LiveEvent;
use trueid_common::model::{AdapterStatus, IdentityEvent, SourceType};
use trueid_common::{env_or_default, parse_socket_addr};

use crate::admin_api::{EngineAdminState, RuntimeEnv};
pub(crate) use crate::vendor::resolve_vendor;
use crate::vendor::{load_oui_csv, VendorMap};

const DEFAULT_DB_URL: &str = "sqlite://net-identity.db?mode=rwc";
const DEFAULT_RADIUS_ADDR: &str = "0.0.0.0:1813";
const DEFAULT_AD_SYSLOG_ADDR: &str = "0.0.0.0:5514";
const DEFAULT_DHCP_SYSLOG_ADDR: &str = "0.0.0.0:5516";
const DEFAULT_VPN_SYSLOG_ADDR: &str = "0.0.0.0:5518";
const CHANNEL_CAPACITY: usize = 1024;
const DEFAULT_OUI_PATH: &str = "./data/oui.csv";
const DEFAULT_AD_TLS_ADDR: &str = "0.0.0.0:5615";
const DEFAULT_DHCP_TLS_ADDR: &str = "0.0.0.0:5617";
const DEFAULT_TLS_CA: &str = "./certs/ca.pem";
const DEFAULT_TLS_CERT: &str = "./certs/server.pem";
const DEFAULT_TLS_KEY: &str = "./certs/server-key.pem";
const DEFAULT_ADMIN_HTTP_ADDR: &str = "127.0.0.1:8080";
const SOURCE_DOWN_CHECK_INTERVAL_SECS: u64 = 30;
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Loads the RADIUS shared secret and rejects insecure defaults.
fn load_radius_secret() -> Result<String> {
    let secret = std::env::var("RADIUS_SECRET").unwrap_or_default();
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        anyhow::bail!("RADIUS_SECRET must be set and must not be empty");
    }
    if trimmed == "secret" {
        anyhow::bail!("RADIUS_SECRET must not use the insecure default value 'secret'");
    }
    Ok(trimmed.to_string())
}

/// Shared context for the event processing loop.
struct EventLoopCtx {
    db: Arc<Db>,
    vendors: Arc<VendorMap>,
    adapter_stats: Arc<RwLock<Vec<AdapterStatus>>>,
    subnet_cache: Arc<RwLock<Vec<subnets::SubnetEntry>>>,
    fingerprint_db: Arc<RwLock<fingerprints::FingerprintDb>>,
    geo_resolver: Arc<geo_resolver::GeoResolver>,
    subnet_discovery: Arc<subnet_discovery::SubnetDiscovery>,
}

fn is_tls_agent_event(event: &IdentityEvent) -> bool {
    event.raw_data.contains("TrueID-Agent:")
}

fn adapter_name(source: SourceType) -> &'static str {
    match source {
        SourceType::Radius => "RADIUS",
        SourceType::AdLog => "AD Syslog",
        SourceType::DhcpLease => "DHCP Syslog",
        SourceType::VpnAnyConnect | SourceType::VpnGlobalProtect | SourceType::VpnFortinet => {
            "VPN Syslog"
        }
        SourceType::Manual => "Manual",
    }
}

/// Runs the event processing loop, persisting each event to the database.
///
/// Also updates adapter stats counters for live monitoring.
///
/// Parameters: `receiver` - incoming event channel, `ctx` - shared loop context.
/// Returns: `Ok(())` when the channel closes.
async fn run_event_loop(
    mut receiver: Receiver<NetworkEvent>,
    ctx: EventLoopCtx,
    intake: Arc<Intake>,
) -> Result<()> {
    let EventLoopCtx {
        db,
        vendors,
        adapter_stats,
        subnet_cache,
        fingerprint_db,
        geo_resolver,
        subnet_discovery,
    } = ctx;
    while let Some(NetworkEvent {
        event,
        windows,
        receipt,
    }) = receiver.recv().await
    {
        intake.started();
        let ip_str = event.ip.to_string();
        let dhcp_options55 = if matches!(event.source, SourceType::DhcpLease) {
            tls_parsers::extract_field_value(&event.raw_data, "options55")
        } else {
            None
        };
        let event_mac = event.mac.clone();
        let dhcp_hostname =
            if matches!(event.source, SourceType::DhcpLease) && !event.user.is_empty() {
                Some(event.user.clone())
            } else {
                None
            };
        let vendor = event
            .mac
            .as_deref()
            .and_then(|mac| resolve_vendor(mac, &vendors));
        info!(
            mac = ?event.mac,
            vendor = ?vendor,
            ip = %event.ip,
            "Vendor lookup result"
        );

        // Update adapter stats counter.
        let source_name = adapter_name(event.source);
        if receipt.is_none() && !is_tls_agent_event(&event) {
            let mut stats = adapter_stats.write().await;
            if let Some(a) = stats.iter_mut().find(|a| a.name == source_name) {
                a.events_total += 1;
                a.last_event_at = Some(Utc::now());
                a.status = "active".to_string();
            }
        }

        let mapping_ip = event.ip;
        let result = publication::ingest_observation(
            &db,
            &event,
            vendor.as_deref(),
            None,
            windows.as_deref(),
            receipt,
        )
        .await;
        intake.finished(result.is_ok());
        match result {
            Ok(MappingDecision::HistoryOnly) => continue,
            Ok(_) => {}
            Err(err) => {
                warn!(error=%err,"Identity transaction failed");
                continue;
            }
        }
        if windows.is_some_and(|w| w.outcome() != trueid_common::windows::Outcome::Success) {
            continue;
        }
        if let Some(geo) = geo_resolver.resolve(&mapping_ip).await {
            let _ = sqlx::query("UPDATE mappings SET country_code = ?, city = ? WHERE ip = ?")
                .bind(geo.country_code.as_deref())
                .bind(geo.city.as_deref())
                .bind(&ip_str)
                .execute(db.pool())
                .await;
        }
        subnet_discovery.observe_ip(&mapping_ip).await;
        {
            let subnets = subnet_cache.read().await;
            if let Err(e) = subnets::tag_subnet(db.pool(), &ip_str, &subnets).await {
                warn!(error = %e, ip = %ip_str, "Subnet tagging failed");
            }
        }

        if let (Some(options55), Some(mac)) = (dhcp_options55.as_deref(), event_mac.as_deref()) {
            if let Some(normalized) = fingerprints::normalize_fingerprint(options55) {
                let device_type = {
                    let fp_db = fingerprint_db.read().await;
                    fingerprints::match_fingerprint(&normalized, &fp_db)
                };
                if let Err(e) = fingerprints::record_observation(
                    db.pool(),
                    mac,
                    &ip_str,
                    &normalized,
                    dhcp_hostname.as_deref(),
                    device_type.as_deref(),
                )
                .await
                {
                    warn!(error = %e, mac = %mac, "Fingerprint observation failed");
                }
            }
        }
    }
    Ok(())
}

/// Periodically deactivates mappings not seen within the TTL.
///
/// Reads interval and TTL dynamically from the config table each iteration,
/// so changes via the admin API take effect without restart.
///
/// Parameters: `db` - shared database handle.
fn start_janitor(db: Arc<Db>) {
    tokio::spawn(async move {
        loop {
            let interval_secs = db.get_config_i64("janitor_interval_secs", 60).await;
            tokio::time::sleep(Duration::from_secs(interval_secs as u64)).await;

            let ttl = db.get_config_i64("stale_ttl_minutes", 5).await;
            match db.deactivate_stale(ttl).await {
                Ok(count) if count > 0 => {
                    info!(
                        deactivated = count,
                        ttl_minutes = ttl,
                        "Janitor: marked stale mappings"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "Janitor: failed to deactivate stale mappings");
                }
            }
        }
    });
}

/// Run the supervised adapters until SIGTERM or Ctrl+C.
#[tokio::main]
async fn main() -> Result<()> {
    let start_time = std::time::Instant::now();
    // Only the explicit process environment may opt in. A discovered .env
    // (including a parent directory or partially parsed file) cannot do so.
    let automatic_ptr = dns_resolver::automatic_ptr_enabled();
    dotenvy::dotenv().ok();
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();
    // rustls 0.23 requires an explicit process-wide crypto provider selection
    // when auto-detection is not available from enabled crate features.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let signals = shutdown::Signals::install()?;
    let drain_timeout = shutdown::drain_timeout()?;
    let db_url = match std::env::var("DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            warn!("DATABASE_URL not set — using default: {}", DEFAULT_DB_URL);
            DEFAULT_DB_URL.to_string()
        }
    };
    trueid_common::db::verify_sqlite_writable(&db_url)?;
    let radius_bind_str = env_or_default("RADIUS_BIND", DEFAULT_RADIUS_ADDR);
    let ad_syslog_bind_str = env_or_default("AD_SYSLOG_BIND", DEFAULT_AD_SYSLOG_ADDR);
    let dhcp_syslog_bind_str = env_or_default("DHCP_SYSLOG_BIND", DEFAULT_DHCP_SYSLOG_ADDR);
    let vpn_syslog_bind_str = env_or_default("VPN_SYSLOG_BIND", DEFAULT_VPN_SYSLOG_ADDR);
    let radius_addr = parse_socket_addr(&radius_bind_str, DEFAULT_RADIUS_ADDR)?;
    let ad_syslog_addr = parse_socket_addr(&ad_syslog_bind_str, DEFAULT_AD_SYSLOG_ADDR)?;
    let dhcp_syslog_addr = parse_socket_addr(&dhcp_syslog_bind_str, DEFAULT_DHCP_SYSLOG_ADDR)?;
    let vpn_syslog_addr = parse_socket_addr(&vpn_syslog_bind_str, DEFAULT_VPN_SYSLOG_ADDR)?;
    let radius_secret = load_radius_secret()?;
    let admin_bind_str = env_or_default("ADMIN_HTTP_BIND", DEFAULT_ADMIN_HTTP_ADDR);
    let admin_addr = parse_socket_addr(&admin_bind_str, DEFAULT_ADMIN_HTTP_ADDR)?;

    let oui_path = env_or_default("OUI_CSV_PATH", DEFAULT_OUI_PATH);
    let vendors: Arc<VendorMap> = match load_oui_csv(Path::new(&oui_path)) {
        Ok(map) => {
            info!(count = map.len(), path = %oui_path, "Loaded OUI vendor database");
            Arc::new(map)
        }
        Err(err) => {
            warn!(error = %err, path = %oui_path, "Failed to load OUI CSV — vendor lookup disabled");
            Arc::new(VendorMap::new())
        }
    };

    info!(db_url = %db_url, "Initializing database");
    let db = Arc::new(trueid_common::db::init_db(&db_url).await?);
    let geo_db_path = std::env::var("GEOIP_DB_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let geo_resolver = Arc::new(geo_resolver::GeoResolver::new(
        geo_db_path.as_deref(),
        db.pool().clone(),
    ));
    let subnet_discovery =
        Arc::new(subnet_discovery::SubnetDiscovery::new(db.pool().clone()).await);
    {
        let subnet_discovery = subnet_discovery.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                if let Err(e) = subnet_discovery.refresh_known_subnets().await {
                    warn!(error = %e, "Failed to refresh known subnet cache for discovery");
                }
            }
        });
    }
    let (live_tx, _) = tokio::sync::broadcast::channel::<LiveEvent>(1024);
    live_bus::set_sender(live_tx.clone());

    // DHCP fingerprint DB loaded at startup and refreshed in background.
    let fingerprint_db: Arc<RwLock<fingerprints::FingerprintDb>> = Arc::new(RwLock::new(
        fingerprints::load_fingerprints(db.pool())
            .await
            .unwrap_or_default(),
    ));
    {
        let reload_fp_db = fingerprint_db.clone();
        let reload_fp_pool = db.pool().clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                match fingerprints::load_fingerprints(&reload_fp_pool).await {
                    Ok(new_db) => *reload_fp_db.write().await = new_db,
                    Err(e) => warn!(error = %e, "Failed to reload fingerprint DB"),
                }
            }
        });
    }
    if let Err(e) = fingerprints::backfill_device_types(db.pool()).await {
        warn!(error = %e, "Failed to backfill mapping device types");
    }

    // TLS paths.
    let tls_ca = env_or_default("TLS_CA_CERT", DEFAULT_TLS_CA);
    let tls_cert = env_or_default("TLS_SERVER_CERT", DEFAULT_TLS_CERT);
    let tls_key = env_or_default("TLS_SERVER_KEY", DEFAULT_TLS_KEY);
    let ad_tls_bind_str = env_or_default("AD_TLS_BIND", DEFAULT_AD_TLS_ADDR);
    let dhcp_tls_bind_str = env_or_default("DHCP_TLS_BIND", DEFAULT_DHCP_TLS_ADDR);
    let tls_files_exist = Path::new(&tls_ca).exists()
        && Path::new(&tls_cert).exists()
        && Path::new(&tls_key).exists();

    let tls_required = tls_files_exist
        || [
            "TLS_CA_CERT",
            "TLS_SERVER_CERT",
            "TLS_SERVER_KEY",
            "AD_TLS_BIND",
            "DHCP_TLS_BIND",
        ]
        .iter()
        .any(|key| std::env::var(key).is_ok_and(|value| !value.is_empty()));

    // Adapter stats (shared with admin API).
    let adapter_stats = Arc::new(RwLock::new(adapter_status::build_initial_adapter_stats(
        &radius_bind_str,
        &ad_syslog_bind_str,
        &dhcp_syslog_bind_str,
        &vpn_syslog_bind_str,
        &ad_tls_bind_str,
        &dhcp_tls_bind_str,
        tls_files_exist,
    )));
    adapter_status::start_adapter_status_updater(adapter_stats.clone());

    // Runtime env snapshot for E4.
    let runtime_env = Arc::new(RuntimeEnv {
        database_url: db_url.clone(),
        radius_bind: radius_bind_str.clone(),
        radius_secret_set: !radius_secret.is_empty(),
        ad_syslog_bind: ad_syslog_bind_str.clone(),
        dhcp_syslog_bind: dhcp_syslog_bind_str.clone(),
        ad_tls_bind: ad_tls_bind_str.clone(),
        dhcp_tls_bind: dhcp_tls_bind_str.clone(),
        tls_enabled: tls_files_exist,
        tls_ca_exists: Path::new(&tls_ca).exists(),
        tls_cert_exists: Path::new(&tls_cert).exists(),
        tls_key_exists: Path::new(&tls_key).exists(),
        oui_csv_path: oui_path.clone(),
        admin_http_bind: admin_bind_str.clone(),
    });

    // Admin HTTP API (:8080).
    let dev_mode = std::env::var("TRUEID_DEV_MODE")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !dev_mode && db.encryption_key_present().is_none() {
        error!(
            "Engine not ready: provide a valid CONFIG_ENCRYPTION_KEY or CONFIG_ENCRYPTION_KEY_FILE"
        );
    }
    let service_token = std::env::var("ENGINE_SERVICE_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    match service_token.as_deref() {
        Some(tok) if tok.len() >= 32 => {}
        Some(_) => {
            if !dev_mode {
                error!("FATAL: ENGINE_SERVICE_TOKEN must be at least 32 chars in production. See docs/DEPLOYMENT.md (secrets).");
                std::process::exit(1);
            }
            warn!("ENGINE_SERVICE_TOKEN shorter than 32 chars in dev mode — treat as insecure.");
        }
        None => {
            if !dev_mode {
                error!("FATAL: ENGINE_SERVICE_TOKEN must be set in production — the admin API would be unprotected. See docs/DEPLOYMENT.md (secrets).");
                std::process::exit(1);
            }
            if !admin_addr.ip().is_loopback() {
                error!("FATAL: ENGINE_SERVICE_TOKEN unset and ADMIN_HTTP_BIND ({admin_bind_str}) is not loopback — refusing to expose an unprotected admin API.");
                std::process::exit(1);
            }
            warn!("DEV MODE: ENGINE_SERVICE_TOKEN not set; admin API is loopback-only and accepts unauthenticated requests.");
        }
    }

    // Subnet cache loaded at startup and refreshed in background.
    let subnet_cache: Arc<RwLock<Vec<subnets::SubnetEntry>>> = Arc::new(RwLock::new(
        subnets::load_subnets(db.pool()).await.unwrap_or_default(),
    ));
    {
        let reload_db = db.clone();
        let reload_cache = subnet_cache.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                match subnets::load_subnets(reload_db.pool()).await {
                    Ok(loaded) => {
                        let mut cache = reload_cache.write().await;
                        *cache = loaded;
                    }
                    Err(e) => warn!(error = %e, "Failed to reload subnet cache"),
                }
            }
        });
    }

    // SSE can keep up with local commits even while a remote channel is slow.
    let mut workers = JoinSet::<Result<()>>::new();
    let mut health = Vec::new();
    for queue in [
        publication::Queue::Live,
        publication::Queue::Notifications,
        publication::Queue::Siem,
    ] {
        let worker = publication::Worker::new(db.clone(), live_tx.clone())?;
        health.push(workers.spawn(async move {
            worker.run(queue).await;
            Ok(())
        }));
    }
    let source_down_state = Arc::new(Mutex::new(HashMap::new()));

    let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
    let event_db = db.clone();
    let event_vendors = vendors.clone();
    let event_adapter_stats = adapter_stats.clone();
    let event_subnet_cache = subnet_cache.clone();
    let event_fingerprint_db = fingerprint_db.clone();
    let event_ctx = EventLoopCtx {
        db: event_db,
        vendors: event_vendors,
        adapter_stats: event_adapter_stats,
        subnet_cache: event_subnet_cache,
        fingerprint_db: event_fingerprint_db,
        geo_resolver: geo_resolver.clone(),
        subnet_discovery: subnet_discovery.clone(),
    };
    let intake = Arc::<Intake>::default();
    health.push(workers.spawn(run_event_loop(receiver, event_ctx, intake.clone())));
    let mut readiness = readiness::Readiness::new(tls_required, health, intake.clone());
    let sender = EventSender::engine(sender, intake.clone());
    let radius_sender = sender.clone();
    readiness.listen("RADIUS", move |bound| {
        let adapter =
            RadiusAdapter::new(radius_addr, radius_secret.as_bytes(), radius_sender.clone());
        async move { adapter.run_with_ready(bound).await }
    });
    let ad_sender = sender.clone();
    readiness.listen("AD Syslog", move |bound| {
        let adapter = AdLogsAdapter::new(ad_syslog_addr, ad_sender.clone());
        async move { adapter.run_with_ready(bound).await }
    });
    let dhcp_sender = sender.clone();
    readiness.listen("DHCP Syslog", move |bound| {
        let adapter = DhcpLogsAdapter::new(dhcp_syslog_addr, dhcp_sender.clone());
        async move { adapter.run_with_ready(bound).await }
    });
    let vpn_sender = sender.clone();
    readiness.listen("VPN Syslog", move |bound| {
        vpn_adapters::run_vpn_listener(vpn_syslog_addr, vpn_sender.clone(), bound)
    });
    start_janitor(db.clone());
    dns_resolver::start_dns_resolver(db.clone(), automatic_ptr);
    snmp_poller::start_snmp_poller(db.clone());
    firewall_push::start_firewall_push(db.clone());
    report_generator::start_report_generator(db.clone());
    report_scheduler::start_report_scheduler(db.clone());
    {
        let retention_interval_hours = db
            .get_config_i64("retention_interval_hours", 6)
            .await
            .max(1);
        let mut background_scheduler = scheduler::Scheduler::new();
        let retention_db = db.clone();
        background_scheduler.add(
            "retention",
            Duration::from_secs((retention_interval_hours as u64) * 3600),
            move || {
                let retention_db = retention_db.clone();
                Box::pin(async move {
                    let executor =
                        retention::RetentionExecutor::from_db(retention_db.as_ref()).await;
                    let Some(results) = executor.run_all().await else {
                        warn!("Retention already running");
                        return;
                    };
                    for r in results {
                        if r.status == "error" {
                            warn!(table=%r.table_name, "Retention operation failed");
                        }
                        if r.deleted > 0 {
                            info!(
                                table = %r.table_name,
                                deleted = r.deleted,
                                "Retention cleanup deleted rows"
                            );
                        }
                    }
                })
            },
        );
        let heartbeat_tx = live_tx.clone();
        background_scheduler.add("heartbeat", Duration::from_secs(30), move || {
            let heartbeat_tx = heartbeat_tx.clone();
            Box::pin(async move {
                let _ = heartbeat_tx.send(LiveEvent::Heartbeat {
                    timestamp: Utc::now(),
                });
            })
        });
        let source_down_db = db.clone();
        let source_down_adapter_stats = adapter_stats.clone();
        let source_down_state = source_down_state.clone();
        background_scheduler.add(
            "source_down",
            Duration::from_secs(SOURCE_DOWN_CHECK_INTERVAL_SECS),
            move || {
                let source_down_db = source_down_db.clone();
                let source_down_adapter_stats = source_down_adapter_stats.clone();
                let source_down_state = source_down_state.clone();
                Box::pin(async move {
                    let adapters = source_down_adapter_stats.read().await.clone();
                    let mut state = source_down_state.lock().await;
                    if let Err(error) = publication::check_sources(
                        &source_down_db,
                        &adapters,
                        &mut state,
                        Utc::now(),
                    )
                    .await
                    {
                        warn!(%error,"Source status transaction failed");
                    }
                })
            },
        );
        tokio::spawn(background_scheduler.run());
    }
    {
        let ldap_db = db.clone();
        tokio::spawn(async move {
            ldap_sync::run_ldap_sync(ldap_db).await;
        });
    }

    // Optional TLS listeners (only started if cert files exist).
    if tls_files_exist {
        match tls_listener::build_tls_acceptor(
            Path::new(&tls_ca),
            Path::new(&tls_cert),
            Path::new(&tls_key),
        ) {
            Ok(acceptor) => {
                let ad_tls_addr = parse_socket_addr(&ad_tls_bind_str, DEFAULT_AD_TLS_ADDR)?;
                let dhcp_tls_addr = parse_socket_addr(&dhcp_tls_bind_str, DEFAULT_DHCP_TLS_ADDR)?;

                use tls_listener::Feed;
                for (feed, addr) in [(Feed::Ad, ad_tls_addr), (Feed::Dhcp, dhcp_tls_addr)] {
                    let acceptor = acceptor.clone();
                    let handler = tls_listener::Handler {
                        feed,
                        db: db.clone(),
                        stats: adapter_stats.clone(),
                        sender: sender.clone(),
                    };
                    readiness.listen(feed.label(), move |bound| {
                        tls_listener::run_tls_listener(
                            addr,
                            acceptor.clone(),
                            handler.clone(),
                            bound,
                        )
                    });
                }

                info!(
                    "Starting TLS listeners (AD: {}, DHCP: {})",
                    ad_tls_addr, dhcp_tls_addr
                );
            }
            Err(err) => {
                warn!(error = %err, "Failed to build TLS acceptor — TLS listeners disabled");
            }
        }
    } else if tls_required {
        error!("Agent TLS configured but certificate files missing, engine not ready");
    } else {
        info!("Agent TLS not configured");
    }

    drop(sender);
    let producers = readiness.take_producers();
    let readiness = Arc::new(readiness);
    let admin_state = EngineAdminState {
        dev_mode,
        db: db.clone(),
        readiness: readiness.clone(),
        vendors: vendors.clone(),
        adapter_stats: adapter_stats.clone(),
        runtime_env,
        service_token,
        start_time,
        live_tx: live_tx.clone(),
    };
    let admin_router: Router = admin_api::admin_router(admin_state);
    info!(%admin_addr, "Starting admin HTTP API");
    let admin_listener = tokio::net::TcpListener::bind(admin_addr).await?;
    let stop = intake.clone();
    workers.spawn(async move {
        axum::serve(admin_listener, admin_router)
            .with_graceful_shutdown(async move { stop.stopped().await })
            .await?;
        Ok(())
    });
    info!("Engine running — send SIGTERM or press Ctrl+C to stop");
    let signal = signals.wait().await?;
    SHUTDOWN.store(true, Ordering::SeqCst);
    firewall_push::set_shutdown(true);
    shutdown::drain(signal, drain_timeout, &intake, producers, workers, &db).await
}

#[cfg(test)]
mod tests {
    use super::load_radius_secret;
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn test_load_radius_secret_rejects_missing_or_empty() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        let original = std::env::var("RADIUS_SECRET").ok();
        std::env::remove_var("RADIUS_SECRET");
        assert!(load_radius_secret().is_err());
        std::env::set_var("RADIUS_SECRET", "");
        assert!(load_radius_secret().is_err());
        if let Some(value) = original {
            std::env::set_var("RADIUS_SECRET", value);
        } else {
            std::env::remove_var("RADIUS_SECRET");
        }
    }

    #[test]
    fn test_load_radius_secret_rejects_default_secret() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        let original = std::env::var("RADIUS_SECRET").ok();
        std::env::set_var("RADIUS_SECRET", "secret");
        assert!(load_radius_secret().is_err());
        if let Some(value) = original {
            std::env::set_var("RADIUS_SECRET", value);
        } else {
            std::env::remove_var("RADIUS_SECRET");
        }
    }

    #[test]
    fn test_load_radius_secret_accepts_explicit_secret() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        let original = std::env::var("RADIUS_SECRET").ok();
        std::env::set_var("RADIUS_SECRET", "radius-shared-secret");
        let secret = load_radius_secret().expect("expected explicit secret to be accepted");
        assert_eq!(secret, "radius-shared-secret");
        if let Some(value) = original {
            std::env::set_var("RADIUS_SECRET", value);
        } else {
            std::env::remove_var("RADIUS_SECRET");
        }
    }

    // ── Phase 2: pipeline integration tests ──

    use chrono::Utc;
    use std::net::IpAddr;
    use trueid_common::db::init_db;
    use trueid_common::model::{IdentityEvent, SourceType};

    fn pipeline_event(
        ip: &str,
        user: &str,
        source: SourceType,
        mac: Option<&str>,
    ) -> IdentityEvent {
        IdentityEvent {
            source,
            ip: ip.parse::<IpAddr>().expect("ip parse failed"),
            user: user.to_string(),
            timestamp: Utc::now(),
            raw_data: format!("pipeline test for {ip}"),
            mac: mac.map(|m| m.to_string()),
            confidence_score: 90,
        }
    }

    #[tokio::test]
    async fn test_pipeline_event_creates_mapping_and_event_log() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let event = pipeline_event(
            "10.0.0.1",
            "alice",
            SourceType::Radius,
            Some("AA:BB:CC:DD:EE:01"),
        );
        db.upsert_mapping(event, Some("Cisco")).await.unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(mapping.source, SourceType::Radius);
        assert!(mapping.is_active);

        let event_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE ip = '10.0.0.1'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(event_count, 1);
    }

    #[tokio::test]
    async fn test_pipeline_conflict_then_alert_then_mapping() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        // Step 1: Seed initial mapping (simulates prior event)
        let initial = pipeline_event(
            "10.0.0.1",
            "alice",
            SourceType::AdLog,
            Some("AA:BB:CC:DD:EE:01"),
        );
        db.upsert_mapping(initial, None).await.unwrap();

        // Step 2: New event with different user → should trigger conflicts
        let event = pipeline_event(
            "10.0.0.1",
            "bob",
            SourceType::Radius,
            Some("AA:BB:CC:DD:EE:01"),
        );

        // Phase 2a: Detect conflicts (runs BEFORE upsert in real pipeline)
        let detected = crate::conflicts::detect_conflicts(db.pool(), &event)
            .await
            .unwrap();
        assert!(
            detected.iter().any(|c| c.conflict_type == "ip_user_change"),
            "user change alice→bob should produce ip_user_change conflict"
        );

        // Phase 2b: Evaluate alert rules (needs seeded rules)
        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('ip-conflict-rule', 1, 'ip_conflict', 'critical', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('user-change-rule', 1, 'user_change', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();

        let rules = crate::alerts::load_rules(db.pool()).await.unwrap();
        let firings = crate::alerts::evaluate_event(db.pool(), &event, &detected, &rules).await;

        let firing_types: Vec<&str> = firings.iter().map(|f| f.rule_type.as_str()).collect();
        assert!(
            firing_types.contains(&"ip_conflict"),
            "ip_conflict rule should fire on ip_user_change"
        );
        assert!(
            firing_types.contains(&"user_change"),
            "user_change rule should fire when user differs"
        );

        // Phase 2c: Upsert mapping (runs AFTER conflict+alert in real pipeline)
        db.upsert_mapping(event, None).await.unwrap();

        let mapping = db.get_mapping("10.0.0.1").await.unwrap().unwrap();
        assert_eq!(
            mapping.source,
            SourceType::Radius,
            "Radius (3) should replace AdLog (2)"
        );
        let user: String = sqlx::query_scalar("SELECT user FROM mappings WHERE ip = '10.0.0.1'")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(user, "bob");
    }

    #[tokio::test]
    async fn test_pipeline_mac_roaming_across_ips() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        // MAC starts on IP1
        let e1 = pipeline_event(
            "10.0.0.1",
            "alice",
            SourceType::Radius,
            Some("AA:BB:CC:DD:EE:01"),
        );
        db.upsert_mapping(e1, None).await.unwrap();

        // Same MAC on IP2 → duplicate_mac + mac_ip_conflict
        let e2 = pipeline_event(
            "10.0.0.2",
            "bob",
            SourceType::AdLog,
            Some("AA:BB:CC:DD:EE:01"),
        );
        let conflicts = crate::conflicts::detect_conflicts(db.pool(), &e2)
            .await
            .unwrap();

        assert!(
            conflicts.iter().any(|c| c.conflict_type == "duplicate_mac"),
            "same MAC on different IP should trigger duplicate_mac"
        );
        assert!(
            conflicts
                .iter()
                .any(|c| c.conflict_type == "mac_ip_conflict"),
            "MAC roaming should trigger mac_ip_conflict"
        );

        // Alert engine should fire ip_conflict for duplicate_mac
        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('dup-mac-alert', 1, 'ip_conflict', 'critical', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();

        let rules = crate::alerts::load_rules(db.pool()).await.unwrap();
        let firings = crate::alerts::evaluate_event(db.pool(), &e2, &conflicts, &rules).await;
        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "ip_conflict");
        assert_eq!(firings[0].severity, "critical");

        // Upsert creates second mapping
        db.upsert_mapping(e2, None).await.unwrap();
        assert!(db.get_mapping("10.0.0.2").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_pipeline_new_mac_alert_on_first_event() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('new-mac-alert', 1, 'new_mac', 'info', 1, 60)",
        )
        .execute(db.pool())
        .await
        .unwrap();

        let event = pipeline_event(
            "10.0.0.1",
            "alice",
            SourceType::Radius,
            Some("FF:EE:DD:CC:BB:AA"),
        );
        let conflicts = crate::conflicts::detect_conflicts(db.pool(), &event)
            .await
            .unwrap();
        assert!(conflicts.is_empty(), "no prior data = no conflicts");

        let rules = crate::alerts::load_rules(db.pool()).await.unwrap();
        let firings = crate::alerts::evaluate_event(db.pool(), &event, &conflicts, &rules).await;
        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "new_mac");

        db.upsert_mapping(event, None).await.unwrap();

        // Second event with same MAC should NOT trigger new_mac
        let event2 = pipeline_event(
            "10.0.0.2",
            "bob",
            SourceType::AdLog,
            Some("FF:EE:DD:CC:BB:AA"),
        );
        let firings2 = crate::alerts::evaluate_event(db.pool(), &event2, &[], &rules).await;
        assert!(
            firings2.is_empty(),
            "MAC already active should not trigger new_mac"
        );
    }

    #[tokio::test]
    async fn test_pipeline_new_subnet_alert() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        sqlx::query(
            "INSERT INTO alert_rules (name, enabled, rule_type, severity, action_log, cooldown_seconds)
             VALUES ('new-subnet-alert', 1, 'new_subnet', 'warning', 1, 300)",
        )
        .execute(db.pool())
        .await
        .unwrap();

        // First event in 172.16.1.0/24 subnet → new_subnet fires
        let event = pipeline_event("172.16.1.50", "alice", SourceType::Radius, None);
        let rules = crate::alerts::load_rules(db.pool()).await.unwrap();
        let firings = crate::alerts::evaluate_event(db.pool(), &event, &[], &rules).await;
        assert_eq!(firings.len(), 1);
        assert_eq!(firings[0].rule_type, "new_subnet");

        db.upsert_mapping(event, None).await.unwrap();

        // Second event in same /24 → new_subnet should NOT fire
        let event2 = pipeline_event("172.16.1.100", "bob", SourceType::AdLog, None);
        let firings2 = crate::alerts::evaluate_event(db.pool(), &event2, &[], &rules).await;
        assert!(
            firings2.is_empty(),
            "subnet already has mappings, new_subnet should not fire"
        );
    }

    #[tokio::test]
    async fn test_pipeline_lower_priority_does_not_overwrite_after_conflict() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");

        // Radius event first (priority 3)
        let e1 = pipeline_event(
            "10.0.0.1",
            "alice",
            SourceType::Radius,
            Some("AA:BB:CC:DD:EE:01"),
        );
        db.upsert_mapping(e1, None).await.unwrap();

        // DHCP event for same IP, different user (priority 1)
        let e2 = pipeline_event("10.0.0.1", "dhcp-host", SourceType::DhcpLease, None);

        // Conflict detection sees user mismatch
        let conflicts = crate::conflicts::detect_conflicts(db.pool(), &e2)
            .await
            .unwrap();
        assert!(
            conflicts
                .iter()
                .any(|c| c.conflict_type == "ip_user_change"),
            "DHCP→Radius user mismatch should detect conflict"
        );

        // But upsert should NOT replace the higher-priority mapping
        db.upsert_mapping(e2, None).await.unwrap();
        let user: String = sqlx::query_scalar("SELECT user FROM mappings WHERE ip = '10.0.0.1'")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(
            user, "alice",
            "lower-priority DHCP should not overwrite Radius user"
        );
    }
}

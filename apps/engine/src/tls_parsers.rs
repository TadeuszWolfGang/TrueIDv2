//! TLS syslog parsing helpers and heartbeat handling.

use anyhow::Result;
use chrono::Utc;
use tracing::warn;
use trueid_common::db::Db;
use trueid_common::model::{IdentityEvent, SourceType};

/// Extracts a `key=value` token from agent payload.
///
/// Parameters: `msg` - full syslog message, `key` - token key name.
/// Returns: extracted value when key exists.
pub(crate) fn extract_field_value(msg: &str, key: &str) -> Option<String> {
    let payload = msg.split("TrueID-Agent: ").nth(1).unwrap_or(msg);
    payload
        .split_whitespace()
        .find(|s| s.starts_with(&format!("{key}=")))
        .and_then(|s| s.split_once('='))
        .map(|(_, v)| v.to_string())
}

/// Only the versioned Windows envelope carries source time and reliable evidence.
/// Retain old key=value records in history without granting a session.
pub(crate) fn parse_network_event(
    msg: &str,
    feed: crate::tls_listener::Feed,
) -> Result<Option<trueid_common::intake::NetworkEvent>> {
    use trueid_common::{
        intake::NetworkEvent,
        windows::{normalize_mac, Kind, Observation, PREFIX},
    };
    let kind = match feed {
        crate::tls_listener::Feed::Ad => Kind::Ad,
        crate::tls_listener::Feed::Dhcp => Kind::Dhcp,
    };
    let evidence = if msg.starts_with(PREFIX) {
        let Some(w) = Observation::decode(msg) else {
            return Ok(None);
        };
        if w.kind != kind {
            return Ok(None);
        }
        w
    } else {
        let first = msg
            .split_once("TrueID-Agent: ")
            .and_then(|(_, s)| s.split_whitespace().next());
        let field = |key| extract_field_value(msg, key);
        match (first, kind) {
            (Some("AD_LOGON"), Kind::Ad) | (Some("DHCP_LEASE"), Kind::Dhcp) => Observation {
                kind,
                raw_user: None,
                dhcp_audit: false,
                agent: String::new(),
                source_time: None,
                record_id: None,
                ip: field("ip").unwrap_or_default(),
                user: field(if kind == Kind::Dhcp {
                    "hostname"
                } else {
                    "user"
                })
                .unwrap_or_default(),
                mac: field("mac"),
                port: field("port"),
                lease_seconds: field("lease").and_then(|v| v.parse().ok()),
                event_id: field("event_id").and_then(|v| v.parse().ok()),
                status: field("status"),
            },
            (Some("VPN_SESSION"), _) => {
                return Ok(parse_tls_syslog_vpn(msg)?.map(|event| NetworkEvent {
                    event,
                    windows: None,
                    receipt: None,
                }))
            }
            _ => return Ok(None),
        }
    };
    let Ok(ip) = evidence.ip.parse() else {
        return Ok(None);
    };
    let (source, confidence_score) = match kind {
        Kind::Ad => (SourceType::AdLog, 90),
        Kind::Dhcp => (SourceType::DhcpLease, 60),
    };
    let event = IdentityEvent {
        source,
        ip,
        user: evidence.user.clone(),
        timestamp: evidence.source_time.unwrap_or_else(Utc::now),
        raw_data: msg.to_string(),
        mac: evidence.mac.as_deref().and_then(normalize_mac),
        confidence_score,
    };
    Ok(Some(NetworkEvent {
        event,
        windows: Some(Box::new(evidence)),
        receipt: None,
    }))
}

/// Parses a TLS-transported VPN session message.
///
/// Format: `TrueID-Agent: VPN_SESSION ip=X user=X vpn_type=anyconnect|globalprotect|fortinet`.
///
/// Parameters: `msg` - raw syslog payload.
/// Returns: optional VPN identity event.
pub(crate) fn parse_tls_syslog_vpn(msg: &str) -> Result<Option<IdentityEvent>> {
    let payload = msg.split("TrueID-Agent: ").nth(1).unwrap_or("");
    if !payload.starts_with("VPN_SESSION") {
        return Ok(None);
    }

    let ip_str = extract_field_value(payload, "ip").unwrap_or_default();
    let user = extract_field_value(payload, "user").unwrap_or_default();
    let vpn_type = extract_field_value(payload, "vpn_type").unwrap_or_default();
    let ip: std::net::IpAddr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => return Ok(None),
    };
    if user.trim().is_empty() {
        return Ok(None);
    }

    let source = match vpn_type.as_str() {
        "anyconnect" => SourceType::VpnAnyConnect,
        "globalprotect" => SourceType::VpnGlobalProtect,
        "fortinet" => SourceType::VpnFortinet,
        _ => return Ok(None),
    };

    Ok(Some(IdentityEvent {
        source,
        ip,
        user,
        timestamp: Utc::now(),
        raw_data: msg.to_string(),
        mac: None,
        confidence_score: 80,
    }))
}

/// Parses and persists agent heartbeat from TLS payload.
///
/// Parameters: `msg` - raw syslog payload, `db` - database handle.
/// Returns: `true` when the payload was a valid heartbeat.
pub(crate) async fn handle_heartbeat(msg: &str, db: &Db) -> bool {
    let payload = match msg.split("TrueID-Agent: ").nth(1) {
        Some(p) if p.starts_with("HEARTBEAT") => p,
        _ => return false,
    };
    let get = |key: &str| -> Option<String> {
        payload
            .split_whitespace()
            .find(|s| s.starts_with(&format!("{key}=")))
            .and_then(|s| s.split_once('='))
            .map(|(_, v)| v.to_string())
    };
    let hostname = match get("hostname") {
        Some(h) if !h.is_empty() => h,
        _ => return false,
    };
    let uptime = get("uptime").and_then(|v| v.parse().ok()).unwrap_or(0);
    let sent = get("events_sent").and_then(|v| v.parse().ok()).unwrap_or(0);
    let dropped = get("events_dropped")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    if let Err(err) = db
        .upsert_agent(&hostname, uptime, sent, dropped, "tls")
        .await
    {
        warn!(error = %err, hostname = %hostname, "Failed to upsert agent heartbeat");
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueid_common::db::init_db;

    #[tokio::test]
    async fn test_handle_heartbeat_persists_agent_and_returns_true() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let msg = "<14>1 2026-04-06T12:00:00Z dc01 TrueID-Agent - - - TrueID-Agent: HEARTBEAT hostname=DC01 uptime=60 events_sent=12 events_dropped=1";

        let handled = handle_heartbeat(msg, &db).await;

        assert!(handled);
        let rows = db.get_agents().await.expect("list agents failed");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].hostname, "DC01");
        assert_eq!(rows[0].events_sent, 12);
        assert_eq!(rows[0].events_dropped, 1);
    }

    #[tokio::test]
    async fn test_handle_heartbeat_rejects_non_heartbeat_payload() {
        let db = init_db("sqlite::memory:").await.expect("init db failed");
        let msg = "<14>1 2026-04-06T12:00:00Z dc01 TrueID-Agent - - - TrueID-Agent: AD_LOGON user=alice ip=10.0.0.5";

        let handled = handle_heartbeat(msg, &db).await;

        assert!(!handled);
        let rows = db.get_agents().await.expect("list agents failed");
        assert!(rows.is_empty());
    }
}

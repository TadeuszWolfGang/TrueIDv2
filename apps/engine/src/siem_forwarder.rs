//! SIEM event forwarding in CEF/LEEF/JSON over UDP/TCP.

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{Row, SqliteConnection};
use std::collections::HashMap;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use trueid_common::db_auth::sha256_hex;

/// Event to forward to SIEM.
#[derive(Clone, Debug)]
pub enum SiemEvent {
    Mapping {
        ip: String,
        user: String,
        mac: Option<String>,
        source: String,
        vendor: Option<String>,
        device_type: Option<String>,
        confidence: u8,
        timestamp: DateTime<Utc>,
    },
    Conflict {
        ip: Option<String>,
        user_old: Option<String>,
        user_new: Option<String>,
        conflict_type: String,
        severity: String,
        timestamp: DateTime<Utc>,
    },
    Alert {
        rule_name: String,
        severity: String,
        ip: Option<String>,
        user: Option<String>,
        message: String,
        timestamp: DateTime<Utc>,
    },
}

/// In-memory SIEM target config.
#[derive(Clone, Debug)]
pub struct SiemTarget {
    pub id: i64,
    format: SiemFormat,
    transport: SiemTransport,
    host: String,
    port: u16,
    forward_mappings: bool,
    forward_conflicts: bool,
    forward_alerts: bool,
}

/// SIEM payload format selector.
#[derive(Clone, Debug)]
pub enum SiemFormat {
    Cef,
    Leef,
    Json,
}

/// SIEM transport selector.
#[derive(Clone, Debug)]
enum SiemTransport {
    Udp,
    Tcp,
}

/// Parses SIEM output format from DB value.
///
/// Parameters: `raw` - raw DB format value.
/// Returns: parsed `SiemFormat`.
fn parse_format(raw: &str) -> Result<SiemFormat> {
    match raw {
        "cef" => Ok(SiemFormat::Cef),
        "leef" => Ok(SiemFormat::Leef),
        "json" => Ok(SiemFormat::Json),
        _ => Err(anyhow!("unsupported SIEM format")),
    }
}

/// Parses SIEM transport from DB value.
///
/// Parameters: `raw` - raw DB transport value.
/// Returns: parsed `SiemTransport`.
fn parse_transport(raw: &str) -> Result<SiemTransport> {
    match raw {
        "udp" => Ok(SiemTransport::Udp),
        "tcp" => Ok(SiemTransport::Tcp),
        _ => Err(anyhow!("unsupported SIEM transport")),
    }
}

/// Escapes CEF extension values.
///
/// Parameters: `raw` - original value.
/// Returns: CEF-safe string.
fn escape_cef_extension_value(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
        .replace('\n', "\\n")
}

/// Escapes LEEF values.
///
/// Parameters: `raw` - original value.
/// Returns: LEEF-safe string.
fn escape_leef_value(raw: &str) -> String {
    raw.replace('\t', "\\t").replace('\n', " ")
}

/// Returns event type label.
///
/// Parameters: `event` - SIEM event.
/// Returns: event type string.
fn event_type(event: &SiemEvent) -> &'static str {
    match event {
        SiemEvent::Mapping { .. } => "identity-mapping",
        SiemEvent::Conflict { .. } => "identity-conflict",
        SiemEvent::Alert { .. } => "alert-fired",
    }
}

/// Returns event timestamp.
///
/// Parameters: `event` - SIEM event.
/// Returns: event timestamp.
fn event_ts(event: &SiemEvent) -> DateTime<Utc> {
    match event {
        SiemEvent::Mapping { timestamp, .. } => *timestamp,
        SiemEvent::Conflict { timestamp, .. } => *timestamp,
        SiemEvent::Alert { timestamp, .. } => *timestamp,
    }
}

/// Formats a SIEM event according to selected output format.
///
/// Parameters: `event` - event payload, `format` - destination format.
/// Returns: formatted syslog message.
pub fn format_event(event: &SiemEvent, format: &SiemFormat, delivery_id: &str) -> String {
    match format {
        SiemFormat::Cef => format!("{} externalId={delivery_id}", format_cef(event)),
        SiemFormat::Leef => format!("{}\tdelivery_id={delivery_id}", format_leef(event)),
        SiemFormat::Json => format_json_syslog(event, delivery_id),
    }
}

/// Formats SIEM event as CEF.
///
/// Parameters: `event` - event payload.
/// Returns: CEF string.
fn format_cef(event: &SiemEvent) -> String {
    match event {
        SiemEvent::Mapping {
            ip,
            user,
            mac,
            source,
            vendor,
            device_type,
            timestamp,
            ..
        } => {
            let rt = timestamp.timestamp_millis();
            format!(
                "CEF:0|TrueID|Engine|1.0|identity-mapping|Identity Mapping|3|src={} suser={} smac={} cs1={} cs1Label=IdentitySource cs2={} cs2Label=DeviceVendor cs3={} cs3Label=DeviceType rt={}",
                escape_cef_extension_value(ip),
                escape_cef_extension_value(user),
                escape_cef_extension_value(mac.as_deref().unwrap_or("")),
                escape_cef_extension_value(source),
                escape_cef_extension_value(vendor.as_deref().unwrap_or("")),
                escape_cef_extension_value(device_type.as_deref().unwrap_or("")),
                rt
            )
        }
        SiemEvent::Conflict {
            ip,
            user_old,
            user_new,
            conflict_type,
            severity,
            timestamp,
        } => {
            let rt = timestamp.timestamp_millis();
            format!(
                "CEF:0|TrueID|Engine|1.0|identity-conflict|Identity Conflict|7|src={} suser={} cs1={} cs1Label=OldUser cs2={} cs2Label=ConflictType cs3={} cs3Label=Severity rt={}",
                escape_cef_extension_value(ip.as_deref().unwrap_or("")),
                escape_cef_extension_value(user_new.as_deref().unwrap_or("")),
                escape_cef_extension_value(user_old.as_deref().unwrap_or("")),
                escape_cef_extension_value(conflict_type),
                escape_cef_extension_value(severity),
                rt
            )
        }
        SiemEvent::Alert {
            rule_name,
            severity,
            ip,
            user,
            message,
            timestamp,
        } => {
            let rt = timestamp.timestamp_millis();
            format!(
                "CEF:0|TrueID|Engine|1.0|alert-fired|Alert Fired|8|src={} suser={} cs1={} cs1Label=RuleName cs2={} cs2Label=Severity cs3={} cs3Label=Message rt={}",
                escape_cef_extension_value(ip.as_deref().unwrap_or("")),
                escape_cef_extension_value(user.as_deref().unwrap_or("")),
                escape_cef_extension_value(rule_name),
                escape_cef_extension_value(severity),
                escape_cef_extension_value(message),
                rt
            )
        }
    }
}

/// Formats SIEM event as LEEF.
///
/// Parameters: `event` - event payload.
/// Returns: LEEF string.
fn format_leef(event: &SiemEvent) -> String {
    match event {
        SiemEvent::Mapping {
            ip,
            user,
            mac,
            source,
            vendor,
            device_type,
            ..
        } => format!(
            "LEEF:2.0|TrueID|Engine|1.0|identity-mapping|src={}\tusrName={}\tmacAddress={}\tidentitySource={}\tdevVendor={}\tdeviceType={}",
            escape_leef_value(ip),
            escape_leef_value(user),
            escape_leef_value(mac.as_deref().unwrap_or("")),
            escape_leef_value(source),
            escape_leef_value(vendor.as_deref().unwrap_or("")),
            escape_leef_value(device_type.as_deref().unwrap_or("")),
        ),
        SiemEvent::Conflict {
            ip,
            user_old,
            user_new,
            conflict_type,
            severity,
            ..
        } => format!(
            "LEEF:2.0|TrueID|Engine|1.0|identity-conflict|src={}\toldUser={}\tnewUser={}\tconflictType={}\tseverity={}",
            escape_leef_value(ip.as_deref().unwrap_or("")),
            escape_leef_value(user_old.as_deref().unwrap_or("")),
            escape_leef_value(user_new.as_deref().unwrap_or("")),
            escape_leef_value(conflict_type),
            escape_leef_value(severity),
        ),
        SiemEvent::Alert {
            rule_name,
            severity,
            ip,
            user,
            message,
            ..
        } => format!(
            "LEEF:2.0|TrueID|Engine|1.0|alert-fired|src={}\tusrName={}\truleName={}\tseverity={}\tmessage={}",
            escape_leef_value(ip.as_deref().unwrap_or("")),
            escape_leef_value(user.as_deref().unwrap_or("")),
            escape_leef_value(rule_name),
            escape_leef_value(severity),
            escape_leef_value(message),
        ),
    }
}

/// Formats SIEM event as RFC5424 syslog with JSON payload.
///
/// Parameters: `event` - event payload.
/// Returns: RFC5424 + JSON string.
fn format_json_syslog(event: &SiemEvent, delivery_id: &str) -> String {
    let timestamp = event_ts(event);
    let payload = match event {
        SiemEvent::Mapping {
            ip,
            user,
            mac,
            source,
            vendor,
            device_type,
            confidence,
            timestamp,
        } => json!({
            "event_type": event_type(event),
            "delivery_id":delivery_id,
            "ip": ip,
            "user": user,
            "mac": mac,
            "source": source,
            "vendor": vendor,
            "device_type": device_type,
            "confidence": confidence,
            "timestamp": timestamp.to_rfc3339(),
        }),
        SiemEvent::Conflict {
            ip,
            user_old,
            user_new,
            conflict_type,
            severity,
            timestamp,
        } => json!({
            "event_type": event_type(event),
            "delivery_id":delivery_id,
            "ip": ip,
            "user_old": user_old,
            "user_new": user_new,
            "conflict_type": conflict_type,
            "severity": severity,
            "timestamp": timestamp.to_rfc3339(),
        }),
        SiemEvent::Alert {
            rule_name,
            severity,
            ip,
            user,
            message,
            timestamp,
        } => json!({
            "event_type": event_type(event),
            "delivery_id":delivery_id,
            "rule_name": rule_name,
            "severity": severity,
            "ip": ip,
            "user": user,
            "message": message,
            "timestamp": timestamp.to_rfc3339(),
        }),
    };
    format!(
        "<14>1 {} trueid-engine - - - {}",
        timestamp.to_rfc3339(),
        payload
    )
}

pub async fn targets(conn: &mut SqliteConnection, id: Option<i64>) -> Result<Vec<SiemTarget>> {
    let rows = sqlx::query(
        "SELECT id,format,transport,host,port,forward_mappings,forward_conflicts,forward_alerts
        FROM siem_targets WHERE enabled=1 AND (?1 IS NULL OR id=?1) ORDER BY id",
    )
    .bind(id)
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(SiemTarget {
                id: row.try_get("id")?,
                format: parse_format(row.try_get("format")?)?,
                transport: parse_transport(row.try_get("transport")?)?,
                host: row.try_get("host")?,
                port: u16::try_from(row.try_get::<i64, _>("port")?)?,
                forward_mappings: row.try_get("forward_mappings")?,
                forward_conflicts: row.try_get("forward_conflicts")?,
                forward_alerts: row.try_get("forward_alerts")?,
            })
        })
        .collect()
}

impl SiemTarget {
    pub fn route_hash(&self) -> String {
        sha256_hex(&format!(
            "{:?}/{:?}/{}/{}",
            self.format, self.transport, self.port, self.host
        ))
    }
}

#[derive(Default)]
pub struct Forwarder {
    streams: tokio::sync::Mutex<HashMap<i64, (String, TcpStream)>>,
    udp: tokio::sync::OnceCell<UdpSocket>,
}

impl Forwarder {
    /// Remove the cached stream before writing so a cancelled partial write
    /// cannot contaminate the next syslog frame.
    pub async fn send(
        &self,
        target: &SiemTarget,
        event: &SiemEvent,
        delivery_id: &str,
    ) -> Result<()> {
        let message = format_event(event, &target.format, delivery_id);
        let addr = (target.host.as_str(), target.port);
        match target.transport {
            SiemTransport::Udp => {
                let socket = self
                    .udp
                    .get_or_try_init(|| UdpSocket::bind("0.0.0.0:0"))
                    .await
                    .context("bind UDP")?;
                socket
                    .send_to(message.as_bytes(), addr)
                    .await
                    .context("send SIEM")?;
            }
            SiemTransport::Tcp => {
                let route = target.route_hash();
                let cached = self.streams.lock().await.remove(&target.id);
                let mut stream = match cached {
                    Some((previous, stream)) if previous == route => stream,
                    _ => TcpStream::connect(addr).await.context("connect SIEM")?,
                };
                stream
                    .write_all(format!("{message}\n").as_bytes())
                    .await
                    .context("send SIEM")?;
                let mut cache = self.streams.lock().await;
                if cache.len() >= 128 {
                    if let Some(id) = cache.keys().next().copied() {
                        cache.remove(&id);
                    }
                }
                cache.insert(target.id, (route, stream));
            }
        }
        Ok(())
    }
}

/// Checks whether event should be sent to target based on per-type flags.
///
/// Parameters: `event` - event to evaluate, `target` - forwarding target.
/// Returns: true when forwarding is enabled.
pub fn should_forward(event: &SiemEvent, target: &SiemTarget) -> bool {
    match event {
        SiemEvent::Mapping { .. } => target.forward_mappings,
        SiemEvent::Conflict { .. } => target.forward_conflicts,
        SiemEvent::Alert { .. } => target.forward_alerts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_cef_mapping() {
        let event = SiemEvent::Mapping {
            ip: "10.1.2.3".into(),
            user: "jkowalski".into(),
            mac: Some("AA:BB:CC:DD:EE:FF".into()),
            source: "RADIUS".into(),
            vendor: Some("Cisco".into()),
            device_type: None,
            confidence: 95,
            timestamp: Utc::now(),
        };
        let output = format_event(&event, &SiemFormat::Cef, "delivery-13");
        assert!(output.contains("delivery-13"));
        assert!(output.starts_with("CEF:0|TrueID|Engine|1.0|identity-mapping|"));
        assert!(output.contains("src=10.1.2.3"));
        assert!(output.contains("suser=jkowalski"));
        assert!(output.contains("smac=AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn test_format_leef_conflict() {
        let event = SiemEvent::Conflict {
            ip: Some("10.1.2.3".into()),
            user_old: Some("olduser".into()),
            user_new: Some("newuser".into()),
            conflict_type: "ip_conflict".into(),
            severity: "high".into(),
            timestamp: Utc::now(),
        };
        let output = format_event(&event, &SiemFormat::Leef, "delivery-13");
        assert!(output.contains("delivery-13"));
        assert!(output.starts_with("LEEF:2.0|TrueID|Engine|1.0|identity-conflict|"));
        assert!(output.contains("src=10.1.2.3"));
    }

    #[test]
    fn test_format_json_alert() {
        let event = SiemEvent::Alert {
            rule_name: "new_subnet".into(),
            severity: "high".into(),
            ip: Some("10.99.0.1".into()),
            user: Some("admin".into()),
            message: "New subnet detected".into(),
            timestamp: Utc::now(),
        };
        let output = format_event(&event, &SiemFormat::Json, "delivery-13");
        assert!(output.contains("delivery-13"));
        assert!(output.contains("\"event_type\":\"alert-fired\""));
        assert!(output.contains("\"rule_name\":\"new_subnet\""));
    }

    #[test]
    fn test_cef_escaping() {
        let val = escape_cef_extension_value("test=value\\with|pipe");
        assert_eq!(val, "test\\=value\\\\with\\|pipe");
    }

    #[test]
    fn test_should_forward_filtering() {
        let target = SiemTarget {
            id: 1,
            format: SiemFormat::Cef,
            transport: SiemTransport::Udp,
            host: "localhost".into(),
            port: 514,
            forward_mappings: true,
            forward_conflicts: false,
            forward_alerts: true,
        };
        let mapping = SiemEvent::Mapping {
            ip: "1.2.3.4".into(),
            user: "x".into(),
            mac: None,
            source: "R".into(),
            vendor: None,
            device_type: None,
            confidence: 90,
            timestamp: Utc::now(),
        };
        let conflict = SiemEvent::Conflict {
            ip: None,
            user_old: None,
            user_new: None,
            conflict_type: "x".into(),
            severity: "low".into(),
            timestamp: Utc::now(),
        };
        assert!(should_forward(&mapping, &target));
        assert!(!should_forward(&conflict, &target));
    }
}

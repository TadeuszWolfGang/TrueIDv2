//! Syslog message formatting with RFC 5425 octet-counting framing.

use crate::collector::{ad_events::AdEvent, dhcp_events::DhcpEvent};
use chrono::Utc;
use trueid_agent_wire::{Kind, Observation};

pub fn ad_observation(agent: &str, ev: AdEvent) -> Observation {
    Observation {
        kind: Kind::Ad,
        agent: agent.into(),
        event_id: Some(ev.event_id),
        record_id: ev.record_id,
        source_time: ev.source_time,
        status: (!ev.status.is_empty()).then_some(ev.status),
        ip: ev.ip,
        user: ev.user,
        raw_user: ev.raw_user,
        dhcp_audit: false,
        mac: None,
        port: Some(ev.port),
        lease_seconds: None,
    }
}

pub fn dhcp_observation(agent: &str, ev: DhcpEvent) -> Observation {
    Observation {
        kind: Kind::Dhcp,
        agent: agent.into(),
        event_id: Some(ev.event_id),
        record_id: ev.record_id,
        source_time: ev.source_time,
        status: ev.status,
        ip: ev.ip,
        user: ev.hostname,
        raw_user: None,
        dhcp_audit: false,
        mac: Some(ev.mac),
        port: None,
        lease_seconds: Some(ev.lease_duration),
    }
}

pub fn dhcp_audit_observation(agent: &str, ev: DhcpEvent) -> Observation {
    Observation {
        dhcp_audit: true,
        ..dhcp_observation(agent, ev)
    }
}

pub fn windows_frame(event: Observation) -> anyhow::Result<super::buffer::PendingDelivery> {
    // Local Windows logons can have an empty IP or "-". The engine requires
    // an address, so such a record must never block the ACK queue forever.
    anyhow::ensure!(
        event.ip.parse::<std::net::IpAddr>().is_ok(),
        "Windows observation has no valid network address"
    );
    // Generate once per observation. Retries reuse both the ID and the
    // original bytes, even after reconnecting with a new TLS session.
    let id = format!("{:032x}", rand::random::<u128>());
    let payload = format!(
        "{}{id} {}",
        trueid_agent_wire::DELIVERY_PREFIX,
        event.encode()?
    );
    anyhow::ensure!(payload.len() <= 65_536, "Windows event exceeds frame limit");
    Ok(super::buffer::PendingDelivery {
        bytes: frame_octet_counting(&payload),
        id,
    })
}

/// Syslog facility/severity for the `<PRI>` header.
/// Default: user.notice = (1 * 8) + 5 = 13.
const DEFAULT_PRI: u8 = 13;

/// Formats an AD logon event as a syslog message payload.
///
/// Parameters: `hostname` - originating host, `user` - identity,
/// `ip` - client IP, `port` - source port, `event_id` - Windows Event ID,
/// `status` - logon status code.
/// Returns: formatted syslog payload string.
pub fn format_ad_event(
    hostname: &str,
    user: &str,
    ip: &str,
    port: &str,
    event_id: u32,
    status: &str,
) -> String {
    let ts = Utc::now().format("%b %e %H:%M:%S");
    format!(
        "<{}>{} {} TrueID-Agent: AD_LOGON user={} ip={} port={} event_id={} status={}",
        DEFAULT_PRI, ts, hostname, user, ip, port, event_id, status
    )
}

/// Formats a DHCP lease event as a syslog message payload.
///
/// Parameters: `hostname` - originating host, `ip` - leased IP,
/// `mac` - client MAC, `client_hostname` - client name,
/// `lease_duration` - duration in seconds.
/// Returns: formatted syslog payload string.
pub fn format_dhcp_event(
    hostname: &str,
    ip: &str,
    mac: &str,
    client_hostname: &str,
    lease_duration: u32,
) -> String {
    let ts = Utc::now().format("%b %e %H:%M:%S");
    format!(
        "<{}>{} {} TrueID-Agent: DHCP_LEASE ip={} mac={} hostname={} lease={}",
        DEFAULT_PRI, ts, hostname, ip, mac, client_hostname, lease_duration
    )
}

/// Formats a heartbeat syslog message.
///
/// Parameters: `hostname` - agent host, `uptime_secs` - seconds since start,
/// `events_sent` - total events sent, `events_dropped` - total events lost.
/// Returns: formatted syslog payload string.
pub fn format_heartbeat(
    hostname: &str,
    uptime_secs: u64,
    events_sent: u64,
    events_dropped: u64,
) -> String {
    let ts = Utc::now().format("%b %e %H:%M:%S");
    format!(
        "<{}>{} {} TrueID-Agent: HEARTBEAT hostname={} uptime={} events_sent={} events_dropped={} transport=tls",
        DEFAULT_PRI, ts, hostname, hostname, uptime_secs, events_sent, events_dropped
    )
}

/// Wraps a syslog payload with RFC 5425 octet-counting framing.
///
/// Parameters: `payload` - syslog message string.
/// Returns: framed bytes ready for TCP+TLS send.
pub fn frame_octet_counting(payload: &str) -> Vec<u8> {
    let len = payload.len();
    format!("{} {}\n", len, payload).into_bytes()
}

/// Parses an octet-counting framed syslog message from a byte buffer.
///
/// Parameters: `buf` - input byte slice.
/// Returns: `Some((message, consumed_bytes))` or `None` if incomplete.
pub fn parse_octet_frame(buf: &[u8]) -> Option<(String, usize)> {
    let space_pos = buf.iter().position(|&b| b == b' ')?;
    let len_str = std::str::from_utf8(&buf[..space_pos]).ok()?;
    let msg_len: usize = len_str.parse().ok()?;
    let total = (space_pos + 1).checked_add(msg_len)?;
    if buf.len() < total {
        return None;
    }
    let msg = std::str::from_utf8(&buf[space_pos + 1..space_pos + 1 + msg_len])
        .ok()?
        .to_string();
    // Skip trailing newline if present.
    let consumed = if buf.len() > total && buf[total] == b'\n' {
        total + 1
    } else {
        total
    };
    Some((msg, consumed))
}

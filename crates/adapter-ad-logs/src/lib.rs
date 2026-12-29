//! Active Directory log adapter over syslog (UDP/TCP).

use anyhow::{anyhow, Result};
use chrono::Utc;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tracing::warn;
use trueid_common::intake::EventSender;
use trueid_common::model::{IdentityEvent, SourceType};

const MAX_PACKET_SIZE: usize = 8192;
/// Hard cap on a single TCP syslog line — `lines()` would otherwise buffer
/// unbounded input in memory (remote DoS vector).
const MAX_TCP_LINE_BYTES: usize = 65_536;
/// Global concurrent TCP syslog connection cap (memory-exhaustion guard).
const MAX_TCP_CONNECTIONS: usize = 64;
/// Per-source-IP concurrent connection cap (single-host fan-out guard).
const MAX_TCP_CONNECTIONS_PER_IP: usize = 16;

/// Syslog listener that extracts identity events from AD logs.
pub struct AdLogsAdapter {
    bind_addr: SocketAddr,
    sender: EventSender,
}

impl AdLogsAdapter {
    /// Creates a new adapter instance.
    ///
    /// Parameters: `bind_addr` - UDP/TCP bind address,
    /// `sender` - channel for outgoing events.
    /// Returns: configured `AdLogsAdapter`.
    pub fn new(bind_addr: SocketAddr, sender: impl Into<EventSender>) -> Self {
        Self {
            bind_addr,
            sender: sender.into(),
        }
    }

    /// Runs UDP and TCP syslog listeners.
    ///
    /// Parameters: none.
    /// Returns: `Ok(())` on graceful shutdown or an error.
    pub async fn run(&self) -> Result<()> {
        self.run_with_ready(|| {}).await
    }

    /// Signals once all required sockets are bound. The signal is valid
    /// only while this future is alive.
    pub async fn run_with_ready(&self, on_bound: impl FnOnce()) -> Result<()> {
        let socket = UdpSocket::bind(self.bind_addr).await?;
        let listener = TcpListener::bind(self.bind_addr).await?;
        on_bound();
        // Keep both futures owned by the adapter. If one fails, immediately
        // release the other socket so a retry can bind the pair again.
        tokio::try_join!(
            run_udp(socket, self.sender.clone()),
            run_tcp(listener, self.sender.clone())
        )?;
        Ok(())
    }
}

/// Runs the UDP syslog listener loop.
///
/// Parameters: `socket` - bound UDP socket, `sender` - event channel.
/// Returns: `Ok(())` on clean shutdown or an error.
async fn run_udp(socket: UdpSocket, sender: EventSender) -> Result<()> {
    let mut buffer = vec![0_u8; MAX_PACKET_SIZE];

    loop {
        let (len, peer) = tokio::select! {
            biased;
            _ = sender.stopped() => return Ok(()),
            result = socket.recv_from(&mut buffer) => result?,
        };
        let message = &buffer[..len];
        if let Err(err) = handle_message(message, &sender).await {
            warn!(?peer, error = %err, "Invalid UDP syslog message");
        }
    }
}

/// Runs the TCP syslog listener loop.
///
/// Enforces global and per-IP connection limits; excess connections are
/// refused with a warning instead of exhausting memory.
///
/// Parameters: `listener` - bound TCP socket, `sender` - event channel.
/// Returns: `Ok(())` on clean shutdown or an error.
async fn run_tcp(listener: TcpListener, sender: EventSender) -> Result<()> {
    let global_sem = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNECTIONS));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut clients = tokio::task::JoinSet::new();
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _ = sender.stopped() => break,
            Some(result)=clients.join_next(), if !clients.is_empty() => {
                result?;
                continue;
            }
            result=listener.accept()=>result?,
        };
        let permit = match global_sem.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                warn!(?peer, "TCP syslog connection refused: global limit reached");
                continue;
            }
        };
        {
            let mut counts = per_ip.lock().unwrap_or_else(|e| e.into_inner());
            let entry = counts.entry(peer.ip()).or_insert(0);
            if *entry >= MAX_TCP_CONNECTIONS_PER_IP {
                warn!(?peer, "TCP syslog connection refused: per-IP limit reached");
                drop(permit);
                continue;
            }
            *entry += 1;
        }
        let sender = sender.clone();
        let per_ip_clone = per_ip.clone();
        clients.spawn(async move {
            let _permit = permit;
            let _ip_guard = PerIpGuard {
                map: per_ip_clone,
                ip: peer.ip(),
            };
            if let Err(err) = handle_tcp_client(stream, sender).await {
                warn!(?peer, error = %err, "TCP syslog client error");
            }
        });
    }
    drop(listener);
    while let Some(joined) = clients.join_next().await {
        joined?;
    }
    Ok(())
}

/// Decrements a per-IP connection counter when dropped.
struct PerIpGuard {
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut counts = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Handles an individual TCP client connection.
///
/// Caps each line at `MAX_TCP_LINE_BYTES`; overlong lines are discarded up to
/// the next newline and reported.
///
/// Parameters: `stream` - TCP stream, `sender` - event channel.
/// Returns: `Ok(())` on client disconnect or an error.
async fn handle_tcp_client(stream: tokio::net::TcpStream, sender: EventSender) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line: Vec<u8> = Vec::with_capacity(1024);
    loop {
        line.clear();
        let newline_found = tokio::select! {
            biased;
            _=sender.stopped()=>return Ok(()),
            read=read_capped_line(&mut reader,&mut line)=>read?,
        };
        if line.is_empty() && !newline_found {
            return Ok(()); // clean EOF
        }
        if !newline_found {
            warn!(
                bytes = line.len(),
                "TCP syslog line exceeds {} bytes — discarding remainder", MAX_TCP_LINE_BYTES
            );
            tokio::select! {
                biased;
                _=sender.stopped()=>return Ok(()),
                result=discard_until_newline(&mut reader)=>result?,
            }
        }
        if let Err(err) = handle_message(&line, &sender).await {
            warn!(error = %err, "Invalid TCP syslog message");
        }
    }
}

/// Reads one line into `line`, stopping at newline or the byte cap.
///
/// Parameters: `reader` - buffered stream, `line` - output buffer.
/// Returns: whether a newline terminated this line.
async fn read_capped_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> Result<bool> {
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(false); // EOF
        }
        let remaining = MAX_TCP_LINE_BYTES.saturating_sub(line.len());
        if remaining == 0 {
            return Ok(false); // cap reached without newline
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                let take = (pos + 1).min(remaining);
                line.extend_from_slice(&buf[..take]);
                let newline_consumed = take > pos; // newline itself within cap
                reader.consume(take);
                return Ok(newline_consumed);
            }
            None => {
                let take = buf.len().min(remaining);
                line.extend_from_slice(&buf[..take]);
                let consumed = take;
                reader.consume(consumed);
            }
        }
    }
}

/// Consumes and discards stream data until the next newline or EOF.
///
/// Parameters: `reader` - buffered stream.
/// Returns: `Ok(())` on newline or EOF.
async fn discard_until_newline<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<()> {
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(());
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                reader.consume(pos + 1);
                return Ok(());
            }
            None => {
                let len = buf.len();
                reader.consume(len);
            }
        }
    }
}

/// Parses a syslog message and forwards an event if matched.
///
/// Parameters: `message` - raw syslog bytes, `sender` - event channel.
/// Returns: `Ok(())` on success or an error.
async fn handle_message(message: &[u8], sender: &EventSender) -> Result<()> {
    if let Some(event) = parse_event(message)? {
        if let Err(err) = sender.send(event).await {
            warn!(error = %err, "Failed to send identity event");
        }
    }
    Ok(())
}

/// Parses a syslog message into an identity event if it matches.
///
/// Parameters: `message` - raw syslog bytes.
/// Returns: optional `IdentityEvent` for matching log lines or an error.
fn parse_event(message: &[u8]) -> Result<Option<IdentityEvent>> {
    let text = String::from_utf8_lossy(message);
    let trimmed = text.trim();

    if trimmed.starts_with('{') {
        return parse_json_event(trimmed).map(|opt| {
            opt.map(|(ip, user, raw)| IdentityEvent {
                source: SourceType::AdLog,
                ip,
                user,
                timestamp: Utc::now(),
                raw_data: raw,
                mac: None,
                confidence_score: 90,
            })
        });
    }

    parse_text_event(trimmed).map(|opt| {
        opt.map(|(ip, user, raw)| IdentityEvent {
            source: SourceType::AdLog,
            ip,
            user,
            timestamp: Utc::now(),
            raw_data: raw,
            mac: None,
            confidence_score: 90,
        })
    })
}

/// Parses JSON syslog payload for AD log fields.
///
/// Parameters: `payload` - JSON string.
/// Returns: optional tuple of `(IpAddr, user, raw_data)` or an error.
fn parse_json_event(payload: &str) -> Result<Option<(IpAddr, String, String)>> {
    let value: Value = serde_json::from_str(payload)?;
    let event_id = lookup_json_event_id(&value).ok_or_else(|| anyhow!("Missing EventID"))?;

    if event_id != 4768 && event_id != 4624 {
        return Ok(None);
    }

    let ip = lookup_json_string(&value, "IpAddress")
        .or_else(|| lookup_json_nested_string(&value, "EventData", "IpAddress"))
        .ok_or_else(|| anyhow!("Missing IpAddress"))?;
    let user = lookup_json_string(&value, "TargetUserName")
        .or_else(|| lookup_json_nested_string(&value, "EventData", "TargetUserName"))
        .ok_or_else(|| anyhow!("Missing TargetUserName"))?;

    let ip_addr = ip.parse::<IpAddr>()?;
    Ok(Some((ip_addr, user, payload.to_string())))
}

/// Parses text syslog payload for AD log fields.
///
/// Parameters: `payload` - text message.
/// Returns: optional tuple of `(IpAddr, user, raw_data)` or an error.
fn parse_text_event(payload: &str) -> Result<Option<(IpAddr, String, String)>> {
    let event_id = extract_text_value(payload, "EventID")
        .or_else(|| extract_text_value(payload, "EventId"))
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| anyhow!("Missing EventID"))?;

    if event_id != 4768 && event_id != 4624 {
        return Ok(None);
    }

    let ip =
        extract_text_value(payload, "IpAddress").ok_or_else(|| anyhow!("Missing IpAddress"))?;
    let user = extract_text_value(payload, "TargetUserName")
        .ok_or_else(|| anyhow!("Missing TargetUserName"))?;
    let ip_addr = ip.parse::<IpAddr>()?;

    Ok(Some((ip_addr, user, payload.to_string())))
}

/// Looks up EventID in JSON payload.
///
/// Parameters: `value` - JSON document.
/// Returns: numeric event id if present.
fn lookup_json_event_id(value: &Value) -> Option<u32> {
    let id = lookup_json_i64(value, "EventID")
        .or_else(|| lookup_json_i64(value, "EventId"))
        .or_else(|| lookup_json_nested_i64(value, "EventData", "EventID"))
        .or_else(|| lookup_json_nested_i64(value, "EventData", "EventId"))?;
    u32::try_from(id).ok()
}

/// Extracts a string field from JSON.
///
/// Parameters: `value` - JSON document, `key` - field name.
/// Returns: field value as string if present.
fn lookup_json_string(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(|val| match val {
        Value::String(text) => Some(text.clone()),
        Value::Number(num) => Some(num.to_string()),
        _ => None,
    })
}

/// Extracts a nested string field from JSON.
///
/// Parameters: `value` - JSON document, `outer` - parent field, `inner` - child field.
/// Returns: field value as string if present.
fn lookup_json_nested_string(value: &Value, outer: &str, inner: &str) -> Option<String> {
    value
        .get(outer)
        .and_then(|obj| lookup_json_string(obj, inner))
}

/// Extracts an integer field from JSON.
///
/// Parameters: `value` - JSON document, `key` - field name.
/// Returns: integer if present.
fn lookup_json_i64(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(|val| match val {
        Value::Number(num) => num.as_i64(),
        Value::String(text) => text.parse::<i64>().ok(),
        _ => None,
    })
}

/// Extracts a nested integer field from JSON.
///
/// Parameters: `value` - JSON document, `outer` - parent field, `inner` - child field.
/// Returns: integer if present.
fn lookup_json_nested_i64(value: &Value, outer: &str, inner: &str) -> Option<i64> {
    value.get(outer).and_then(|obj| lookup_json_i64(obj, inner))
}

/// Extracts a key-value pair from text.
///
/// Parameters: `payload` - text message, `key` - field name.
/// Returns: value string if present.
fn extract_text_value(payload: &str, key: &str) -> Option<String> {
    let mut start = 0;
    while let Some(found) = payload[start..].find(key) {
        let idx = start + found + key.len();
        let chars = payload[idx..].chars();
        let mut offset = 0;
        for ch in chars {
            offset += ch.len_utf8();
            if ch == '=' || ch == ':' {
                break;
            }
            if !ch.is_whitespace() {
                continue;
            }
        }
        let value_start = idx + offset;
        let value = payload[value_start..].trim_start();
        if value.is_empty() {
            start = idx;
            continue;
        }
        if let Some(stripped) = value.strip_prefix('"') {
            if let Some(end) = stripped.find('"') {
                return Some(stripped[..end].to_string());
            }
        }
        let end = value
            .find(|c: char| c.is_whitespace() || c == ',' || c == '}' || c == ']')
            .unwrap_or(value.len());
        let result = value[..end].trim_matches('"');
        if !result.is_empty() {
            return Some(result.to_string());
        }
        start = idx;
    }
    None
}

#[cfg(test)]
mod tcp_hardening_tests {
    use super::*;
    use std::io::Cursor;

    async fn collect_lines(input: &[u8]) -> Vec<Vec<u8>> {
        let mut reader = Cursor::new(input.to_vec());
        let mut out = Vec::new();
        loop {
            let mut line = Vec::new();
            let complete = read_capped_line(&mut reader, &mut line).await.unwrap();
            if line.is_empty() && !complete {
                break;
            }
            if !complete {
                discard_until_newline(&mut reader).await.unwrap();
            }
            out.push(line);
        }
        out
    }

    #[tokio::test]
    async fn short_lines_are_read_intact() {
        let lines = collect_lines(b"first\nsecond\nthird-without-newline").await;
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], b"first\n");
        assert_eq!(lines[1], b"second\n");
        assert_eq!(lines[2], b"third-without-newline");
    }

    #[tokio::test]
    async fn oversized_line_is_truncated_and_discarded() {
        let mut input = vec![b'a'; MAX_TCP_LINE_BYTES + 4096];
        input.push(b'\n');
        input.extend_from_slice(b"next-valid\n");
        let lines = collect_lines(&input).await;
        assert_eq!(lines.len(), 2, "truncated line + following line");
        assert_eq!(
            lines[0].len(),
            MAX_TCP_LINE_BYTES,
            "first line capped at limit"
        );
        assert_eq!(lines[1], b"next-valid\n", "following line unaffected");
    }

    #[tokio::test]
    async fn line_exactly_at_cap_with_newline_is_kept() {
        let mut input = vec![b'b'; MAX_TCP_LINE_BYTES - 1];
        input.push(b'\n');
        input.extend_from_slice(b"tail\n");
        let lines = collect_lines(&input).await;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_TCP_LINE_BYTES);
        assert_eq!(lines[1], b"tail\n");
    }
}

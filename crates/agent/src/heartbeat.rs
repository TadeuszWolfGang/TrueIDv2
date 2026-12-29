//! Periodic heartbeat task — sends a syslog HEARTBEAT every 60 seconds.

use crate::transport::buffer::Frame;
use crate::transport::syslog;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::info;

/// Spawns a heartbeat loop that sends periodic status messages.
///
/// Parameters: `hostname` - agent hostname, `tx` - framed message channel,
/// `stats` - shared sender counters, `interval` - heartbeat period.
pub async fn run_heartbeat(
    hostname: String,
    tx: mpsc::Sender<Frame>,
    stats: &crate::transport::tls_sender::SenderStats,
    interval: Duration,
) {
    let start = Instant::now();
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        let uptime = start.elapsed().as_secs();
        let counts = stats.snapshot();
        let payload = format!(
            "{} events_received={} events_pending={} events_retried={} peak_pending={}",
            syslog::format_heartbeat(&hostname, uptime, counts.sent, counts.dropped),
            counts.received,
            counts.pending,
            counts.retries,
            counts.peak_pending
        );
        info!(
            uptime,
            ?counts,
            "Agent counters, sent counts engine-confirmed commits"
        );
        if let Err(mpsc::error::TrySendError::Closed(_)) =
            tx.try_send(Frame::heartbeat(syslog::frame_octet_counting(&payload)))
        {
            break;
        }
    }
}

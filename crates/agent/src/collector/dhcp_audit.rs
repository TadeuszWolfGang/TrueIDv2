//! Tail Windows DHCP Server's daily IPv4 audit logs. The audit IDs are not
//! Event Log IDs. Only the first installation starts at the current EOF.
//! Every later start resumes from the cursor committed with the queued frames.
//! During backpressure the unread suffix stays on disk, not in another queue.
//! This requires the original file to survive until the reader catches up.

use super::dhcp_events::DhcpEvent;
use crate::spool::Spool;
use crate::transport::{
    buffer::{Frame, SenderStats},
    syslog,
};
use anyhow::{ensure, Context, Result};
use chrono::{Local, NaiveDateTime, TimeZone};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::mpsc, task::JoinHandle};
use tracing::{error, warn};

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MAX_LINE: usize = 16 * 1024;
const READ_LIMIT: u64 = 512 * 1024;
const ANCHOR: usize = 128;

/// Open the existing files before returning, so rows written immediately
/// after startup aren't mistaken for old leases. Never read a backup, DHCPv6
/// log, or a filename supplied by a client.
pub async fn start(
    dir: PathBuf,
    hostname: String,
    tx: mpsc::Sender<Frame>,
    stats: Arc<SenderStats>,
    spool: Spool,
) -> Result<JoinHandle<()>> {
    ensure!(dir.is_dir(), "DHCP audit directory not found");
    let mut files = Vec::new();
    for day in DAYS {
        let path = dir.join(format!("DhcpSrvLog-{day}.log"));
        files.push(AuditFile::open(path, &spool).await?);
    }

    let sink = Sink {
        hostname,
        tx,
        stats,
    };
    Ok(tokio::spawn(async move {
        let mut state = (files, sink);
        while !state.1.tx.is_closed() {
            let poll = tokio::task::spawn_blocking(move || {
                let (files, sink) = &mut state;
                for file in files {
                    if sink.tx.is_closed() || sink.tx.capacity() == 0 {
                        break;
                    }
                    if let Err(error) = file.read(sink) {
                        warn!(%error, file = %file.path.display(), "Cannot read DHCP audit file");
                    }
                }
                state
            });
            match poll.await {
                Ok(next) => state = next,
                Err(error) => {
                    warn!(%error, "DHCP audit worker stopped");
                    return;
                }
            }
            for file in &mut state.0 {
                if let Err(error) = file.commit(&spool).await {
                    // Continuing with an uncommitted in-memory cursor could
                    // cause a subsequent batch to skip the failed one.
                    error!(%error, file = %file.path.display(), "Cannot persist DHCP audit batch");
                    return;
                }
            }
            tokio::select! {
                _ = state.1.tx.closed() => return,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }))
}

struct AuditFile {
    path: PathBuf,
    key: String,
    tail: Tail,
    pending: Option<Batch>,
}

impl AuditFile {
    async fn open(path: PathBuf, spool: &Spool) -> Result<Self> {
        let key = format!("dhcp-file:{}", path.to_str().context("invalid DHCP path")?);
        let mut file = open_log(&path)?;
        let tail = match spool.cursor(&key).await? {
            Some(bytes) => {
                let saved: Tail = serde_json::from_slice(&bytes).context("invalid DHCP cursor")?;
                ensure!(
                    saved.anchor.len() as u64 == saved.position.min(ANCHOR as u64)
                        && saved.partial.len() <= MAX_LINE
                        && saved.partial.len() as u64 <= saved.position,
                    "inconsistent DHCP cursor for {}",
                    path.display()
                );
                saved
            }
            None => {
                let mut initial = Tail::default();
                if let Some(f) = &mut file {
                    initial.skip_history(f)?;
                }
                // Persist zero even for missing weekday files. A file created
                // while the agent is down must be read from its first byte.
                spool
                    .stage("dhcp", &key, &serde_json::to_vec(&initial)?, &[])
                    .await?;
                initial
            }
        };
        Ok(Self {
            path,
            key,
            tail,
            pending: None,
        })
    }

    fn read(&mut self, sink: &Sink) -> io::Result<()> {
        let before = (self.tail.position, self.tail.generation);
        let batch = self.tail.poll(&self.path, sink)?;
        if before != (self.tail.position, self.tail.generation) {
            self.pending = Some(batch);
        }
        Ok(())
    }

    async fn commit(&mut self, spool: &Spool) -> Result<()> {
        if let Some(batch) = self.pending.take() {
            let cursor = serde_json::to_vec(&self.tail)?;
            spool
                .stage("dhcp", &self.key, &cursor, &batch.frames)
                .await?;
            batch.publish();
        }
        Ok(())
    }
}

fn open_log(path: &Path) -> io::Result<Option<File>> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Tail {
    created: Option<SystemTime>,
    generation: u8,
    position: u64,
    anchor: Vec<u8>,
    partial: Vec<u8>,
    skipping: bool,
}

impl Tail {
    fn skip_history(&mut self, file: &mut File) -> io::Result<()> {
        let meta = file.metadata()?;
        self.created = meta.created().ok();
        self.position = meta.len();
        self.anchor = read_anchor(file, self.position)?;
        // Never parse a suffix of a pre-existing, incomplete row.
        self.skipping = self.position > 0 && !self.anchor.ends_with(b"\n");
        Ok(())
    }

    fn poll(&mut self, path: &Path, sink: &Sink) -> io::Result<Batch> {
        let Some(mut file) = open_log(path)? else {
            return Ok(Batch::default());
        };
        let meta = file.metadata()?;
        let created = meta.created().ok();
        // A weekday filename can be reused after truncation. The previous
        // tail also detects a truncate-and-regrow between polls, even when
        // the creation timestamp has not changed.
        let replaced = self.position > 0
            && (self.created != created
                || meta.len() < self.position
                || read_anchor(&mut file, self.position)? != self.anchor);
        file.seek(SeekFrom::Start(if replaced { 0 } else { self.position }))?;
        let mut chunk = Vec::new();
        file.take(READ_LIMIT).read_to_end(&mut chunk)?;
        // Mutate the cursor only once the entire read has succeeded.
        if replaced {
            *self = Self {
                generation: self.generation.wrapping_add(1),
                ..Self::default()
            };
        }
        self.created = created;
        Ok(self.consume(&chunk, sink))
    }

    fn consume(&mut self, chunk: &[u8], sink: &Sink) -> Batch {
        let mut batch = Batch::default();
        let start = self.position;
        for part in chunk.split_inclusive(|&byte| byte == b'\n') {
            if sink.tx.is_closed() {
                break;
            }
            if !self.skipping {
                let previous = self.partial.len();
                if previous + part.len() > MAX_LINE {
                    // Discard the whole physical line, including future reads.
                    let Some(ticket) = sink.stats.try_admit() else {
                        break;
                    };
                    drop(ticket);
                    self.skipping = true;
                    warn!("Skipping oversized DHCP audit line");
                } else {
                    self.partial.extend_from_slice(part);
                    let offset = self.position - previous as u64;
                    if part.ends_with(b"\n")
                        && !batch.try_stage(sink, &self.partial, self.generation, offset)
                    {
                        // Keep exactly the prefix read on a previous poll. The
                        // next read starts at the same uncommitted part.
                        self.partial.truncate(previous);
                        break;
                    }
                }
            }
            self.position += part.len() as u64;
            if part.ends_with(b"\n") {
                self.partial.clear();
                self.skipping = false;
            }
        }
        // A read may end well past the last committed line. Updating the
        // rotation anchor with the whole chunk would replay the file.
        let consumed = &chunk[..(self.position - start) as usize];
        let keep = ANCHOR.saturating_sub(consumed.len());
        self.anchor.drain(..self.anchor.len().saturating_sub(keep));
        self.anchor
            .extend_from_slice(&consumed[consumed.len().saturating_sub(ANCHOR)..]);
        batch
    }
}

fn read_anchor(file: &mut File, position: u64) -> io::Result<Vec<u8>> {
    let start = position.saturating_sub(ANCHOR as u64);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = vec![0; (position - start) as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

struct Sink {
    hostname: String,
    tx: mpsc::Sender<Frame>,
    stats: Arc<SenderStats>,
}

/// Reserve the original channel slots and tickets for the duration of one
/// bounded read. The sender must not see an ID before it survives a restart.
#[derive(Default)]
struct Batch {
    slots: Vec<mpsc::OwnedPermit<Frame>>,
    frames: Vec<Frame>,
}

impl Batch {
    fn publish(self) {
        for (slot, frame) in self.slots.into_iter().zip(self.frames) {
            drop(slot.send(frame));
        }
    }

    /// False leaves the cursor on this record without charging it as input.
    fn try_stage(&mut self, sink: &Sink, row: &[u8], generation: u8, offset: u64) -> bool {
        // Ignore log headers and unrelated events before consuming tickets.
        if !matches!(row.get(..3), Some(b"10," | b"11," | b"12," | b"15,")) {
            return true;
        }
        // Heartbeats use channel capacity but no ticket. Reserve their
        // shared channel first, then try the budget shared with AD.
        let Ok(slot) = sink.tx.clone().try_reserve_owned() else {
            return false;
        };
        let Some(ticket) = sink.stats.try_admit() else {
            return false;
        };
        let frame = parse_row(row, generation, offset, &Local).and_then(|event| {
            syslog::windows_frame(syslog::dhcp_audit_observation(&sink.hostname, event))
        });
        match frame {
            Ok(message) => {
                self.slots.push(slot);
                self.frames.push(Frame::observation(message, ticket));
            }
            Err(error) => warn!(%error, offset, "Invalid DHCP audit record"),
        }
        true
    }
}

/// The first seven fields are specified in Microsoft's "Analyze DHCP Server
/// Log Files". Later columns (e.g. QResult, DNS error) are not lease status.
fn parse_row(row: &[u8], generation: u8, offset: u64, zone: &impl TimeZone) -> Result<DhcpEvent> {
    // Ignore the encoding of localized descriptions and vendor-specific
    // columns. Only the identity, timestamp and ID need to be decoded.
    let row = row.strip_suffix(b"\n").unwrap_or(row);
    let row = row.strip_suffix(b"\r").unwrap_or(row);
    ensure!(
        !row.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)),
        "invalid control byte in audit line"
    );
    let mut csv = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(row);
    let record = csv
        .byte_records()
        .next()
        .context("missing audit record")??;
    ensure!(record.len() >= 7, "incomplete DHCP audit record");
    let field = |i: usize| std::str::from_utf8(&record[i]).map(str::trim);
    let event_id = field(0)?.parse::<u32>()?;
    ensure!(matches!(event_id, 10..=12 | 15), "unexpected audit ID");
    let stamp = format!("{} {}", field(1)?, field(2)?);
    let local = NaiveDateTime::parse_from_str(&stamp, "%m/%d/%y %H:%M:%S")?;
    // A duplicated or nonexistent wall clock time can't prove a valid lease.
    let source_time = zone
        .from_local_datetime(&local)
        .single()
        .map(|t| t.to_utc());
    // File rows have no EventRecordID. Use 16 bits of local day, 8 bits of
    // persisted file generation, and 40 bits of byte position in that file.
    let day = u16::try_from(local.and_utc().timestamp().div_euclid(86_400))?;
    ensure!(offset < 1 << 40, "DHCP audit offset exceeds ID capacity");
    let record_id = (u64::from(day) << 48) | (u64::from(generation) << 40) | offset;
    let ip = field(4)?.parse::<Ipv4Addr>()?;
    ensure!(
        event_id == 15 || !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()),
        "invalid lease address"
    );
    let hostname = match field(5)? {
        "-" => "",
        name => name.trim_end_matches('.'),
    };
    ensure!(
        hostname.len() <= 253
            && !hostname.contains([',', '"'])
            && !hostname.chars().any(char::is_control),
        "invalid DHCP hostname"
    );
    Ok(DhcpEvent {
        event_id,
        record_id: Some(record_id),
        source_time,
        ip: ip.to_string(),
        mac: field(6)?.to_owned(),
        hostname: hostname.to_owned(),
        lease_duration: 0,
        status: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, Utc};
    use std::{fs, io::Write};
    use trueid_agent_wire::{Observation, Outcome};

    const LEASE: &[u8] =
        b"10,01/15/25,13:00:00,Assign,192.0.2.100,client01,020000000042,,123,0,,,,,,,,,,0\r\n";
    const RELEASE: &[u8] = b"12,01/15/25,13:00:01,Release,192.0.2.100,,020000000042,,123,0\r\n";

    fn sink(limit: usize) -> (Sink, mpsc::Receiver<Frame>) {
        let (tx, rx) = mpsc::channel(limit);
        (
            Sink {
                hostname: "ad01.example.test".to_owned(),
                tx,
                stats: Arc::new(SenderStats::new(limit)),
            },
            rx,
        )
    }

    fn receive(rx: &mut mpsc::Receiver<Frame>) -> Observation {
        let frame = rx.try_recv().unwrap();
        let (msg, size) = syslog::parse_octet_frame(&frame.bytes).unwrap();
        assert_eq!(size, frame.bytes.len());
        frame.written();
        Observation::decode(trueid_agent_wire::split_delivery(&msg).unwrap().1).unwrap()
    }

    #[test]
    fn local_times_and_lease_results_use_the_audit_contract() {
        let zone = FixedOffset::east_opt(3600).unwrap();
        let lease = parse_row(LEASE, 0, 100, &zone).unwrap();
        assert_eq!(
            lease.source_time,
            Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).single()
        );
        let lease = syslog::dhcp_audit_observation("ad01", lease);
        assert!(lease.dhcp_audit);
        assert_eq!(lease.outcome(), Outcome::Success);
        assert_eq!(lease.user, "client01");
        let release =
            syslog::dhcp_audit_observation("ad01", parse_row(RELEASE, 0, 200, &zone).unwrap());
        assert_eq!(release.user, "");
        assert_eq!(release.ip, lease.ip);
        assert_eq!(release.mac, lease.mac);
        assert_eq!(release.outcome(), Outcome::Released);
        for (row, expected) in [
            (
                "11,01/15/25,13:05:00,\"Renew, DHCP\",192.0.2.100,client01.,020000000042,,,,,55",
                Outcome::Success,
            ),
            ("15,01/15/25,13:05:01,Deny,192.0.2.100,,,", Outcome::Denied),
            (
                "12,01/15/25,13:05:02,Release,192.0.2.100,client01,,",
                Outcome::Unknown,
            ),
            (
                "10,01/15/25,13:05:03,Assign,192.0.2.100,,020000000042,",
                Outcome::Unknown,
            ),
            (
                "11,01/15/25,13:05:04,Renew,192.0.2.100,client01,notamac",
                Outcome::Unknown,
            ),
        ] {
            let event = parse_row(row.as_bytes(), 0, 0, &zone).unwrap();
            assert_eq!(
                syslog::dhcp_audit_observation("ad01", event).outcome(),
                expected
            );
        }
    }

    #[test]
    fn malformed_leases_cannot_become_successful() {
        for row in [
            "10,02/30/26,08:00:00,Assign,192.0.2.1,test,0123456789AB",
            "10,01/15/25,08:00:00,Assign,0.0.0.0,test,0123456789AB",
            "10,01/15/25,08:00:00,Assign,192.0.2.1,test",
            "10,01/15/25,08:00:00,Assign,192.0.2.1,\"bad,name\",0123456789AB",
            "10,01/15/25,08:00:00,Assign,192.0.2.1,test,0123456789AB\r10,...",
            "30,01/15/25,08:00:00,DNS request,192.0.2.1,test,0123456789AB",
        ] {
            assert!(parse_row(row.as_bytes(), 0, 0, &Utc).is_err());
        }
    }

    #[test]
    fn split_rows_account_once_and_share_transport_budget() {
        let (sink, mut rx) = sink(1);
        let mut tail = Tail::default();
        tail.consume(
            b"10\tA new lease\r\nID,Date,Time\r\n30,unrelated\r\n",
            &sink,
        )
        .publish();
        tail.consume(&LEASE[..LEASE.len() - 1], &sink).publish();
        assert_eq!(sink.stats.snapshot().received, 0);
        tail.consume(b"\n", &sink).publish();
        let before = tail.position;
        tail.consume(RELEASE, &sink).publish();
        assert_eq!(tail.position, before);
        let stats = sink.stats.snapshot();
        assert_eq!((stats.received, stats.pending, stats.dropped), (1, 1, 0));
        assert_eq!(receive(&mut rx).outcome(), Outcome::Success);
        tail.consume(RELEASE, &sink).publish();
        assert_eq!(receive(&mut rx).outcome(), Outcome::Released);
        tail.consume(b"10,incomplete\n", &sink).publish();
        let mut oversize = b"12,".to_vec();
        oversize.resize(MAX_LINE + 1, b'X');
        tail.consume(&oversize, &sink).publish();
        tail.consume(LEASE, &sink).publish(); // same oversized physical line
        tail.consume(RELEASE, &sink).publish();
        assert_eq!(receive(&mut rx).outcome(), Outcome::Released);
        let stats = sink.stats.snapshot();
        assert_eq!(
            (stats.received, stats.sent, stats.pending, stats.dropped),
            (5, 3, 0, 2)
        );
    }

    #[test]
    fn heartbeat_and_in_flight_frame_do_not_lose_a_split_row() {
        let (sink, mut rx) = sink(1);
        let mut tail = Tail::default();
        let (prefix, rest) = LEASE.split_at(17);
        tail.consume(prefix, &sink).publish();
        assert!(sink.tx.try_send(Frame::heartbeat(Vec::new())).is_ok());
        tail.consume(rest, &sink).publish(); // channel full, all tickets free
        assert_eq!(tail.position, prefix.len() as u64);
        assert_eq!(tail.partial, prefix);
        assert_eq!(sink.stats.snapshot().received, 0);
        rx.try_recv().unwrap().written();
        tail.consume(rest, &sink).publish();
        let in_flight = rx.try_recv().unwrap();
        let (prefix, rest) = RELEASE.split_at(7);
        tail.consume(prefix, &sink).publish();
        for _ in 0..3 {
            tail.consume(rest, &sink).publish(); // channel empty, one outstanding ticket
            assert_eq!(tail.position, (LEASE.len() + prefix.len()) as u64);
            assert_eq!(tail.partial, prefix);
            assert!(rx.try_recv().is_err());
        }
        in_flight.written();
        tail.consume(rest, &sink).publish();
        let release = receive(&mut rx);
        assert_eq!(release.outcome(), Outcome::Released);
        assert_eq!(
            release.record_id.unwrap() & ((1 << 40) - 1),
            LEASE.len() as u64
        );
        let stats = sink.stats.snapshot();
        assert_eq!((stats.received, stats.sent, stats.dropped), (2, 2, 0));
        drop(rx);
        let before = tail.position;
        tail.consume(LEASE, &sink).publish();
        assert_eq!(tail.position, before);
        assert_eq!(sink.stats.snapshot().received, 2);
    }

    fn audit_path() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trueid-audit-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&dir).unwrap();
        dir.join("DhcpSrvLog-Mon.log")
    }

    async fn cleanup_spool(dir: &Path) {
        // SQLite's worker can briefly retain the file after the last handle
        // drops. Windows does not permit removing it during that interval.
        for _ in 0..50 {
            if fs::remove_dir_all(dir).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn restart_keeps_partial_record_and_stops_exactly_at_queue_limit() {
        let path = audit_path();
        let dir = path.parent().unwrap();
        let db_path = dir.join("state.db");
        let spool = Spool::open(&db_path, "audit-test").await.unwrap();
        let (sink, mut rx) = sink(1);
        fs::write(&path, LEASE).unwrap();
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        assert_eq!(source.tail.position, LEASE.len() as u64);

        let (prefix, rest) = LEASE.split_at(23);
        let append = |row: &[u8]| {
            fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(row)
                .unwrap();
        };
        append(prefix);
        source.read(&sink).unwrap();
        source.commit(&spool).await.unwrap();
        drop(source);
        // The rest of the line and another complete record arrive offline.
        append(rest);
        append(RELEASE);
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        assert_eq!(source.tail.partial, prefix);
        source.read(&sink).unwrap();
        assert_eq!(source.tail.position, (2 * LEASE.len()) as u64);
        assert!(rx.try_recv().is_err());
        // Crash before commit. Neither a frame nor the advanced offset escaped.
        drop(source);
        assert!(spool.pending().await.unwrap().is_empty());
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        assert_eq!(source.tail.partial, prefix);
        source.read(&sink).unwrap();
        source.commit(&spool).await.unwrap();
        let frame = rx.try_recv().unwrap();
        let bytes = frame.bytes.clone();
        drop(frame); // crash before an ACK
        drop(source);
        drop(spool);

        let spool = Spool::open(&db_path, "audit-test").await.unwrap();
        let queued = spool.pending().await.unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].0, "dhcp");
        assert_eq!(queued[0].1.bytes, bytes);
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        assert_eq!(source.tail.position, (2 * LEASE.len()) as u64);
        source.read(&sink).unwrap();
        source.commit(&spool).await.unwrap();
        let release = receive(&mut rx);
        assert_eq!(release.outcome(), Outcome::Released);
        assert_eq!(
            release.record_id.unwrap() & ((1 << 40) - 1),
            (2 * LEASE.len()) as u64
        );
        assert_eq!(spool.pending().await.unwrap().len(), 2);
        drop(spool);
        cleanup_spool(dir).await;
    }

    #[tokio::test]
    async fn missing_weekday_file_and_rotation_survive_reopening_the_cursor() {
        let path = audit_path();
        let dir = path.parent().unwrap();
        let spool = Spool::open(&dir.join("state.db"), "audit-test")
            .await
            .unwrap();
        let (sink, mut rx) = sink(8);
        drop(AuditFile::open(path.clone(), &spool).await.unwrap());
        fs::write(&path, LEASE).unwrap();
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        source.read(&sink).unwrap();
        source.commit(&spool).await.unwrap();
        let first = receive(&mut rx).record_id.unwrap();
        fs::write(&path, [RELEASE, LEASE].concat()).unwrap();
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        source.read(&sink).unwrap();
        source.commit(&spool).await.unwrap();
        let next = receive(&mut rx).record_id.unwrap();
        assert_eq!(next, first + (1 << 40));
        assert_eq!(
            receive(&mut rx).record_id,
            Some(next + RELEASE.len() as u64)
        );
        let mut source = AuditFile::open(path.clone(), &spool).await.unwrap();
        assert_eq!(source.tail.generation, 1);
        source.read(&sink).unwrap();
        source.commit(&spool).await.unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(spool.pending().await.unwrap().len(), 3);
        drop(spool);
        cleanup_spool(dir).await;
    }

    #[tokio::test]
    async fn damaged_checkpoint_cannot_silently_reset_to_eof() {
        let path = audit_path();
        let dir = path.parent().unwrap();
        let spool = Spool::open(&dir.join("state.db"), "audit-test")
            .await
            .unwrap();
        let source = AuditFile::open(path.clone(), &spool).await.unwrap();
        fs::write(&path, LEASE).unwrap();
        let damaged = Tail {
            partial: b"10,".to_vec(),
            ..Tail::default()
        };
        let bytes = serde_json::to_vec(&damaged).unwrap();
        spool.stage("dhcp", &source.key, &bytes, &[]).await.unwrap();
        assert!(AuditFile::open(path.clone(), &spool).await.is_err());
        assert_eq!(spool.cursor(&source.key).await.unwrap(), Some(bytes));
        drop(spool);
        cleanup_spool(dir).await;
    }

    #[test]
    fn file_backlog_preserves_all_offsets_across_repeated_saturation() {
        let path = audit_path();
        fs::write(&path, LEASE.repeat(10_000)).unwrap();
        let (sink, mut rx) = sink(1024);
        let mut tail = Tail::default();
        let mut received = 0;
        for _ in 0..10 {
            let count = (10_000 - received).min(1024);
            tail.poll(&path, &sink).unwrap().publish();
            assert_eq!(rx.len(), count);
            let committed = (received + count) * LEASE.len();
            assert_eq!(tail.position, committed as u64);
            // Repeat without draining, simulating a prolonged outage.
            tail.poll(&path, &sink).unwrap().publish();
            assert_eq!(tail.position, committed as u64);
            for _ in 0..count {
                let id = receive(&mut rx).record_id.unwrap();
                assert_eq!(id & ((1 << 40) - 1), (received * LEASE.len()) as u64);
                received += 1;
            }
        }
        tail.poll(&path, &sink).unwrap().publish();
        assert!(rx.try_recv().is_err());
        let stats = sink.stats.snapshot();
        assert_eq!(stats.peak_pending, 1024);
        assert_eq!(
            (stats.received, stats.sent, stats.pending, stats.dropped),
            (10_000, 10_000, 0, 0)
        );
        fs::remove_file(&path).unwrap();
        fs::remove_dir(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn skip_existing_rows_follow_growth_and_detect_weekday_reuse() {
        let path = audit_path();
        fs::write(&path, [LEASE, b"partial"].concat()).unwrap();
        let (sink, mut rx) = sink(8);
        let mut tail = Tail::default();
        tail.skip_history(&mut File::open(&path).unwrap()).unwrap();
        let append = |row: &[u8]| {
            fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(row)
                .unwrap();
        };
        append(LEASE); // discard remainder of the old line
        append(LEASE);
        append(LEASE);
        tail.poll(&path, &sink).unwrap().publish();
        tail.poll(&path, &sink).unwrap().publish();
        let first = receive(&mut rx).record_id.unwrap();
        assert_eq!(receive(&mut rx).record_id, Some(first + LEASE.len() as u64));
        assert!(rx.try_recv().is_err());
        // Rewrite past EOF without a poll observing a shorter file.
        fs::write(
            &path,
            [RELEASE, LEASE, RELEASE, LEASE, RELEASE, LEASE].concat(),
        )
        .unwrap();
        tail.poll(&path, &sink).unwrap().publish();
        assert_eq!(receive(&mut rx).outcome(), Outcome::Released);
        assert_eq!(rx.len(), 5);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(path.parent().unwrap()).unwrap();
    }
}

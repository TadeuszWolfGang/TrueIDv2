//! Synthetic sender for scripts/test_agent_recovery.py. Loopback only.
use net_identity_agent::{
    spool::Spool,
    tls::config::build_tls_connector,
    transport::{
        buffer::{Frame, SenderStats},
        syslog::windows_frame,
        tls_sender::run_sender,
    },
};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::mpsc;
use trueid_agent_wire::{Kind, Observation};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = PathBuf::from(std::env::args().nth(1).unwrap());
    let connector = build_tls_connector(
        &cert.join("ca.pem"),
        &cert.join("client.pem"),
        &cert.join("client-key.pem"),
    )?;
    let port = std::env::args().nth(2).unwrap().parse()?;
    let stats = Arc::new(SenderStats::new(256));
    let (tx, rx) = mpsc::channel(256);
    // The restart drill kills this process while a receipt is missing. The
    // counter acts as the synthetic source's last committed read position.
    let spool = match std::env::args_os().nth(3) {
        Some(path) => Some(Spool::open(&PathBuf::from(path), "recovery.example").await?),
        None => None,
    };
    let mut next = 0u64;
    if let Some(db) = &spool {
        if let Some(cursor) = db.cursor("fixture").await? {
            next = u64::from_le_bytes(cursor.try_into().expect("invalid fixture cursor"));
        }
        for (_, delivery) in db.pending().await? {
            tx.send(Frame::observation(delivery, stats.try_admit().unwrap()))
                .await?;
        }
    }
    let writer = spool.clone();
    let producer_stats = stats.clone();
    let producer = tokio::spawn(async move {
        for id in next..10_000_u64 {
            let ticket = loop {
                if let Some(ticket) = producer_stats.try_admit() {
                    break ticket;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            };
            let frame = windows_frame(Observation {
                kind: Kind::Ad,
                agent: "recovery.example".into(),
                event_id: Some(4625),
                record_id: Some(id),
                source_time: Some(chrono::Utc::now()),
                status: Some("0xc000006e".into()),
                ip: "192.0.2.77".into(),
                user: "fixture".into(),
                raw_user: None,
                dhcp_audit: false,
                mac: None,
                port: None,
                lease_seconds: None,
            })
            .unwrap();
            let frame = Frame::observation(frame, ticket);
            if let Some(db) = &writer {
                db.stage(
                    "ad",
                    "fixture",
                    &(id + 1).to_le_bytes(),
                    std::slice::from_ref(&frame),
                )
                .await
                .unwrap();
            }
            tx.send(frame).await.unwrap();
        }
    });
    run_sender(connector, "127.0.0.1".into(), port, rx, 1, spool).await?;
    producer.await?;
    let s = stats.snapshot();
    println!(
        "{} {} {} {} {} {}",
        s.received, s.sent, s.pending, s.dropped, s.retries, s.peak_pending
    );
    Ok(())
}

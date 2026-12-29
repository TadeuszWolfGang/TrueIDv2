//! FIFO transport. Keep the current frame across connection and partial-write errors.
use super::buffer::Frame;
pub use super::buffer::SenderStats;
use crate::spool::Spool;
use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tracing::warn;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(test))]
const ACK_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const ACK_TIMEOUT: Duration = Duration::from_millis(100);

async fn transmit(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    frame: &Frame,
    limit: Duration,
) -> Result<()> {
    timeout(limit, async {
        stream.write_all(&frame.bytes).await?;
        stream.flush().await
    })
    .await
    .context("TLS write timed out")??;
    if let Some(id) = frame.delivery_id() {
        let mut reply = [0; trueid_agent_wire::ACK_LEN];
        timeout(ACK_TIMEOUT, stream.read_exact(&mut reply))
            .await
            .context("engine commit receipt timed out")??;
        anyhow::ensure!(
            reply == trueid_agent_wire::acknowledgement(id).as_bytes(),
            "unexpected engine receipt"
        );
    }
    Ok(())
}

pub async fn run_sender(
    connector: TlsConnector,
    server: String,
    port: u16,
    mut rx: mpsc::Receiver<Frame>,
    initial_backoff_secs: u64,
    spool: Option<Spool>,
) -> Result<()> {
    let Ok(name) = ServerName::try_from(server.clone()) else {
        anyhow::bail!("Invalid TLS server name");
    };
    let mut stream = None;
    let initial = Duration::from_secs(initial_backoff_secs.clamp(1, 60));
    let mut backoff = initial;
    while let Some(frame) = rx.recv().await {
        loop {
            let result: Result<()> = async {
                if stream.is_none() {
                    stream = Some(
                        timeout(CONNECT_TIMEOUT, async {
                            let socket = TcpStream::connect((server.as_str(), port)).await?;
                            socket.set_nodelay(true)?;
                            connector.connect(name.clone(), socket).await
                        })
                        .await
                        .context("TLS connection timed out")??,
                    );
                }
                transmit(stream.as_mut().expect("connected"), &frame, WRITE_TIMEOUT).await
            }
            .await;
            match result {
                Ok(()) => {
                    if let (Some(store), Some(id)) = (&spool, frame.delivery_id()) {
                        // Do not advance to the next item if the local commit
                        // fails. Reopening the queue can safely replay this ID.
                        store
                            .confirm(id)
                            .await
                            .context("persisting engine receipt")?;
                    }
                    frame.written();
                    backoff = initial;
                    break;
                }
                Err(error) => {
                    stream = None;
                    frame.retry();
                    warn!(%error,?backoff,"Reconnecting, keeping the complete pending frame");
                    sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            }
        }
    }
    if let Some(mut stream) = stream {
        // Drain peer TLS control records before closing the TCP socket. An
        // unread session ticket can otherwise cause a reset on a normal stop.
        let _ = timeout(WRITE_TIMEOUT, async {
            stream.shutdown().await?;
            let mut end = [0u8; 1];
            stream.read(&mut end).await
        })
        .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::buffer::PendingDelivery;
    use std::sync::Arc;
    use tokio::io::duplex;

    fn pending(stats: &Arc<SenderStats>) -> Frame {
        Frame::observation(
            PendingDelivery {
                bytes: b"one event".to_vec(),
                id: "0123456789abcdef0123456789abcdef".into(),
            },
            stats.try_admit().unwrap(),
        )
    }

    #[tokio::test]
    async fn only_exact_commit_receipt_releases_current_frame() {
        let stats = Arc::new(SenderStats::new(1));
        let frame = pending(&stats);
        let id = frame.delivery_id().unwrap();
        let reply = trueid_agent_wire::acknowledgement(id);
        for bad in ["", "ACK 0123", "ACK 00000000000000000000000000000000\n"] {
            let (mut client, mut receiver) = duplex(128);
            receiver.write_all(bad.as_bytes()).await.unwrap();
            receiver.shutdown().await.unwrap();
            assert!(transmit(&mut client, &frame, WRITE_TIMEOUT).await.is_err());
            frame.retry();
            let mut data = [0; 9];
            receiver.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"one event");
            assert!(stats.try_admit().is_none());
        }
        let (mut client, mut receiver) = duplex(128);
        receiver.write_all(reply.as_bytes()).await.unwrap();
        transmit(&mut client, &frame, WRITE_TIMEOUT).await.unwrap();
        frame.written();
        let c = stats.snapshot();
        assert_eq!(
            (c.received, c.pending, c.sent, c.dropped, c.retries),
            (1, 0, 1, 0, 3)
        );
    }

    #[tokio::test]
    async fn write_stall_and_missing_ack_keep_ticket_pending() {
        let stats = Arc::new(SenderStats::new(2));
        let frame = pending(&stats);
        let tail = pending(&stats);
        for capacity in [1, 128] {
            let (mut client, _stalled) = duplex(capacity);
            assert!(transmit(&mut client, &frame, Duration::from_millis(20))
                .await
                .is_err());
            frame.retry();
        }
        assert_eq!(stats.snapshot().pending, 2);
        let (mut client, _receiver) = duplex(128);
        transmit(&mut client, &Frame::heartbeat(vec![1]), WRITE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(stats.snapshot().sent, 0);
        drop((frame, tail));
        assert_eq!(stats.snapshot().dropped, 2);
    }
}

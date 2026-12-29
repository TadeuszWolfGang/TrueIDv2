//! TCP+TLS syslog listener with mutual TLS for secure agent connections.
//!
//! Runs alongside the existing UDP listeners. After TLS handshake,
//! reads RFC 5425 octet-counted syslog frames and forwards raw payloads
//! into the same bounded pipeline as UDP.

use crate::{adapter_status, tls_parsers};
use anyhow::{Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};
use trueid_common::{
    db::Db,
    intake::{CommitReceipt, EventSender, Intake},
    model::AdapterStatus,
    windows::{acknowledgement, split_delivery, DELIVERY_PREFIX},
};

const MAX_FRAME_SIZE: usize = 65_536;
const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const FRAME_READ_TIMEOUT: Duration = Duration::from_millis(50);
#[cfg(not(test))]
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub enum Feed {
    Ad,
    Dhcp,
}

impl Feed {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ad => "AD TLS",
            Self::Dhcp => "DHCP TLS",
        }
    }
}

#[derive(Clone)]
pub struct Handler {
    pub feed: Feed,
    pub db: Arc<Db>,
    pub stats: Arc<RwLock<Vec<AdapterStatus>>>,
    pub sender: EventSender,
}

impl Handler {
    async fn dispatch(&self, msg: String) -> Result<Option<String>> {
        let label = self.feed.label();
        if msg.starts_with(DELIVERY_PREFIX) {
            let (id, body) = split_delivery(&msg).context("invalid delivery envelope")?;
            let mut input = tls_parsers::parse_network_event(body, self.feed)?
                .context("invalid Windows observation or wrong feed")?;
            let (committed, receipt) = tokio::sync::oneshot::channel();
            input.receipt = Some(CommitReceipt {
                id: id.into(),
                committed,
            });
            self.sender
                .submit(input)
                .await
                .context("event queue closed")?;
            // A closed channel means a failed write or a stopped consumer.
            // Closing the socket without a receipt leaves ownership at the agent.
            tokio::time::timeout(Duration::from_secs(25), receipt)
                .await
                .context("event commit timed out")?
                .context("event was not committed")?;
            adapter_status::record_activity(&self.stats, label, true).await;
            return Ok(Some(acknowledgement(id)));
        }
        if msg
            .split("TrueID-Agent: ")
            .nth(1)
            .is_some_and(|p| p.starts_with("HEARTBEAT"))
        {
            self.sender.intake().heartbeat_started();
            let saved = tls_parsers::handle_heartbeat(&msg, &self.db).await;
            self.sender.intake().heartbeat_finished(saved);
            if saved {
                adapter_status::record_activity(&self.stats, label, false).await;
            }
            return Ok(None);
        }
        if let Some(event) = tls_parsers::parse_network_event(&msg, self.feed)? {
            self.sender
                .submit(event)
                .await
                .context("event queue closed")?;
            adapter_status::record_activity(&self.stats, label, true).await;
        }
        Ok(None)
    }
}

/// Builds a `TlsAcceptor` configured for mutual TLS (client cert verification).
///
/// Parameters: `ca_path` - CA cert for client verification,
/// `cert_path` - server certificate, `key_path` - server private key.
/// Returns: configured `TlsAcceptor` or an error.
pub fn build_tls_acceptor(
    ca_path: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<TlsAcceptor> {
    let ca_certs = load_certs(ca_path)?;
    let server_certs = load_certs(cert_path)?;
    let server_key = load_private_key(key_path)?;

    let mut root_store = rustls::RootCertStore::empty();
    for cert in &ca_certs {
        root_store
            .add(cert.clone())
            .context("adding CA cert to root store")?;
    }

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
        .build()
        .context("building client verifier")?;

    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .context("building TLS server config")?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Keep the handshake and client in the same supervised task. At the
/// connection limit leave new clients in the bounded OS accept queue.
pub async fn run_tls_listener(
    bind_addr: SocketAddr,
    acceptor: TlsAcceptor,
    handler: Handler,
    on_bound: impl FnOnce(),
) -> Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    on_bound();
    let label = handler.feed.label();
    info!(%bind_addr, label, "TLS syslog listener started");
    let mut clients = JoinSet::new();
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _=handler.sender.stopped()=>break,
            Some(joined)=clients.join_next(), if !clients.is_empty()=>{
                joined?;
                continue;
            }
            result=listener.accept(), if clients.len()<MAX_CONNECTIONS=>result?,
        };
        let acceptor = acceptor.clone();
        let handler = handler.clone();
        clients.spawn(async move {
            let _ = stream.set_nodelay(true);
            let handshake = tokio::select! {
                biased;
                _=handler.sender.stopped()=>return,
                result=tokio::time::timeout(HANDSHAKE_TIMEOUT,acceptor.accept(stream))=>result,
            };
            match handshake {
                Ok(Ok(stream)) => {
                    info!(%peer,label,"TLS client connected");
                    if let Err(err) = handle_tls_client(stream, handler.sender.intake(), |msg| {
                        handler.dispatch(msg)
                    })
                    .await
                    {
                        warn!(%peer,label,error=%err,"TLS client error");
                    }
                }
                Ok(Err(err)) => warn!(%peer,label,error=%err,"TLS handshake failed"),
                Err(_) => warn!(%peer,label,"TLS handshake timeout"),
            }
        });
    }
    drop(listener);
    while let Some(joined) = clients.join_next().await {
        joined?;
    }
    Ok(())
}

/// Read exactly one frame. Do not fetch the next length while the handler
/// is waiting for capacity. Only an incomplete read can be cancelled.
async fn handle_tls_client<S, F, Fut>(mut stream: S, intake: &Intake, mut handler: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<String>>>,
{
    loop {
        let frame = tokio::select! {
            biased;
            _=intake.stopped()=>return Ok(()),
            frame=read_frame(&mut stream)=>frame?,
        };
        let Some(msg) = frame else { return Ok(()) };
        if let Some(ack) = handler(msg).await? {
            tokio::time::timeout(Duration::from_secs(5), async {
                stream.write_all(ack.as_bytes()).await?;
                stream.flush().await
            })
            .await
            .context("commit receipt write timed out")??;
        }
    }
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<String>> {
    let mut first = [0_u8; 1];
    if stream.read(&mut first).await? == 0 {
        return Ok(None);
    }
    // The existing agent may append a newline, including in another TLS record.
    if first[0] == b'\n' && stream.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let read = async {
        let mut byte = first[0];
        let mut len = 0;
        anyhow::ensure!((b'1'..=b'9').contains(&byte), "Invalid TLS frame length");
        while byte != b' ' {
            anyhow::ensure!(byte.is_ascii_digit(), "Invalid TLS frame length");
            len = len * 10 + usize::from(byte - b'0');
            anyhow::ensure!(
                len <= MAX_FRAME_SIZE,
                "TLS frame declared size exceeds max {MAX_FRAME_SIZE}"
            );
            byte = stream.read_u8().await?;
        }
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes).await?;
        Ok(Some(String::from_utf8(bytes)?))
    };
    tokio::time::timeout(FRAME_READ_TIMEOUT, read)
        .await
        .context("TLS frame read timeout")?
}

/// Loads PEM certificates from a file.
fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .with_context(|| format!("parsing certs: {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing certs: {}", path.display()))
}

/// Loads a PEM private key from a file.
fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::pem_file_iter(path)
        .with_context(|| format!("parsing key: {}", path.display()))?
        .next()
        .transpose()
        .with_context(|| format!("parsing key: {}", path.display()))?
        .with_context(|| format!("no key found in: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{duplex, AsyncWriteExt};

    #[tokio::test]
    async fn test_handle_tls_client_rejects_oversized_declared_frame() {
        let (mut client, server) = duplex(256);
        client
            .write_all(format!("{} ", MAX_FRAME_SIZE + 1).as_bytes())
            .await
            .unwrap();
        let error = handle_tls_client(server, &Intake::default(), |_| async {
            panic!("unexpected frame")
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("exceeds max"));
    }

    #[tokio::test]
    async fn test_handle_tls_client_times_out_on_incomplete_frame() {
        let (mut client, server) = duplex(256);
        client.write_all(b"10 hello").await.unwrap();
        let error = handle_tls_client(server, &Intake::default(), |_| async {
            panic!("unexpected frame")
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("timeout"));
    }

    #[tokio::test]
    async fn full_queue_holds_one_frame_and_preserves_wire_order() {
        let (mut client, server) = duplex(128);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let intake = Arc::new(Intake::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let stop = intake.clone();
        let task = tokio::spawn(async move {
            handle_tls_client(server, &stop, move |msg| {
                count.fetch_add(1, Ordering::Relaxed);
                let tx = tx.clone();
                async move {
                    tx.send(msg).await.unwrap();
                    Ok(None)
                }
            })
            .await
        });
        client.write_all(b"1 A\n1 B1 C1 D").await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(rx.recv().await.unwrap(), "A");
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        intake.stop();
        assert_eq!(rx.recv().await.unwrap(), "B");
        assert_eq!(rx.recv().await.unwrap(), "C");
        task.await.unwrap().unwrap();
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn idle_and_partial_clients_release_on_stop() {
        for data in [b"".as_slice(), b"100 still reading", b"1 A\n"] {
            let (mut client, server) = duplex(128);
            client.write_all(data).await.unwrap();
            let intake = Arc::new(Intake::default());
            let stop = intake.clone();
            let task = tokio::spawn(async move {
                handle_tls_client(server, &stop, |_| async { Ok(None) }).await
            });
            tokio::task::yield_now().await;
            intake.stop();
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn exact_max_with_framing_and_bad_next_prefix() {
        let mut bytes = format!("{MAX_FRAME_SIZE} ").into_bytes();
        bytes.resize(bytes.len() + MAX_FRAME_SIZE, b'x');
        bytes.extend_from_slice(b"9999999999999999999999999999 ");
        let mut data = &bytes[..];
        assert_eq!(
            read_frame(&mut data).await.unwrap().unwrap().len(),
            MAX_FRAME_SIZE
        );
        assert!(read_frame(&mut data).await.is_err());
    }
    #[tokio::test]
    async fn dispatch_waits_for_commit_and_never_acknowledges_invalid_input() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let handler = Handler {
            feed: Feed::Ad,
            db: Arc::new(trueid_common::db::init_db("sqlite::memory:").await.unwrap()),
            stats: Arc::default(),
            sender: EventSender::engine(tx, Arc::default()),
        };
        let id = "0123456789abcdef0123456789abcdef";
        let payload = trueid_common::windows::Observation {
            kind: trueid_common::windows::Kind::Ad,
            agent: "dc".into(),
            event_id: Some(4625),
            record_id: Some(1),
            source_time: Some(chrono::Utc::now()),
            status: None,
            ip: "192.0.2.77".into(),
            user: "fixture".into(),
            raw_user: None,
            dhcp_audit: false,
            mac: None,
            port: None,
            lease_seconds: None,
        }
        .encode()
        .unwrap();
        let msg = format!("{DELIVERY_PREFIX}{id} {payload}");
        for invalid in [
            msg.replace(id, "bad"),
            msg.replace("192.0.2.77", "-"),
            format!("{DELIVERY_PREFIX}{id} TrueID-Agent: HEARTBEAT"),
        ] {
            assert!(handler.dispatch(invalid).await.is_err());
            assert!(rx.try_recv().is_err());
        }
        assert!(Handler {
            feed: Feed::Dhcp,
            ..handler.clone()
        }
        .dispatch(msg.clone())
        .await
        .is_err());
        for success in [false, true] {
            let dispatch = handler.dispatch(msg.clone());
            tokio::pin!(dispatch);
            let input = tokio::select! {
                input=rx.recv()=>input.unwrap(),
                _=&mut dispatch=>panic!("completed before commit"),
            };
            assert_eq!(input.event.raw_data, payload);
            let receipt = input.receipt.unwrap();
            assert_eq!(receipt.id, id);
            if success {
                receipt.committed.send(()).unwrap();
                assert_eq!(dispatch.await.unwrap().unwrap(), acknowledgement(id));
            } else {
                drop(receipt);
                assert!(dispatch.await.is_err());
            }
        }
        assert!(handler.dispatch(payload).await.unwrap().is_none());
        assert!(rx.recv().await.unwrap().receipt.is_none());
    }
}

//! Listener availability is independent of the time of the last event.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::{AbortHandle, JoinSet};
use trueid_common::intake::Intake;
use trueid_common::model::AdapterStatus;

struct Listener {
    name: &'static str,
    bound: Arc<AtomicBool>,
    task: AbortHandle,
}

impl Listener {
    fn available(&self) -> bool {
        self.bound.load(Ordering::Acquire) && !self.task.is_finished()
    }
}

#[derive(Default)]
pub(crate) struct Readiness {
    listeners: Vec<Listener>,
    pub intake: Arc<Intake>,
    producers: JoinSet<()>,
    workers: Vec<AbortHandle>,
    tls_required: bool,
}

impl Readiness {
    pub fn new(tls_required: bool, workers: Vec<AbortHandle>, intake: Arc<Intake>) -> Self {
        Self {
            workers,
            tls_required,
            intake,
            ..Self::default()
        }
    }

    /// Retry after a bind or receive error. A cancelled or panicked task
    /// invalidates its signal even if it never reached the end of the loop.
    pub fn listen<F, Fut>(&mut self, name: &'static str, mut run: F)
    where
        F: FnMut(Box<dyn FnOnce() + Send>) -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let bound = Arc::new(AtomicBool::new(false));
        let flag = bound.clone();
        let intake = self.intake.clone();
        let task = self.producers.spawn(async move {
            while !intake.is_stopping() {
                let signal = flag.clone();
                let result = run(Box::new(move || signal.store(true, Ordering::Release))).await;
                flag.store(false, Ordering::Release);
                if intake.is_stopping() {
                    break;
                }
                tracing::warn!(name, ?result, "Listener stopped, retrying in 2 seconds");
                tokio::select! {
                    _=intake.stopped()=>break,
                    _=tokio::time::sleep(Duration::from_secs(2))=>{},
                }
            }
        });
        self.listeners.push(Listener { name, bound, task });
    }

    fn available(&self, name: &str) -> bool {
        self.listeners
            .iter()
            .any(|listener| listener.name == name && listener.available())
    }

    pub fn ready(&self) -> bool {
        !self.intake.is_stopping()
            && !crate::SHUTDOWN.load(Ordering::SeqCst)
            && self.workers.iter().all(|task| !task.is_finished())
            && ["RADIUS", "AD Syslog", "DHCP Syslog", "VPN Syslog"]
                .iter()
                .all(|name| self.available(name))
            && (!self.tls_required || (self.available("AD TLS") && self.available("DHCP TLS")))
    }

    /// Keep a failed bind visible to authorized operators even after a
    /// periodic activity refresh or a late event from a former connection.
    pub fn annotate(&self, adapters: &mut [AdapterStatus]) {
        for adapter in adapters {
            if (self.tls_required || adapter.status != "disabled") && !self.available(&adapter.name)
            {
                adapter.status = "unavailable".into();
            }
        }
    }

    /// Move ownership to the shutdown supervisor, leaving only health
    /// observations in the shared HTTP state.
    pub fn take_producers(&mut self) -> JoinSet<()> {
        std::mem::take(&mut self.producers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn idle_sockets_count_but_missing_tls_or_a_stopped_worker_do_not() {
        let worker = tokio::spawn(std::future::pending::<()>());
        let mut state = Readiness::new(false, vec![worker.abort_handle()], Arc::default());
        for name in ["RADIUS", "AD Syslog", "DHCP Syslog", "VPN Syslog"] {
            state.listen(name, |bound| async move {
                bound();
                std::future::pending().await
            });
        }
        assert!(!state.ready());
        tokio::task::yield_now().await;
        assert!(state.ready());
        state.tls_required = true;
        assert!(!state.ready());
        for name in ["AD TLS", "DHCP TLS"] {
            state.listen(name, |bound| async move {
                bound();
                std::future::pending().await
            });
        }
        tokio::task::yield_now().await;
        assert!(state.ready());
        worker.abort();
        let _ = worker.await;
        assert!(!state.ready());
        state.take_producers().shutdown().await;
        tokio::task::yield_now().await;
        assert!(!state.available("AD TLS"));
    }

    #[tokio::test]
    async fn syslog_adapters_share_failure_retry_and_cooperative_stop() {
        use tokio::net::{TcpListener, UdpSocket};
        use trueid_common::intake::EventSender;
        for name in ["AD Syslog", "DHCP Syslog"] {
            let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = occupied.local_addr().unwrap();
            let mut state = Readiness::default();
            let (tx, _rx) = tokio::sync::mpsc::channel(1);
            let sender = EventSender::engine(tx, state.intake.clone());
            let (failed, mut attempts) = tokio::sync::mpsc::channel(2);
            for sibling in ["RADIUS", "AD Syslog", "DHCP Syslog", "VPN Syslog"] {
                if sibling == name {
                    continue;
                }
                let intake = state.intake.clone();
                state.listen(sibling, move |bound| {
                    let intake = intake.clone();
                    async move {
                        bound();
                        intake.stopped().await;
                        Ok(())
                    }
                });
            }
            state.listen(name, move |bound| {
                let sender = sender.clone();
                let failed = failed.clone();
                async move {
                    let result = if name == "AD Syslog" {
                        net_identity_adapter_ad_logs::AdLogsAdapter::new(addr, sender)
                            .run_with_ready(bound)
                            .await
                    } else {
                        net_identity_adapter_dhcp_logs::DhcpLogsAdapter::new(addr, sender)
                            .run_with_ready(bound)
                            .await
                    };
                    if result.is_err() {
                        failed.send(()).await.unwrap();
                    }
                    result
                }
            });
            tokio::time::timeout(Duration::from_secs(2), attempts.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(!state.ready() && !state.available(name));
            drop(occupied);
            tokio::time::timeout(Duration::from_secs(6), async {
                while !state.ready() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            assert!(UdpSocket::bind(addr).await.is_err());
            state.intake.stop();
            assert!(!state.ready());
            let mut jobs = state.take_producers();
            tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(done) = jobs.join_next().await {
                    done.unwrap();
                }
            })
            .await
            .unwrap();
            assert!(!state.available(name));
            drop(UdpSocket::bind(addr).await.unwrap());
            if name == "AD Syslog" {
                drop(TcpListener::bind(addr).await.unwrap());
            }
        }
    }

    #[tokio::test]
    async fn ad_requires_tcp_and_udp_and_retries_after_a_bind_failure() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let (sender, _rx) = tokio::sync::mpsc::channel(1);
        let mut state = Readiness::default();
        let (attempt, mut attempted) = tokio::sync::mpsc::channel(2);
        state.listen("AD Syslog", move |bound| {
            let ad = net_identity_adapter_ad_logs::AdLogsAdapter::new(addr, sender.clone());
            let attempt = attempt.clone();
            async move {
                let result = ad.run_with_ready(bound).await;
                attempt.send(()).await.unwrap();
                result
            }
        });
        tokio::time::timeout(Duration::from_secs(1), attempted.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!state.available("AD Syslog"));
        // The surviving UDP task must not be detached.
        drop(tokio::net::UdpSocket::bind(addr).await.unwrap());
        drop(tcp);
        tokio::time::timeout(Duration::from_secs(4), async {
            while !state.available("AD Syslog") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        state.take_producers().shutdown().await;
    }
}

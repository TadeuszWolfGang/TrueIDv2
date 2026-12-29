//! Shared admission boundary for the engine's network adapters.
//! A parsed event belongs to the engine as soon as its send starts, even
//! while the producer is waiting for one of the bounded queue slots.
use crate::model::IdentityEvent;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

#[derive(Default)]
pub struct Intake {
    stop: watch::Sender<bool>,
    received: AtomicU64,
    enqueued: AtomicU64,
    started: AtomicU64,
    committed: AtomicU64,
    failed: AtomicU64,
    heartbeats: AtomicU64,
    heartbeat_saved: AtomicU64,
    heartbeat_failed: AtomicU64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub received: u64,
    pub waiting: u64,
    pub queued: u64,
    pub in_flight: u64,
    pub committed: u64,
    pub failed: u64,
    pub heartbeat_pending: u64,
    pub heartbeat_saved: u64,
    pub heartbeat_failed: u64,
}

impl Counts {
    pub fn remaining(&self) -> u64 {
        self.waiting + self.queued + self.in_flight + self.heartbeat_pending
    }
}

impl Intake {
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    pub fn is_stopping(&self) -> bool {
        *self.stop.borrow()
    }

    /// Safe even for a reader that starts after the signal.
    pub async fn stopped(&self) {
        let _ = self.stop.subscribe().wait_for(|flag| *flag).await;
    }

    pub fn started(&self) {
        self.started.fetch_add(1, Relaxed);
    }

    pub fn finished(&self, success: bool) {
        let counter = if success {
            &self.committed
        } else {
            &self.failed
        };
        counter.fetch_add(1, Relaxed);
    }

    pub fn heartbeat_started(&self) {
        self.heartbeats.fetch_add(1, Relaxed);
    }

    pub fn heartbeat_finished(&self, success: bool) {
        let counter = if success {
            &self.heartbeat_saved
        } else {
            &self.heartbeat_failed
        };
        counter.fetch_add(1, Relaxed);
    }

    /// Live readings can straddle queue transitions. The shutdown snapshot
    /// is taken after joining producers and the single consumer.
    pub fn counts(&self) -> Counts {
        let received = self.received.load(Relaxed);
        let enqueued = self.enqueued.load(Relaxed);
        let started = self.started.load(Relaxed);
        let committed = self.committed.load(Relaxed);
        let failed = self.failed.load(Relaxed);
        let heartbeat_saved = self.heartbeat_saved.load(Relaxed);
        let heartbeat_failed = self.heartbeat_failed.load(Relaxed);
        Counts {
            received,
            committed,
            failed,
            waiting: received.saturating_sub(enqueued),
            queued: enqueued.saturating_sub(started),
            in_flight: started.saturating_sub(committed + failed),
            heartbeat_pending: self
                .heartbeats
                .load(Relaxed)
                .saturating_sub(heartbeat_saved + heartbeat_failed),
            heartbeat_saved,
            heartbeat_failed,
        }
    }
}

#[derive(Debug)]
pub struct NetworkEvent {
    pub event: IdentityEvent,
    pub windows: Option<Box<crate::windows::Observation>>,
    pub receipt: Option<CommitReceipt>,
}

/// Dropping the sender without a signal leaves the delivery unacknowledged.
#[derive(Debug)]
pub struct CommitReceipt {
    pub id: String,
    pub committed: tokio::sync::oneshot::Sender<()>,
}

#[derive(Clone)]
enum Destination {
    Adapter(mpsc::Sender<IdentityEvent>),
    Engine(mpsc::Sender<NetworkEvent>),
}

#[derive(Clone)]
pub struct EventSender {
    tx: Destination,
    intake: Arc<Intake>,
}

impl From<mpsc::Sender<IdentityEvent>> for EventSender {
    fn from(tx: mpsc::Sender<IdentityEvent>) -> Self {
        Self::new(tx, Arc::default())
    }
}

impl EventSender {
    pub fn new(tx: mpsc::Sender<IdentityEvent>, intake: Arc<Intake>) -> Self {
        Self {
            tx: Destination::Adapter(tx),
            intake,
        }
    }

    pub fn engine(tx: mpsc::Sender<NetworkEvent>, intake: Arc<Intake>) -> Self {
        Self {
            tx: Destination::Engine(tx),
            intake,
        }
    }

    pub fn intake(&self) -> &Intake {
        &self.intake
    }

    pub async fn stopped(&self) {
        self.intake.stopped().await;
    }

    /// Stop interrupts socket reads, never a send already in progress.
    pub async fn send(
        &self,
        event: IdentityEvent,
    ) -> Result<(), mpsc::error::SendError<IdentityEvent>> {
        self.submit(NetworkEvent {
            event,
            windows: None,
            receipt: None,
        })
        .await
    }

    pub async fn submit(
        &self,
        input: NetworkEvent,
    ) -> Result<(), mpsc::error::SendError<IdentityEvent>> {
        self.intake.received.fetch_add(1, Relaxed);
        match &self.tx {
            Destination::Engine(tx) => tx
                .send(input)
                .await
                .map_err(|e| mpsc::error::SendError(e.0.event))?,
            Destination::Adapter(tx) if input.windows.is_none() && input.receipt.is_none() => {
                tx.send(input.event).await?
            }
            Destination::Adapter(_) => return Err(mpsc::error::SendError(input.event)),
        }
        self.intake.enqueued.fetch_add(1, Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SourceType;

    #[tokio::test]
    async fn stop_does_not_cancel_an_accepted_send_or_hide_a_failed_write() {
        let intake = Arc::new(Intake::default());
        let (tx, mut rx) = mpsc::channel(1);
        let sender = EventSender::new(tx, intake.clone());
        let event = IdentityEvent {
            source: SourceType::AdLog,
            ip: "192.0.2.1".parse().unwrap(),
            user: "fixture".into(),
            timestamp: chrono::Utc::now(),
            raw_data: String::new(),
            mac: None,
            confidence_score: 90,
        };
        sender.send(event.clone()).await.unwrap();
        let pending = tokio::spawn(async move { sender.send(event).await.unwrap() });
        tokio::task::yield_now().await;
        intake.heartbeat_started();
        intake.stop();
        intake.stopped().await;
        assert_eq!(intake.counts().waiting, 1);
        assert_eq!(intake.counts().remaining(), 3);
        rx.recv().await.unwrap();
        intake.started();
        pending.await.unwrap();
        assert_eq!(intake.counts().in_flight, 1);
        assert_eq!(intake.counts().queued, 1);
        intake.finished(false);
        intake.heartbeat_finished(false);
        rx.recv().await.unwrap();
        intake.started();
        intake.finished(true);
        assert!(rx.recv().await.is_none());
        assert_eq!(
            intake.counts(),
            Counts {
                received: 2,
                failed: 1,
                committed: 1,
                heartbeat_failed: 1,
                ..Counts::default()
            }
        );
    }
}

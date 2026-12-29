//! One accounting boundary shared by both Event Log subscriptions.
//! An admission lives through parsing, queueing and the engine's commit receipt.
use std::sync::{Arc, Mutex};

pub const MAX_XML_BYTES: u32 = 128 * 1024;
pub const MAX_RAW_SLOTS: usize = 32;
pub const MAX_EVENTS: usize = 1024;

#[derive(Default, Debug, Copy, Clone)]
pub struct Counts {
    pub received: u64,
    pub pending: u64,
    pub sent: u64,
    pub dropped: u64,
    pub retries: u64,
    pub peak_pending: u64,
}

pub struct SenderStats {
    cap: u64,
    counts: Mutex<Counts>,
}

impl SenderStats {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.min(MAX_EVENTS) as u64,
            counts: Mutex::default(),
        }
    }
    pub fn snapshot(&self) -> Counts {
        *self.counts.lock().unwrap()
    }
    /// Full sources keep their cursor on the next record. A stalled poll
    /// must neither count that record as received nor charge it as a drop.
    pub fn try_admit(self: &Arc<Self>) -> Option<Ticket> {
        let mut c = self.counts.lock().unwrap();
        if c.pending >= self.cap {
            return None;
        }
        c.received += 1;
        c.pending += 1;
        c.peak_pending = c.peak_pending.max(c.pending);
        Some(Ticket {
            stats: self.clone(),
            sent: false,
        })
    }
}

pub struct Ticket {
    stats: Arc<SenderStats>,
    sent: bool,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let mut c = self.stats.counts.lock().unwrap();
        c.pending -= 1;
        if self.sent {
            c.sent += 1;
        } else {
            c.dropped += 1;
        }
    }
}

pub struct PendingDelivery {
    pub bytes: Vec<u8>,
    pub(crate) id: String,
}

pub struct Frame {
    pub(crate) bytes: Vec<u8>,
    delivery: Option<(String, Ticket)>,
}

impl Frame {
    pub fn observation(message: PendingDelivery, ticket: Ticket) -> Self {
        Self {
            bytes: message.bytes,
            delivery: Some((message.id, ticket)),
        }
    }
    pub fn heartbeat(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            delivery: None,
        }
    }
    pub(crate) fn retry(&self) {
        if let Some((_, t)) = &self.delivery {
            t.stats.counts.lock().unwrap().retries += 1;
        }
    }
    pub(crate) fn written(mut self) {
        if let Some((_, t)) = self.delivery.as_mut() {
            t.sent = true;
        }
    }
    pub(crate) fn delivery_id(&self) -> Option<&str> {
        self.delivery.as_ref().map(|(id, _)| id.as_str())
    }
}

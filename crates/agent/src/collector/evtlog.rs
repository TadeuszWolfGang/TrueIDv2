//! Resume Windows Event Log subscriptions from durable, per-channel bookmarks.

mod imp {
    use crate::transport::buffer::{SenderStats, Ticket, MAX_XML_BYTES};
    use anyhow::{anyhow, Result};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc;
    use tracing::{error, info};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::EventLog::*;

    type RawRecord = (String, Ticket, String);

    struct Context {
        tx: Mutex<Option<mpsc::Sender<RawRecord>>>,
        stats: Arc<SenderStats>,
        stopping: AtomicBool,
    }

    impl Context {
        fn new(tx: mpsc::Sender<RawRecord>, stats: Arc<SenderStats>) -> Self {
            Self {
                tx: Mutex::new(Some(tx)),
                stats,
                stopping: AtomicBool::new(false),
            }
        }

        fn fail(&self) {
            // Stop the reader at the last committed bookmark. The consumer
            // sees EOF after any earlier, valid events have been drained.
            self.stopping.store(true, Ordering::Release);
            self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        }

        // The Event Log owns the event until this callback returns. Wait on
        // its worker thread, before rendering, without blocking a Tokio worker
        // or holding a shared ticket while the raw queue is full.
        fn wait_for_capacity<'a>(
            &self,
            tx: &'a mpsc::Sender<RawRecord>,
            mut pause: impl FnMut(),
        ) -> Option<(mpsc::Permit<'a, RawRecord>, Ticket)> {
            while !self.stopping.load(Ordering::Acquire) {
                match tx.try_reserve() {
                    Ok(slot) => {
                        if let Some(ticket) = self.stats.try_admit() {
                            return Some((slot, ticket));
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return None,
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
                // A blocking send could wait forever during service shutdown.
                pause();
            }
            None
        }

        fn deliver(&self, event: EVT_HANDLE) -> Result<()> {
            // Keep each bookmark and its XML together up to the consumer's
            // single ordered transaction. Callback handles are borrowed.
            let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.as_ref() {
                let pause = || std::thread::sleep(Duration::from_millis(10));
                if let Some((slot, ticket)) = self.wait_for_capacity(tx, pause) {
                    let xml = render_xml(event, EvtRenderEventXml.0)?;
                    slot.send((xml, ticket, bookmark_for(event)?));
                }
            }
            Ok(())
        }
    }

    pub struct Subscription {
        handle: EVT_HANDLE,
        context: *mut Context,
    }
    impl Drop for Subscription {
        fn drop(&mut self) {
            // EvtClose waits for callbacks. Keep the context alive if the
            // provider cannot confirm that the subscription has stopped.
            unsafe {
                (*self.context).stopping.store(true, Ordering::Release);
                if EvtClose(self.handle).is_ok() {
                    drop(Box::from_raw(self.context));
                }
            }
        }
    }

    // Only query, EvtNext and bookmark handles are owned here. Windows owns
    // the event passed to subscription_callback until the callback returns.
    struct OwnedEvent(EVT_HANDLE);

    impl Drop for OwnedEvent {
        fn drop(&mut self) {
            let _ = unsafe { EvtClose(self.0) };
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn bookmark_for(event: EVT_HANDLE) -> Result<String> {
        let bookmark = OwnedEvent(unsafe { EvtCreateBookmark(PCWSTR::null())? });
        unsafe { EvtUpdateBookmark(bookmark.0, event)? };
        render_xml(bookmark.0, EvtRenderBookmark.0)
    }

    /// Capture the first-run boundary. Persist this before subscribing, so a
    /// crash before the first matching event cannot move the boundary forward.
    /// An empty result means there was no matching event at initialization.
    pub fn latest_bookmark(channel: &str, query: &str) -> Result<String> {
        let channel_wide = wide(channel);
        let query_wide = wide(query);
        let set = OwnedEvent(
            unsafe {
                EvtQuery(
                    None,
                    PCWSTR(channel_wide.as_ptr()),
                    PCWSTR(query_wide.as_ptr()),
                    EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
                )
            }
            .map_err(|e| anyhow!("EvtQuery failed on {channel}: {e}"))?,
        );
        let mut events = [0isize; 1];
        let mut count = 0;
        if let Err(e) = unsafe { EvtNext(set.0, &mut events, 10_000, 0, &mut count) } {
            if e.code().0 as u32 == (0x8007_0000 | ERROR_NO_MORE_ITEMS.0) {
                return Ok(String::new());
            }
            return Err(anyhow!("EvtNext failed on {channel}: {e}"));
        }
        anyhow::ensure!(count == 1, "Missing baseline event on {channel}");
        let event = OwnedEvent(EVT_HANDLE(events[0]));
        bookmark_for(event.0)
    }

    /// Resume strictly after the last committed event. An initially empty
    /// result starts at the oldest match, including any from agent downtime.
    /// Only callers without a durable cursor should request future events.
    pub fn subscribe(
        channel: &str,
        query: &str,
        tx: mpsc::Sender<RawRecord>,
        stats: Arc<SenderStats>,
        bookmark: Option<&str>,
    ) -> Result<Subscription> {
        let channel_wide = wide(channel);
        let query_wide = wide(query);
        let (origin, saved) = match bookmark {
            None => (EvtSubscribeToFutureEvents, None),
            Some("") => (EvtSubscribeStartAtOldestRecord, None),
            Some(xml) => {
                anyhow::ensure!(!xml.contains('\0'), "Invalid bookmark on {channel}");
                let xml = wide(xml);
                let saved = unsafe { EvtCreateBookmark(PCWSTR(xml.as_ptr())) }
                    .map_err(|e| anyhow!("Invalid bookmark on {channel}: {e}"))?;
                (EvtSubscribeStartAfterBookmark, Some(OwnedEvent(saved)))
            }
        };
        let context = Box::into_raw(Box::new(Context::new(tx, stats)));

        let handle = unsafe {
            EvtSubscribe(
                None,
                None,
                PCWSTR(channel_wide.as_ptr()),
                PCWSTR(query_wide.as_ptr()),
                saved.as_ref().map(|handle| handle.0),
                Some(context as *const core::ffi::c_void),
                Some(subscription_callback),
                origin.0 | EvtSubscribeStrict.0,
            )
        }
        .map_err(|e| {
            unsafe {
                drop(Box::from_raw(context));
            }
            anyhow!("EvtSubscribe failed on {channel}, check log retention and bookmark: {e}")
        })?;

        info!(channel, "Subscribed to event log");
        Ok(Subscription { handle, context })
    }

    /// System callback invoked by Windows for each matching event.
    unsafe extern "system" fn subscription_callback(
        action: EVT_SUBSCRIBE_NOTIFY_ACTION,
        context: *const core::ffi::c_void,
        event: EVT_HANDLE,
    ) -> u32 {
        if context.is_null() {
            return 0;
        }
        let ctx = unsafe { &*context.cast::<Context>() };
        // Never unwind through the Windows callback boundary.
        if std::panic::catch_unwind(|| {
            if action != EvtSubscribeActionDeliver {
                // In an error notification the handle contains a Win32 error.
                // In particular, never skip past ERROR_EVT_QUERY_RESULT_STALE.
                ctx.fail();
                error!(
                    win32_error = event.0 as u32,
                    "Event Log subscription failed, records may be missing"
                );
            } else if let Err(err) = ctx.deliver(event) {
                ctx.fail();
                error!(error = %err, "Event Log record or bookmark could not be read");
            }
        })
        .is_err()
        {
            ctx.fail();
        }
        0
    }

    fn render_xml(event: EVT_HANDLE, flags: u32) -> Result<String> {
        let mut buf_size: u32 = 0;
        let mut prop_count: u32 = 0;

        // First call to get required buffer size.
        let _ = unsafe { EvtRender(None, event, flags, 0, None, &mut buf_size, &mut prop_count) };

        anyhow::ensure!(
            buf_size > 0 && buf_size <= MAX_XML_BYTES && buf_size.is_multiple_of(2),
            "Invalid Event Log record size"
        );
        let mut buffer = vec![0u16; (buf_size as usize) / 2];
        unsafe {
            EvtRender(
                None,
                event,
                flags,
                buf_size,
                Some(buffer.as_mut_ptr() as *mut _),
                &mut buf_size,
                &mut prop_count,
            )
        }
        .map_err(|e| anyhow!("EvtRender failed: {}", e))?;

        let xml = String::from_utf16(&buffer)?;
        let xml = xml.trim_end_matches('\0');
        anyhow::ensure!(!xml.is_empty(), "Empty Event Log XML");
        Ok(xml.to_owned())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn raw_queue_and_shared_limit_resume_without_counting_retries() {
            let (tx, _rx) = mpsc::channel(1);
            let ctx = Context::new(tx.clone(), Arc::new(SenderStats::new(1)));
            let mut raw = Some(tx.try_reserve().unwrap());
            let mut pending = None;
            let mut waits = 0;
            let (_slot, _ticket) = ctx
                .wait_for_capacity(&tx, || {
                    waits += 1;
                    match waits {
                        1 => {
                            assert_eq!(ctx.stats.snapshot().received, 0);
                            drop(raw.take());
                            pending = ctx.stats.try_admit();
                        }
                        2 => {
                            let counts = ctx.stats.snapshot();
                            assert_eq!((counts.received, counts.dropped), (1, 0));
                            drop(pending.take());
                        }
                        _ => panic!("callback failed to resume"),
                    }
                })
                .unwrap();
            let counts = ctx.stats.snapshot();
            assert_eq!((waits, counts.received, counts.pending), (2, 2, 1));
        }

        #[test]
        fn shutdown_and_closed_receiver_interrupt_waits() {
            let (tx, rx) = mpsc::channel(1);
            let ctx = Context::new(tx.clone(), Arc::new(SenderStats::new(1)));
            let slot = tx.try_reserve().unwrap();
            assert!(ctx
                .wait_for_capacity(&tx, || assert!(!ctx.stopping.swap(true, Ordering::AcqRel)))
                .is_none());
            ctx.stopping.store(false, Ordering::Release);
            drop(slot);
            drop(rx);
            assert!(ctx
                .wait_for_capacity(&tx, || panic!("receiver closed"))
                .is_none());
            assert_eq!(ctx.stats.snapshot().received, 0);
        }

        #[test]
        fn stale_log_ends_the_stream_instead_of_skipping_a_gap() {
            use windows::Win32::Foundation::ERROR_EVT_QUERY_RESULT_STALE;
            let (tx, mut rx) = mpsc::channel(1);
            let ctx = Context::new(tx, Arc::new(SenderStats::new(1)));
            unsafe {
                subscription_callback(
                    EvtSubscribeActionError,
                    std::ptr::from_ref(&ctx).cast(),
                    EVT_HANDLE(ERROR_EVT_QUERY_RESULT_STALE.0 as isize),
                );
            }
            assert!(ctx.stopping.load(Ordering::Acquire));
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected)
            ));
            assert_eq!(ctx.stats.snapshot().received, 0);
        }

        #[test]
        fn native_baseline_can_resume_application_log() {
            let query = r#"<QueryList><Query Id="0" Path="Application"><Select Path="Application">*</Select></Query></QueryList>"#;
            let cursor = latest_bookmark("Application", query).unwrap();
            let (tx, _rx) = mpsc::channel(1);
            let stats = Arc::new(SenderStats::new(1));
            let _subscription = subscribe("Application", query, tx, stats, Some(&cursor)).unwrap();
        }

        #[test]
        fn no_matching_records_yield_an_explicit_empty_baseline() {
            let query = "*[System[(EventID=1 and EventID=2)]]";
            let cursor = latest_bookmark("Application", query).unwrap();
            assert!(cursor.is_empty());
            let (tx, _rx) = mpsc::channel(1);
            let stats = Arc::new(SenderStats::new(1));
            let _subscription = subscribe("Application", query, tx, stats, Some(&cursor)).unwrap();
        }

        #[test]
        fn malformed_bookmark_does_not_fall_back_to_future_events() {
            let (tx, _rx) = mpsc::channel(1);
            let stats = Arc::new(SenderStats::new(1));
            assert!(subscribe("Application", "*", tx, stats, Some("\0invalid")).is_err());
        }
    }
}

pub use imp::{latest_bookmark, subscribe, Subscription};

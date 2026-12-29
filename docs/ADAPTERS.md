# Adapter lifecycle

The engine registers a listener factory with Readiness::listen. The factory
creates a fresh adapter for each attempt, using the same EventSender for the
lifetime of the engine intake. AD and DHCP expose run_with_ready. The existing
run entry point remains available when readiness reporting is unnecessary.

* Bind every required socket before calling the one-shot readiness callback.
  UDP alone is insufficient for the AD listener.
* Keep all listener futures owned by the adapter. Return the error when a
  required listener exits. The supervisor clears readiness, waits two seconds
  and creates a new instance unless intake is stopping.
* Forward events through EventSender. Stop taking new input when its stopped
  future resolves. Allow an accepted send to complete. Return from the run
  future and release all sockets. The supervisor owns and joins these tasks.

## Migrating a batch consumer

A workspace search found no implementations or callers of the legacy
net_identity_ingest::IngestAdapter trait. External proprietary users cannot be
enumerated from this checkout. The trait and its ingest signature remain
available but deprecated. Projects denying warnings can scope allow(deprecated)
to the old integration during migration.

For a new streaming consumer use the AD or DHCP constructor with a bounded
channel. Await run_with_ready and consume the receiver concurrently. For
engine integration provide an EventSender created with the shared Intake,
register the listener with Readiness and join it on shutdown. A batch producer
can keep fetching batches internally and submit each event to this channel.
Do not declare readiness until its source is available.

The shared test in apps/engine/src/readiness.rs reserves the port, observes
failure, releases it, waits for recovery and drains both listeners without
aborting them. A second test covers a partial AD bind with TCP unavailable.

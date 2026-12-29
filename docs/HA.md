# Single-host recovery and availability limits

## Supported topology

Run one engine and one web process against one local SQLite file on the same host.
Both processes write. Engine persists incoming events, sessions, retention and
delivery progress. Web persists accounts, authentication, settings and audit
entries. The dashboard also reads the shared database. The engine is the sole
migration owner in a deployed installation.

Use a filesystem with reliable SQLite advisory locks and durable writes. Keep
the directory writable by both services, including space for journal and
temporary files. Do not mount the database across hosts or let two engines
consume the same input. A second web server, replication agent, shared storage
and automatic promotion are outside the tested topology.

## Upgrade and validation

1. Take a verified online backup and retain the matching encryption key and
   service configuration separately. Record the last event ID and time.
2. Stop web and engine. Stage the complete release with its numbered SQL files.
3. Start engine alone. It upgrades the schema and checks the full ordered
   migration history, success flags and checksums. Inspect the startup entry
   for the actual journal mode, busy timeout in milliseconds and schema.
4. Wait for engine readiness. Start web. Web verifies the same history before
   opening the application database. Check /ready and perform a login and read.
   A web process with no database can still answer /health.
5. On a failed upgrade keep intake stopped and recover into a new volume or
   directory from the matching backup and release. Never run old code over a
   database already upgraded by a newer release.

The isolated authentication and Sycope test harnesses can bootstrap web on an
empty loopback fixture. TRUEID_EMPTY_WEB_FIXTURE must stay unset in deployments.

## Backup and outage drills

Follow [the deployment guide](DEPLOYMENT.md) for the applicable backup and
restore commands. Use the SQLite backup mechanism and validate integrity and
migration history. Copying a live main file alone can miss committed work.
The engine selects WAL by default on local database files. Web verifies that
choice before joining. Follow the [journal switch procedure](DEPLOYMENT.md#sqlite-journal-and-durability)
to opt out or revert. Long reads can delay checkpoint progress with WAL or
delay writers with DELETE. Check free disk space and the actual busy timeout
in both service logs. Record failed writes, lock waits, reader latency and
gaps in receipt IDs during drills.

For the concurrent writer, hot backup and crash drill, run
`TEST_REVISION=$(git rev-parse HEAD) bash scripts/test-rc.sh "$archive" ./new-wal-results wal`
with a trusted systemd archive built from that commit. The isolated test
stops its own engine after a receipt, verifies recovery before replay and
checks the restored snapshot and offline WAL/DELETE round trip. Only
`wal_runtime_pass` means the complete drill passed.

Use the 25 case of scripts/test-audit.sh with a release archive. It verifies
that standalone web leaves schema 1 unchanged, runs the engine upgrade twice,
backs up while writes continue, restarts on a separate restored file, checks
integrity, authenticates and reads the exact recovered high-water mark.
Measure RTO from outage to the first successful authenticated read and RPO
from outage back to the last recovered commit. Include provisioning and data
transfer time for a real host replacement. Repeat with representative load
and compare against the operator's agreed objectives before release.

## Failover is unqualified

The former two-minute recovery and one-second loss figures were estimates.
The single-host drill cannot validate standby promotion. No failover RTO or
RPO is promised. Before qualifying HA, test loss of the primary, fencing of
the old writer, replica currency, key availability, exactly one active engine,
downstream retries and a return to the original host. Document observed loss
and downtime and repeat the exercise under sustained traffic.

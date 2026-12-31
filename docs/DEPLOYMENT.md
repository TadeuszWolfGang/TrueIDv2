# Deployment Guide

## Reverse DNS before first start or upgrade

Read the [privacy policy](PRIVACY.md#automatic-reverse-dns) before starting
or restarting the engine. PTR queries can reveal internal addresses to
configured resolvers and upstream forwarders. Version 0.8.2 defaults to off,
including on unattended upgrades without a choice. Keep existing secrets.
Old cache and interval settings do not enable queries.

After checking resolver policy and authorization, set `TRUEID_REVERSE_DNS=true`
to opt in or `TRUEID_REVERSE_DNS=false` to opt out. Use one entry in the
project's private `.env` for Docker or `/opt/trueid/.env` for systemd.
Apply a change to an existing installation with the appropriate command.

- Docker Compose — `unset TRUEID_REVERSE_DNS` to avoid a shell override,
  then `docker compose up -d --force-recreate engine`.
- systemd — `systemctl restart trueid-engine.service`.

## Docker Quick Start

Use Docker Compose, Make, OpenSSL, Python 3 and curl. Start in the repository
directory. These steps generate credentials for a **new** installation.
Keep the terminal private and never paste the generated output into a ticket.

```bash
umask 077
cp .env.example .env
make secrets
```

In `.env` replace the matching empty assignments, including `TRUEID_ADMIN_PASS`.
**Match `RADIUS_SECRET` on both sides.** If the RADIUS accounting device
already has a shared secret, put that value in TrueID. For a new device
configure the generated value on the device as well as in TrueID. The
device should send accounting to the engine on UDP 1813 by default.
Compose rejects an empty value before startup. The engine also rejects
the default value `secret`.

```bash
make docker-build
make docker-up
docker compose ps
make check
```

The default dashboard is at `http://127.0.0.1:3000` on the Docker host.
For remote access, choose an HTTPS profile before starting the services.
Sign in as `admin`, change the initial password, then clear `TRUEID_ADMIN_PASS`
and recreate web. Use the profile-specific check below for HTTPS.

### Verify the runtime image

The Linux containers for `arm64` and `amd64` use a minimal filesystem built
from Ubuntu 24.04 LTS packages. The engine and web processes run as UID and
GID 65532. The image contains the dynamic loader, libc, libm, libgcc, CA
certificates, time zones and package metadata. TLS uses rustls. The runtime
has no shell or package manager. Use `docker compose build --pull --no-cache`
to refresh the runtime packages and rescan the resulting images before deployment.

Run `CONTAINER_RUNTIME=docker bash scripts/docker-smoke-test.sh IMAGE` against
each release image. The test starts a temporary engine with its own database.
When scanning the image, verify that the scanner identifies Ubuntu 24.04
and inventories `base-files`, `libc6`, `libgcc-s1`, `ca-certificates` and
`tzdata`. An unsupported OS or empty inventory leaves the scan incomplete.
The [Ubuntu fix for CVE-2026-146838](https://ubuntu.com/security/CVE-2026-146838)
requires `libc6` version `2.39-0ubuntu8.14` or later on this release.
The systemd packages use the host's runtime libraries. Apply OS updates
separately on those hosts.

## systemd installation

### Build and transfer

On the build machine run `make package-systemd` with Docker BuildKit and Make.
The output is `dist/trueid-systemd-linux-<arch>.tar.gz` for the builder's
Linux architecture. Match `arm64` to aarch64 and `amd64` to x86_64.
Transfer the trusted archive over a protected channel and compare its SHA-256
with the builder's copy. The installation includes binaries, the web assets,
numbered SQL migrations, systemd units and maintenance scripts. The server
needs neither Rust nor Docker. The following steps were tested on Debian 13.

### Install and configure

Run the following as root on the server. Substitute your archive name.

```bash
apt-get update
apt-get install -y sqlite3 openssl gzip curl
tar -xzf trueid-systemd-linux-arm64.tar.gz
./trueid-systemd/install.sh
/opt/trueid/current/scripts/generate-secrets.sh
```

For a new installation, privately copy the generated assignments into the
matching entries in `/opt/trueid/.env`. Do not replace the rest of the file.
Use the **same `RADIUS_SECRET` as the accounting device**. If it already
has a secret, use that existing value instead of the generated candidate.
The [native template](../deploy/systemd/trueid.env.example) is a systemd
`EnvironmentFile` read by the service manager. Keep it root-owned and mode
0600. The services run as `trueid`.

| Purpose | Installed location or address |
|---|---|
| Current release | `/opt/trueid/current` pointing into `/opt/trueid/releases` |
| Migrations and static files | `/opt/trueid/current/migrations` and `/opt/trueid/current/assets` |
| SQLite database | `/opt/trueid/data/net-identity.db` |
| Backup destination | `/opt/trueid/backups` |
| Private engine API | `http://127.0.0.1:8080` |
| Dashboard | `http://127.0.0.1:3000` |

### Validate and start

```bash
systemctl start trueid-check.service
systemctl enable --now trueid-engine.service trueid-web.service trueid-backup.timer
/opt/trueid/current/bin/trueid --url http://127.0.0.1:3000 health
curl -fsS http://127.0.0.1:3000/ready
```

The check verifies the service environment, private data directories, local
addresses and installed files. Both processes repeat the check before startup.
The [single-host recovery guide](HA.md) describes the two writers, locking and upgrade order.
The engine applies migrations and must report readiness before systemd starts
web. If the check fails, inspect `journalctl -u trueid-check -u trueid-engine
-u trueid-web -n 50`, correct the named setting and rerun the check. After
repeated failed starts, run `systemctl reset-failed trueid-engine trueid-web`
before retrying. Keep the engine API private. Use a local HTTPS reverse proxy
or an SSH tunnel to reach the dashboard from another machine.

Sign in as `admin`, change the initial password and remove `TRUEID_ADMIN_PASS`
from the environment file. Test a service restart and an online backup.

```bash
systemctl restart trueid-engine trueid-web
/opt/trueid/current/bin/trueid --url http://127.0.0.1:3000 health
systemctl start trueid-backup.service
systemctl list-timers trueid-backup.timer
ls -l /opt/trueid/backups/
```

Copy the verified `trueid-*.db.gz` snapshot off the host. Store the original
secrets separately. The timer schedules daily backups with 30-day retention
by default. The database and backup directories must be owned by `trueid`
with mode 0700. Keep database and environment files out of the release tree.

### Update an existing installation

Recheck the [PTR setting](#reverse-dns-before-first-start-or-upgrade).
Take and verify a backup first. Stop the timer and both writers and let any
running backup finish. Run the new installer, keeping the existing keys,
database and account. Compare `/opt/trueid/.env` with
`/opt/trueid/trueid.env.example` and correct old container paths or hostnames
before rerunning the start checks. If an earlier installation used another
database location, verify and migrate the existing database offline before
starting. The installer does not move live databases. Keep the previous
release and its matching backup for rollback.

To reproduce the acceptance test, copy [test-systemd.sh](../scripts/test-systemd.sh)
separately to a disposable, unconfigured VM and run
`bash test-systemd.sh ./trueid-systemd` as root after extracting the archive.
The test installs services and leaves its test database on the VM. On the
build machine, run [test-compose-install.sh](../scripts/test-compose-install.sh)
for an independent Compose installation with a fresh volume.

## Shared configuration key

On a new installation, put one 64-digit hexadecimal `CONFIG_ENCRYPTION_KEY`
in the project's private `.env` file. On upgrades, **keep the original key**
and restrict access with `chmod 600 .env`. Check for a shell override before
starting Compose. Replacing the key alone makes existing credentials unreadable.
Use [offline rotation and rollback](KEY_ROTATION.md) to convert existing data.
Back up before upgrading. An older binary needs its pre-upgrade snapshot
because new writes use a versioned encryption envelope.

Compose mounts the secret `config_encryption_key` in both services at
`/run/secrets/config_encryption_key`. The container environment contains
only the path in `CONFIG_ENCRYPTION_KEY_FILE`. Protect access to Docker
and to both containers. Docker administrators can read mounted secrets.
Keep `.env` and the output of `docker compose config --environment` private.

Native installations can set either `CONFIG_ENCRYPTION_KEY` or
`CONFIG_ENCRYPTION_KEY_FILE` for both processes. Set exactly one source per
process. A key file may end in LF or CRLF. Each process reads it once.
Production web stops before opening SQLite if the key is unavailable.
An engine without a valid production key fails its health check, which
blocks a fresh Compose startup of web.

After correcting a key, recreate both containers with the same project
and Compose files, then check readiness.

```bash
docker compose up -d --force-recreate --wait --wait-timeout 120 engine web
```

Check the URL for the selected profile below.

## Compose network profiles

Choose **one** web profile in the project's `.env`. These examples use
Linux/macOS path separators and Docker Compose 2.24.4 or later with
[`!override`](https://docs.docker.com/reference/compose-file/merge/#replace-value).
Keep the same project name and any existing recovery volume override last.
Shell variables take precedence over `.env`.

| Web profile | `COMPOSE_FILE` | Host → container by default |
|---|---|---|
| Local HTTP | `docker-compose.yml` | `127.0.0.1:3000` → web 3000 |
| Traefik | `docker-compose.yml:docker-compose.tls.yml` | 80 and 443 → Traefik → web 3000 over the Compose network |
| Native HTTPS | `docker-compose.yml:docker-compose.https.yml` | 443 → web 3000 over TLS |

On upgrade, replace the previous Compose `WEB_TLS_CERT` and `WEB_TLS_KEY`
settings with the native overlay and paths below if web terminates TLS.
Enable [agent mTLS](#agent-mtls-engine-listeners) separately. Setting a
certificate variable alone no longer selects a network profile.

After editing `.env`, run `make docker-build`, `make docker-up` and
`docker compose ps`. When switching away from Traefik, stop and remove its
container with the previous file list first. Keep its certificate volume.
For each HTTPS profile check that web has no host binding for port 3000.
An internal `3000/tcp` listing without a host mapping is expected.

### Local HTTP

Use `WEB_PORT` to change the loopback host port. The internal web port stays
3000. With the default settings run `make check`. The engine's UDP inputs
still listen on the published interfaces listed below.

### Traefik

Set `TRUEID_HOST` to the public DNS name (without a scheme or port) and
`ACME_EMAIL` to the operator's contact address. Route TCP 80 and 443 to
Traefik for the ACME HTTP challenge, redirect and HTTPS. Keep those public
ports even when using a different host binding behind a load balancer.
The [overlay](../docker-compose.tls.yml) routes that host to
`http://web:3000` with a static backend address. Traefik has no Docker
socket mount. Protect its `letsencrypt` volume.

The internal web probe uses HTTP and Traefik has a separate ping check.
After issuance, verify the external route and certificate using the real host.

```bash
TRUEID_URL=https://trueid.example.com make check
```

### Native HTTPS

Set `WEB_TLS_HOST` to a DNS name in the server certificate's subject
alternative names. The default is `localhost`. Provide three PEM files in
`WEB_TLS_DIR` (default `./tls/web`). Use `web.pem` for the server certificate
and intermediates, `web-key.pem` for the matching private key and `ca.pem`
for the trusted root bundle. Grant the runtime UID 65532 read access.
Each file is mounted read-only. Keep CA signing keys off the host.

The container probe uses HTTPS on loopback with the configured server name
and the mounted CA bundle. It checks the response from `/ready`. A wrong
name or untrusted issuer blocks deployment. Check the client-facing URL too.

```bash
TRUEID_URL=https://trueid.example.com TRUEID_CA_CERT=./tls/web/ca.pem make check
trueid --url https://trueid.example.com health  # when the CA is already trusted
```

For private CAs, pass `TRUEID_CA_CERT` to `trueid ... health` as well.
Recreate web after replacing mounted certificate files. Both HTTPS profiles
accept `WEB_BIND_IP` and `WEB_HTTPS_PORT` for the host binding. Traefik also
accepts `PROXY_HTTP_PORT`.

### Profile acceptance

Run `./scripts/test-compose-profiles.sh` with Docker, Compose, OpenSSL, curl,
Make and Python 3. It checks the merged defaults and runs all three profiles
with and without agent mTLS on disposable loopback ports. It uses a local CA
in place of public certificate issuance. Check real DNS and ACME separately
on the deployment host.

## Exposed Ports

| Port | Protocol | Purpose |
|---|---|---|
| 3000 | TCP | Local web profile only |
| 80 | TCP | Traefik redirect and ACME only |
| 443 | TCP | Traefik or native HTTPS |
| 5615 | TCP | AD agent with mTLS overlay |
| 5617 | TCP | DHCP agent with mTLS overlay |
| 1813 | UDP | RADIUS accounting |
| 5514 | UDP | AD syslog |
| 5516 | UDP | DHCP syslog |
| 5518 | UDP | VPN syslog |

## Health Checks

Use `GET /health` for liveness. Its empty HTTP 200 response means the web
process can answer. Use `GET /ready` before admitting traffic. It returns
HTTP 200 with `{"status":"ready"}` or HTTP 503 with `{"status":"not_ready"}`.
Both endpoints are public. Readiness is uncached and omits diagnostic details.

1. The engine checks its own SQLite connection and the running ingestion and
   publication tasks. RADIUS, AD syslog (UDP and TCP), DHCP and VPN must have
   bound their sockets. A quiet listener is ready. Agent TLS requires both
   AD and DHCP listeners when the default certificate set exists or any
   agent TLS certificate path or bind address is explicitly set.
2. The engine container runs `trueid-probe engine-ready 127.0.0.1:8080`.
   It reads `ENGINE_SERVICE_TOKEN` from the environment for the protected
   internal `GET /engine/ready`. The engine never calls web. Compose starts
   web after this check succeeds.
3. Web checks its own SQLite connection, then calls the same engine endpoint
   with its service token. Each database check tests write access without
   changing rows, resolves critical tables and compares every SQLx version,
   success flag and checksum with the migration set loaded at startup.
   Keep `SCHEMA_VERSION` in `crates/common/src/db.rs` in sync with new migrations.
4. Both processes check enabled notification, LDAP, SNMP, firewall, OIDC
   (when a client secret is configured) and Sycope credentials at startup
   and during readiness. The checks decrypt local settings without connecting
   to external services. An unreadable credential blocks readiness. Check the
   startup logs for the integration type and numeric ID. Disabled entries are
   skipped. Web also sends a freshly encrypted, non-secret marker to the
   protected engine probe. A key mismatch fails public readiness even on an
   empty database where the engine's own probe cannot detect a different web key.

The web database budget is 500 ms. The engine request has 1.5 s, including
the engine's 1 s database budget. CLI and container probes allow 3 s for HTTP.
Four web probes can run concurrently. Excess probes return 503 immediately.

Run `trueid --url http://127.0.0.1:3000 --format json health` or `make check`.
CLI JSON and CSV now report aggregate `status` and `latency_ms`. Update
consumers of the former constant `web_api`, `engine` and `database` fields.
Only HTTP 200 together with the exact ready status gives exit code 0.
Invalid responses, timeouts and dependency failures give exit code 1.

`make docker-up` waits up to 120 seconds for service health. The Compose
gate reads the JSON for engine and web and requires both to be running
and healthy. A failed gate leaves containers available for diagnosis.
Check `docker compose ps --all`, the affected service logs and the
authorized adapter status view. Docker health follows its probe interval
and retry settings. An unhealthy status by itself does not restart a container
or close a published port. Use the live readiness endpoint for routing.

The engine retries failed socket binds after two seconds. Restore missing
certificates or migration files and restart the affected process after a
startup error. A web process that started without a database needs a restart.
Check readiness again before resuming traffic.

Run `python3 -I scripts/test_check_readiness.py` for malformed Compose reports
and `./scripts/test-readiness.sh` for failure and recovery with real services
in a disposable Compose project.
Run `./scripts/test-integration-key.sh` to exercise a saved email channel,
an engine restart, authenticated delivery to an isolated SMTP receiver,
missing and mismatched keys, and recovery. The drill checks logs and reports
for its disposable secrets.

### Controlled engine shutdown

Send SIGTERM (service stop) or Ctrl+C. The engine withdraws readiness, stops
network reads and interrupts idle connections, partial reads and handshakes.
Producers finish handing off events they already parsed. The consumer keeps
writing until the last sender closes and the queue is empty. The admin server
also stops accepting connections. Unsent durable publication jobs can resume
from the outbox on restart.

The queue holds 1024 events. Each TLS listener allows 64 clients including
handshakes. Each client handles one frame at a time in wire order and waits
for space before reading another frame. Handshakes have 10 seconds and an
incomplete frame has 30 seconds from its length prefix. Maximum payload is
65,536 bytes. Independent clients can interleave. UDP packets, incomplete
frames and bytes still in socket or TLS buffers have no delivery guarantee.

`ENGINE_DRAIN_TIMEOUT_MS` defaults to 30000 (range 1–600000). The listeners,
workers and database close share this budget. Leave extra time for process
exit in Compose `stop_grace_period` and systemd `TimeoutStopSec` (45 seconds
in both supplied profiles). A timeout, worker error or failed write during drain
causes a nonzero exit. Look for `Shutdown complete` or `Engine drain incomplete`
and the JSON `summary` in the engine log.

* Network events obey `received = waiting + queued + in_flight + committed + failed`.
  An in-flight transaction at cancellation has an unknown outcome. Check
  history before replaying. Failed writes are counted separately.
* `remaining` sums events waiting for a slot, queued and in flight, plus
  unresolved TLS heartbeats. Saved and rejected heartbeats have separate
  counters. These counts exclude manual entries and imports.
* During operation, sample `trueid_intake_*` and `trueid_engine_tasks` at
  `/engine/metrics`. Live samples can span a state transition.

To reproduce the pressure test, run `make package-systemd` then
`./scripts/test-shutdown.sh dist/trueid-systemd-linux-arm64.tar.gz` (use
`amd64` on x86-64). The test isolates a temporary SQLite database and
short-lived certificates in a container without external networking.
It checks the default timeout on memory-backed and disk-backed SQLite,
compares a shorter 5-second disk drain and forces a timeout with a 350 ms
budget and a held write lock. First establish a baseline without other tests,
then repeat under the expected peak disk load on the target host. A full
queue can exceed even the 30-second default during concurrent disk writes.
If it does, keep the deployment on hold until storage throughput or the
drain budget and both service stop limits have been sized and retested.
An incomplete drain can lose queued observations. Only committed publication
jobs survive a restart.

## Data Persistence

- Database uses named volume: `trueid-data`.
- Main file inside container: `/app/data/net-identity.db`.

Migration 0045 rebuilds 12 UTC indexes, including the export index. Older
releases also run migration 0036 when upgrading from a schema below 36.
Allow time and free disk space for the rebuilds. Verify a backup before
upgrading. SQLite versions can disagree on half-millisecond ties. The new
generated keys round the decimal fractions before UTC conversion, with
ties rounded up and the final millisecond capped at .999 as in 0036.
Original timestamps, precision and offsets are preserved.
If an older backup tool reports a missing index entry, verify the snapshot
with its matching release before proceeding. Never ignore an integrity error.

### SQLite journal and durability

The engine enables write-ahead logging (WAL) by default on new and existing
local files after verifying the schema. Both services use `synchronous=FULL`
on every connection and a five-second busy timeout. Web verifies the mode
without changing it. The startup entry `Verified SQLite schema` includes the
SQLite version, actual journal, synchronization level (2 means FULL) and
timeout. In-memory fixtures retain their in-memory journal.

Use a local filesystem with reliable locking, one host and one data directory
writable by both processes. Mount the directory, including `-wal` and `-shm`.
Protect those files like the main database. Never delete them to clear a
lock or copy just the main file to recover a crashed database. Follow the
[SQLite WAL guidance](https://sqlite.org/wal.html) when selecting a filesystem
and updating SQLite. Keep a verified backup and allow free space for the
journal and a backup before upgrading.

Long reads can delay checkpoints. Monitor free space and the size of
`net-identity.db-wal`, especially during exports. SQLite handles automatic
checkpoints. A [journal size limit](https://www.sqlite.org/pragma.html#pragma_journal_size_limit)
of 16 MiB reclaims excess space when a writer can reuse the journal.
Active transactions can temporarily require much more space. If the file
keeps growing, investigate long-running readers and disk pressure.
If the outgoing export queue stays full for 30 seconds, web releases its
read transaction and signals a stream error. Discard partial exports and
retry. Downloads that keep making progress can run longer.

To use the previous rollback journal, take a verified backup, pause input,
stop both writers and close other database clients. Set
`TRUEID_SQLITE_JOURNAL_MODE=delete` for both services. Set it in the
Compose project environment or the systemd environment file. Recreate
both Compose containers after an environment change. For systemd start
the engine, wait for readiness and start web. Check both startup logs,
`/ready` and a login. To return to WAL, follow the same procedure with
`wal` or remove the setting. Invalid values fail initialization. A
failed switch or a mismatch leaves the affected service unready.
Keep the same release and keys when changing only the journal mode.
The Windows agent uses a separate queue with its own journal.

### IP session expiration

The engine checks inactivity every `janitor_interval_secs` (60 seconds by
default). Each check uses one UTC instant. A session expires on the first
check where its age reaches `stale_ttl_minutes` (5 minutes by default).
For example, a session last seen at 12:00:30 UTC is due at 12:05:30 UTC.
If checks run on the minute, the updated mapping becomes visible at 12:06.
A fresh observation also expires stale sessions on its address before
selecting an owner, even between scheduled checks.

The engine commits session status, the remaining identity and the multi-user
flag together. Use `GET /api/v1/mappings?active=true` to see the active set.
An inactive mapping has an empty `current_users` list. Past observations
remain in event history until their retention period elapses. The Sycope
client excludes explicitly inactive records from incoming updates. Existing
rows in a remote lookup are retained by the current merge process.

Migration 0032 indexes UTC time to millisecond precision for both old and new
records, including SQLite timestamps with spaces and RFC 3339 offsets. The
original values are preserved. An unreadable last-seen time expires at the
next check. An unreadable retention timestamp does not authorize deletion.
Retention removes records strictly older than its cutoff. An identical
unresolved conflict can be reported again at the five-minute boundary.

### Owner selection and historical imports

The engine, manual entry and bulk imports select one active session by
the configured source priority. By default RADIUS ranks first, followed
by AD and VPN, then DHCP, then Manual.
Within one priority the latest observation wins. Exact ties use the
lexicographically smallest username, then the stored source name.
Read `selected_user` for this owner and `current_users` for the sorted set of active
users. Inactive mappings return `selected_user: null`. A weaker observation can add
a session without extending the selected owner's lifetime.

Each active (IP, user, source) session retains the earliest start and the
latest observation, with the higher confidence for equal timestamps.
Migration 0033 tracks hardware metadata independently. The latest hardware
observation wins, with MAC and vendor as deterministic tie breakers.
Expiry resets this state for the next session.

For `POST /api/v2/import/events` use `mode: historical` to require a timestamp
on each row. Default `current` mode timestamps missing values at batch start.
In both modes only observations newer than the TTL cutoff and no later than
batch start can update sessions. A replay cannot reopen a closed session
without a newer observation. Repeating a timestamped batch preserves the
current state and adds another event for each accepted row. History clients
can see each delivery. Use the original timestamps on retries.

The response counts all accepted rows in `imported`, including `history_only`.
`mapping_changes` counts changes to the projected owner and its metadata,
not the number of unique IPs. Periodic mapping readers see the committed
selection. Both import modes are silent. They generate no conflicts, alerts,
SSE messages or SIEM deliveries. Omit `source`
for Manual. The importer skips rows with an unrecognized source and reports
the row number. VPN sources accept the API names below and their stored
aliases `vpn_anyconnect`, `vpn_globalprotect` and `vpn_fortinet`.

### Changing source priority

An administrator can read and replace the policy using
`GET` and `PUT /api/v1/admin/config/source-priority`. Edit the object
returned by GET and include its `version` in the PUT. If another writer
has committed a change, HTTP 409 means you need to reload and reconcile
your edit. A successful response contains the new version and all seven
rules. Legacy clients may still submit only the four entries in `sources`.
Omitting `version` allows an unconditional replacement of the supplied groups.

| Group | Source | Initial priority | Initial confidence |
|---|---|---:|---:|
| `sources` | `Radius` | 3 | 100 |
| `sources` | `AdLog` | 2 | 90 |
| `sources` | `DhcpLease` | 1 | 60 |
| `sources` | `Manual` | 0 | 100 |
| `vpn` | `VpnAnyConnect` | 2 | 80 |
| `vpn` | `VpnGlobalProtect` | 2 | 80 |
| `vpn` | `VpnFortinet` | 2 | 80 |

Supply each source exactly once as an object with `name`, `priority`
(integer 0–10, higher wins) and `default_confidence` (integer 0–100).
The optional `vpn` group must contain all three VPN rules if supplied.
Omitting this group preserves the current VPN settings. Equal ranks are
allowed. For example, setting Manual to 9 and Radius to 3 makes a live
Manual session win over a newer RADIUS observation on the same address.

A priority edit expires stale sessions and recomputes competing active
assignments inside the configuration transaction. Readers see the updated
owners on their next read, without a restart or new input. A failed
validation, write or recomputation leaves the old policy and owners intact.
This operation adds no observations and sends no direct notifications.
Each imported row uses the policy committed when its own transaction begins.

Confidence describes an observation and does not determine the winner.
New adapter observations, imports and manual entries use the source default.
An explicit `confidence_score` on `POST /api/v1/mappings` overrides it for
that entry. Changing a default preserves stored scores, including when a
timestamped import repeats an observation at the same time.

### Publication after commit

The engine handles adapter events and single manual entries through
`POST /api/v1/mappings` in the same way. It compares the observation with
the previous state while holding the SQLite writer lock. One commit covers
the event, sessions, assignment, conflicts, cooldown decisions, optional
alert history and a queued job per eligible recipient. Network I/O starts
after commit. An error rolls back all these writes together. An adapter
activity counter still counts the received input.

| Input or decision | History and current state | Publication |
|---|---|---|
| Current or historical bulk import | Append accepted rows and apply the TTL and selection rules | Silent, including retries |
| Expired, future or closed-session replay | History only | None |
| A competing observation loses | Keep the selected owner. A conflict can still describe the observation. | A new conflict and applicable observation alerts can be published. No owner-change alert for the losing user. |
| Selected assignment changes | Store the selected session and its metadata | Publish the mapping snapshot. A `user_change` rule additionally requires a previous active owner and a different winning user. |
| Same unresolved conflict within five minutes | Preserve the observation and the existing conflict | No new conflict message or alert based solely on that duplicate |
| Adapter goes silent | Persist the alert decision before advancing the in-memory edge state | Apply the same cooldown and delivery rules as other alerts |

#### Alert suppression

A cooldown key combines the rule, IP, MAC, username and source. Suppressed
candidates never extend the window. At the exact boundary the next candidate
can fire. A zero interval disables suppression. `action_log` controls the
history row independently of suppression and delivery.

| Destination | Eligible alert | During cooldown |
|---|---|---|
| Alert history | One row if logging is enabled | One `skipped` row if logging is enabled |
| Dashboard SSE | One `alert_fired` broadcast | No alert broadcast |
| SIEM | One job per enabled target with `forward_alerts` | No alert job |
| Rule webhook | One job if a URL is configured | No request |
| Email, Slack, Teams and channel webhooks | One job per linked, enabled channel | No channel jobs |

The cooldown applies to the alert. Mapping and conflict messages have
their own decisions and SIEM forwarding flags. Changes from expiration
or a priority edit are available to readers without generating an input
event. Scheduled reports use their own delivery path.

#### Delivery guarantees and monitoring

Migration 0035 initializes cooldowns from recent unsuppressed history.
Pending jobs live in `publication_outbox`. The engine resumes them at
startup, in recipient order. Each attempt has a 15-second deadline and
a 30-second lease. After a crash an unfinished attempt is eligible again
when its lease expires. Failed attempts back off from two seconds to five
minutes. The job keeps its original timestamp and random `delivery_id`.
Workers recheck configured destinations before sending. A disabled,
removed or changed route can cancel the pending delivery. Alert credentials
stay in the configuration, outside the queue.

* Webhooks receive an `Idempotency-Key` header. The rule and generic webhook
  bodies also contain `delivery_id`. Only HTTP 2xx counts as success. Store
  the key and apply the effect atomically on the receiving side to avoid
  repeating an effect after a lost acknowledgement. Slack and Teams receive
  the header, but deduplication depends on the provider. Email retries reuse
  the same Message-ID. SMTP acceptance does not guarantee inbox delivery.
* SIEM uses `delivery_id` in JSON and LEEF, and `externalId` in CEF.
  UDP and TCP success means completion of the local socket write. A message
  can still be lost or repeated. The forwarded counter counts completed
  jobs, without confirmation of processing by the collector.
* SSE includes `delivery_id` and the originating `event_id` for identity
  publications. Source-down alerts have a null event ID. The broadcast
  completes even with no listeners. Reconnects do not replay history.
  Refresh the active mappings, conflicts and alert history after reconnect.

Monitor `trueid_publications_pending`, `trueid_publications_retrying`
and `trueid_publications_oldest_seconds` on the engine metrics endpoint.
An unavailable recipient can accumulate work on disk and delay later
deliveries to that recipient. Inspect the destination, forwarding settings,
connectivity and free space if the oldest job keeps aging. Avoid deleting
queue rows to clear an alarm. Restoring a backup can repeat jobs that
completed after the snapshot. Reconcile IDs with downstream receivers
before resuming external deliveries.

### Upgrading an existing database

Migration 0034 retains the four existing priority and confidence pairs.
Review them before upgrading. Older versions could save a custom rank
without applying it. On first startup, addresses with competing sources
are reconciled using the saved rules before the service starts accepting
traffic. A missing or invalid rule raises an error instead of silently
substituting a built-in ranking.

Take a verified backup before upgrading. Allow space and time for SQLite to
build indexes over existing data. Stop ingestion and upgrade the engine and
web service together. Start the engine first and wait for migrations to finish
before starting the web service. Use SQLite tools that support generated
columns when inspecting or restoring this database.

## Backup and Restore

Use Docker Compose 2.24.4+ and Python 3.9+ with the standard SQLite module.
Run from the repository root with the same Docker context, project name,
Compose files, environment and credentials as the deployed stack. If you use
`-p` or `-f`, set their equivalents `COMPOSE_PROJECT_NAME` and `COMPOSE_FILE`
for both Make and Compose. Keep a record of these settings for rollback.

### Create an online backup

```bash
make docker-backup
```

The helper checks the volume used by both services, mounts it read-only
and uses the SQLite online backup API for a running database. For a stopped database
the helper checks for users of the volume and changes to the files. It
copies the main file and any WAL or rollback journal to private storage,
where SQLite can recover committed changes and rebuild a missing or stale
shared-memory index. Avoid restarting the stack during the offline backup.
Both Compose and systemd
finalize the snapshot in DELETE mode for single-file storage. The engine
selects the configured journal when the restored copy starts. The application
image stays distroless.
The first run needs the pinned Python image in `scripts/docker_db.py` or
registry access to pull it. Reserve space for a complete database copy in
Docker temporary storage and another on the host. Offline recovery also
reserves twice the journal size in its free space check. A busy or inaccessible source can fail
the backup. Check the exit code before using any output.

A successful command prints a private directory under `backups/` containing
the checked database and a manifest with the UTC creation time, source
volume, last event ID, checksum and key fingerprint. Copy both files together
to protected storage off the Docker host. The manifest detects accidental
changes and does not authenticate a backup. Use only trusted backups.
The database includes sensitive data. It is not encrypted as a whole.

Keep `CONFIG_ENCRYPTION_KEY`, `ARGON2_PEPPER` and the deployment configuration
in separate secure storage. The fingerprint identifies the configured key
without storing it. It cannot prove that all historical records use that key.
Before backup the helper compares the configured key with the mounted keys
of existing service containers. It also accepts a pre-upgrade stack with the
key in the web environment only.
Other volume files, TLS material, environment files and container images are
outside the SQLite snapshot. Retention and off-host copies are operator-managed.

### Prepare a recovery volume

Schedule downtime and pause ingestion and external publication. Record the
current volume name and release. Keep a recent recovery point for rollback.
Set the original backup's key and pepper in the recovery configuration.
Use the actual directory printed by the backup command.

```bash
docker compose stop web engine
make docker-restore BACKUP=backups/trueid-YYYYMMDDTHHMMSSZ-xxxxxxxxxxxx
```

Restoration checks that both services are stopped, verifies the manifest,
key fingerprint, SQLite integrity and schema, then streams the file to a new
volume. The helper verifies the received checksum and database again and
sets ownership for the nonroot application. A missing or damaged backup, a
key mismatch or a Docker error returns a nonzero exit code. On failure keep
the previous configuration. Never select an incomplete recovery volume.
No files on the previous volume are replaced.

### Activate and verify

Only after a successful restore, **save** the printed `TRUEID_RESTORE_VOLUME`
line and the new file list in the deployment's `.env` or equivalent persistent
settings. For a standard installation on macOS or Linux the result looks like
this (replace the example name with the exact returned value).

```dotenv
TRUEID_RESTORE_VOLUME=trueidv2-restore-xxxxxxxxxxxxxxxxxxxxxxxx
COMPOSE_FILE=docker-compose.yml:docker-compose.restore.yml
```

For a custom stack preserve the existing file list, including any TLS
overrides, and append `docker-compose.restore.yml` last. Shell variables
take precedence over `.env`. Preserve the project name. The override declares
the restored volume external, so Compose refuses a missing volume. Check
the actual selection without printing the rest of the Compose configuration.

```bash
volume="$(docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["volumes"]["trueid-data"]["name"])')"
docker volume inspect --format '{{.Name}}' "$volume"
```

Proceed only if this prints the exact recovery volume name from the successful
restore. Use `up --force-recreate` here because `start` reuses old mounts.

```bash
docker compose up -d --force-recreate --wait engine web
docker compose ps
```

Sign in, verify the expected last event and mappings, read a known encrypted
setting through its consumer and make a fresh backup. Confirm its manifest
names the new volume. Resume traffic only after these checks. Record the time
to recovery and compare the last recovered ID with the last acknowledged write.

### Roll back

Stop both writers again. Account for any new writes before switching back.
Restore the previous release, secrets, original file list and volume selection.
For an initial standard stack, remove the two restore settings above and check
that the original named volume still exists. Recreate both services with the
same startup command and repeat the application checks. Keep both volumes
until recovery has been accepted. Do not use `down -v` or volume pruning.

### Disposable recovery drill

Run `./scripts/test-docker-db.sh` on a disposable Docker host. It uses
real application images, a random loopback port and synthetic data. A
test-only override supplies the engine with the same key as web to verify
decryption of a disabled integration, without contacting any external service.
The base Compose file still supplies that key only to web (audit 07).
The drill exercises backup, failure cases, activation and rollback and
removes its own volumes. Results are in `validation-reports/trueid-recovery-*/`.

## TLS

### Agent mTLS (engine listeners)

Append `docker-compose.agents.yml` to any web profile, before the optional
restore file. For example, to combine native HTTPS and agent mTLS use

```dotenv
COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml:docker-compose.agents.yml
```

Place `ca.pem` (trusted agent issuers), `server.pem` (engine chain) and
`server-key.pem` in `TLS_CERT_DIR` (default `./tls`). The engine reads only
those files, mounted read-only. The server certificate must cover the name
used by the agents. Give each agent its own client credentials.
The [agent overlay](../docker-compose.agents.yml) fixes internal AD and DHCP
listeners at `0.0.0.0:5615` and `0.0.0.0:5617`. Restrict access to the agent
network. Use `AGENT_BIND_IP`, `AD_TLS_PORT` and `DHCP_TLS_PORT` to change host
bindings. Configure agents to use the published ports. The service requires
both listeners for readiness. Without this overlay neither port is published.

### Reverse proxy (nginx)

A sample config is in [`deploy/nginx/trueid.conf`](../deploy/nginx/trueid.conf). It terminates TLS and enables HTTP/2 (`listen 443 ssl http2`).

If you use that sample, or any nginx front end with HTTP/2, run **nginx 1.30.7 or later (stable) or 1.31.9 or later (mainline)**. Official releases 1.9.5-1.31.8 are affected by [CVE-2026-123007](https://www.cve.org/CVERecord?id=CVE-2026-123007) (HTTP/2 flow-control memory corruption, nicknamed nginx2root). The fixes shipped in 1.30.7 and 1.31.9 on 18 November 2026.

See the [nginx security advisories](https://nginx.org/en/security_advisories.html), the [1.30 CHANGES](https://nginx.org/en/CHANGES-1.30) and [mainline CHANGES](https://nginx.org/en/CHANGES), and [CERT Polska advisory 217/2026](https://moje.cert.pl/komunikaty/2026/217/krytyczne-podatnosci-w-serwerze-nginx-umozliwiajace-zdalne-wykonanie-kodu-nginx2root/). After upgrading, fully restart nginx or the container (`reload` is not enough). For distribution packages, compare the full package version with the distro advisory; `nginx -v` may not reflect a backport.

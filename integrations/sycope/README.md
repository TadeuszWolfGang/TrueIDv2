# TrueID → Sycope Example Integration

Synchronizes identity data from TrueID to Sycope for NetFlow enrichment.

> **Important:** This connector is a reference/example integration validated against a
> lab Sycope appliance. CSV Lookup enrichment was confirmed end-to-end. Custom Index
> injection is optional and appliance-version dependent.

### Before enabling writes

Keep `lookup_write_mode` set to `disabled` until testing on a disposable CSV lookup.
Verify the ID, exact column order and string cells, including an empty table.
If the detail response includes `file.hasMoreRows`, it must be the JSON
boolean `false`. A partial CSV cannot safely replace the complete lookup,
even with exclusive write access.
Read a strong ETag, edit one row independently and confirm a stale If-Match
is rejected without changing the edit. Enable `if_match` only after this check.
For an unversioned appliance, use `exclusive` only after revoking competing
write access and serializing all connector runs. This setting records an
operational guarantee and takes no device lock. Stop the job before manual edits.
An invalid response, a weak ETag or a conflict aborts the run. Review the current
table before retrying. Never retry a saved replacement body.

Pattern A requires the versioned mappings API. Every page requests active
rows ordered by IP. A missing page, a different version or an invalid
owner aborts the run before PUT. An empty complete result is authoritative.
Only IPv4 is published. Persist and protect the connector's `state/` volume
and run one instance per lookup. A per-source and destination file records
the hashes of acknowledged rows. A pre-existing or externally edited row
takes precedence over TrueID even for the same address. After an interrupted
write or lost state, inspect orphaned rows as manual entries. Stop the
connector and remove only verified stale generated rows to re-enrol them.
A completed read is a point-in-time view. Changes after it appear on the next run.

Pattern B requires a separate index with the additional string column `event_id`.
Use a receiver that deduplicates on this key and acknowledges only complete
batches. A crash after acknowledgement may repeat the batch. Plain append-only
storage can contain duplicates. Leave this option disabled until tested.
Progress is local to the configured source and index. Keep the same host spelling.
An old timestamp cannot prove continuity. Stop the job, archive that state and
reconcile with a new empty index starting at ID 0. If history has gaps or
the cursor points ahead of a restored database, restore missing receipts and
compare with the receiver before resuming. Never advance past a gap automatically.
If missing history cannot be recovered, record the lost range and provision
a reviewed cursor with the last acknowledged ID and its matching receipt.

### Run status

The admin panel checks presence of saved panel fields only. The external
connector uses its own config.json. It writes state/last-run.json with UTC
completion time, configuration source, counts and outcome (ok, empty, error).
Inspect it on the connector host. Direct execution exits immediately with
0 for a complete run, including an empty one, or 1 for an error. When the
requested event index is unavailable, Pattern A still runs but the overall
result is an error. Compose uses --scheduled to wait before restart on either
outcome. No raw exception, credential or identity is included in the report.

The supported default is **lookup-first mode**:

- Pattern A is the primary validated path.
- Pattern B is optional and is auto-disabled for a given run when the Sycope appliance
  does not expose Custom Index management or the configured index is missing.

## Architecture

```
TrueID (Rust/Axum, SQLite)
  → GET /api/v1/mappings
  → GET /api/v1/events?after_id=<receipt number>
    → trueid_sync.py
      → Sycope Lookup API (Pattern A: CSV Lookup merge)
      → Sycope Index API  (Pattern B: optional event injection)
```

| Pattern | Description | Sycope Target |
|---------|-------------|---------------|
| **A** — Lookup Enrichment | Active IP→identity mappings | CSV Lookup (`TrueID_Enrichment`) |
| **B** — Event History | Auth/mapping change events | Optional Custom Index (`trueid_events`) |

## Prerequisites

1. **TrueID** running with `trueid-web` on port 3000
2. **Sycope** >= 3.1 with:
   - User `trueid_sync` with role: "Edit Lookup values"
   - Add "Inject into custom indexes" only if you enable Pattern B
   - CSV Lookup `TrueID_Enrichment` created manually (columns: `ip, mac, user, hostname, vendor, last_seen`)
3. **Sycope SDK** (`sycope/` package) available at `../sycope/` relative to this directory
4. Start with **lookup-only mode**. Enable Pattern B only after validating that your Sycope build accepts custom index creation and event injection.

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Edit config
cp config.json config.json.bak
vi config.json   # set trueid_host, sycope_host, sycope_login, sycope_pass

# 3. Keep Pattern B disabled for the first run
# enable_event_index=false

# 4. (Optional) Create Custom Index for Pattern B
# Only if your Sycope appliance supports this API flow
python3 install.py

# 5. Run sync
python3 trueid_sync.py
```

If `install.py` reports that Custom Index setup is unsupported, keep
`enable_event_index=false` and continue with lookup-only mode.

## Configuration

Edit `config.json`:

| Key | Description | Default |
|-----|-------------|---------|
| `trueid_host` | TrueID web URL | `https://localhost:3000` |
| `sycope_host` | Sycope appliance URL | `https://192.168.1.14` |
| `sycope_login` | Sycope API username | `trueid_sync` |
| `sycope_pass` | Sycope API password | — |
| `lookup_name` | CSV Lookup name in Sycope | `TrueID_Enrichment` |
| `enable_event_index` | Enable Pattern B | `false` |
| `index_name` | Custom Index name | `trueid_events` |

### TrueID transport and private CAs

Serve TrueID through a TLS listener or HTTPS reverse proxy and set `trueid_host`
to that HTTPS URL. Remote HTTP endpoints and embedded URL credentials are
rejected before the API key header is assigned. `trueid_api_base` is a path
prefix (default `/api/v1`), with no authority, query or fragment. Both endpoint
URLs are checked again before every request. All redirects (HTTP 300–399) are
rejected, including redirects to the same origin; configure the final URL.

Requests verifies TLS certificates with its normal trust configuration. For a
private CA, point `REQUESTS_CA_BUNDLE` at a PEM CA bundle before starting sync:

```bash
export REQUESTS_CA_BUNDLE=/etc/trueid/private-ca-bundle.pem
python3 trueid_sync.py
```

`CURL_CA_BUNDLE` is also supported by Requests when `REQUESTS_CA_BUNDLE` is unset.
Callers constructing `TrueIdApi` directly can supply a `requests.Session` with
`session.verify` set to their CA bundle path. The connector preserves the caller's
`verify`, `trust_env`, proxy and adapter settings and uses the normal high-level
Requests dispatch with a 30-second timeout. Certificate verification failures
propagate; there is no retry with insecure TLS or HTTP. Keep verification enabled.

For local development only, HTTP is accepted for the exact host `localhost`
(case-insensitive), or a literal loopback IP accepted by Python's `ipaddress`
module, for example `http://127.0.0.1:3000` or `http://[::1]:3000`.
DNS is never resolved to grant this exception: aliases, localhost subdomains,
trailing-dot variants, and abbreviated or legacy IPv4 spellings do not qualify.
The caller is responsible for proxy configuration and `NO_PROXY`, including
ensuring loopback requests are not sent through a proxy. TrueID transport and sync
fetch logs contain operation, status and counts or safe exception type names;
they omit request URLs, API keys, redirect locations, response reasons and
identity payloads.

## Runtime Behavior

At startup, `trueid_sync.py` performs a lightweight preflight:

1. Read and validate the CSV lookup once at replacement time.
2. If Pattern B is enabled, verify that the appliance exposes Custom Index metadata.
3. If the target Custom Index is missing or the API is unavailable, Pattern B is disabled
   for that run and Pattern A continues normally.

This is intentional. The connector should never block lookup enrichment just because
optional event injection is unsupported on a specific Sycope build.

## Scheduling

The script runs **once per invocation** (no internal loop). Use a timer:

**systemd (recommended):**
```bash
sudo cp trueid-sycope-sync.{service,timer} /etc/systemd/system/
sudo systemctl enable --now trueid-sycope-sync.timer
```

**Docker:**
```bash
docker compose -f docker-compose.connector.yml up --build -d
```

## Verifying lookup updates

Run the [exclusive write drill](../../docs/SYCOPE_LOOKUP_DRILL.md#próba-bez-wersjonowania)
in an isolated lookup. Confirm that a repeated sync skips the write and that
withdrawal removes only the connector's row. Check from a second session that
the manual row survives every step. If the appliance provides no ETag, the
drill cannot verify rejection of a stale If-Match header.

A complete enrichment check includes the following steps.

1. Windows AD events collected by the TrueID Agent.
2. TrueID mapping synchronized into Sycope lookup `TrueID_Enrichment`.
3. Sycope dashboard/widget resolved `clientIp=10.50.0.100` to `jan.test`.

Some Sycope builds do not expose derived lookup fields in the Raw Data column picker.
When that happens, create a saved widget/dashboard from the NQL query instead of relying
on the default table view.

Example dashboard output:

![Example Sycope dashboard showing jan.test enrichment](../../docs/images/lab-2026-04-03/sycope-jan-test-dashboard.png)

## NQL Usage

After sync, use the lookup in Sycope NQL queries:

```nql
src stream="netflow"
 | set clientUser=lookup("TrueID_Enrichment", "user", {"ip": clientIp}, default="")
 | set serverUser=lookup("TrueID_Enrichment", "user", {"ip": serverIp}, default="")
```

To focus on a single endpoint in Sycope, append a filter such as:

```nql
| where clientIp="10.50.0.100"
| sort timestamp desc
```

If your Sycope build supports `project`, you can pin the derived fields explicitly:

```nql
src stream="netflow"
 | set clientUser=lookup("TrueID_Enrichment", "user", {"ip": clientIp}, default="")
 | set serverUser=lookup("TrueID_Enrichment", "user", {"ip": serverIp}, default="")
 | project +clientUser, +serverUser
```

## Cleanup

```bash
python3 uninstall.py   # removes Custom Index (Pattern B data), if used
```

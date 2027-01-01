# Privacy policy

TrueID correlates network addresses, devices and accounts. People with access
can infer who used a network, when a logon failed or when a device obtained
an address. A mapping is evidence with a time and source, not conclusive
proof of a person's actions. A later assignment can change the current user.

**Before installation**, the deploying organization must authorize the
collection, inform affected people, select the sources and recipients, and
set access and retention rules. Ask that organization's administrator or
privacy contact about a particular installation, access, corrections,
retention or deletion. The project maintainer does not operate your local
database by installing this software.

## Windows agent

The administrator selects `ad` (default), `dhcp` or `both` in `[agent].mode`.
The foreground `run` command collects immediately. Service installation
registers **TrueIDAgent** for automatic startup as LocalSystem. Collection
starts when the service runs, including at boot. For a local sample only,
`run --dry-run` prints synthetic data, waits for Ctrl+C and does not exercise
live collection or transport.

| Source | Purpose and information processed |
|---|---|
| AD Security events 4624, 4625, 4768, 4769, 4770 | Correlate authentication and denials. Values may include account, domain, original and normalized user when an alias applies, client IP, port, time, event and record IDs, status and outcome. |
| DHCP Operational events 10, 11, 12, 15 or local IPv4 audit files | Track assignments, renewals, releases and denials. Values may include IP, MAC, host, lease duration, time, status and record identifiers. The audit reader processes local CSV rows and uses synthetic record IDs. |
| Agent identity and heartbeat | Identify the source by configured or system hostname. Report uptime, transport, received, sent, dropped, pending, peak pending and retry counters at startup and every 60 seconds over AD when enabled, otherwise DHCP. |

The administrator specifies **one engine host** in `[target].server` and
selects TCP ports (defaults AD **5615**, DHCP **5617**). The agent sends
structured observations and operational status there over mutual TLS (mTLS).
It checks the trusted CA and server name. Restrict each client certificate
and private key to its own host. Hostnames also require resolution through
the host's DNS configuration. Use an approved resolver. No built-in project,
analytics or signing-service recipient for these observations was identified
in the agent. This statement concerns the agent's application traffic only.

### Local storage and replay

- The SQLite queue defaults to a file beside the configuration, for example
  `C:\TrueID\config.queue.sqlite3` for `C:\TrueID\config.toml`. An absolute
  `[agent].queue_path` overrides it. Pending frames, delivery IDs, bookmarks,
  file offsets, partial rows and file tail data can identify users. Protect
  the database, WAL, shared-memory, lock files and backups together.
- The queue is **not encrypted by the agent**. Use disk encryption and
  restrict the installation directory, parent directories, configuration,
  key, logs and queue to authorized administrators and the service account.
  Prevent untrusted users from replacing anything run as LocalSystem.
- Pending events survive restarts. Replay continues until a matching engine
  receipt after commit. Acknowledgment removes the pending entry without a
  secure erase guarantee. Source checkpoints can outlive that entry. There
  is no automatic age limit on pending data. `buffer_size` limits the pending
  count (default 1,000, range 1–1,024), not disk use or retention time.
  Source rollover, storage exhaustion and read failures can lose records.
- Diagnostic output may contain paths, endpoints, counters and errors.
  Protect captured console output, Windows logs, service manager logs,
  crash reports and backups. Their retention depends on the host. Review
  diagnostics before sharing and never include private keys or real records
  in public reports.

### Limit collection and remove the service

Use only the required mode. Before changing sources or destinations, account
for queued records that could still replay. To stop collection, exit any
foreground instance with Ctrl+C and, in an elevated PowerShell session for
your own installation, run `Stop-Service TrueIDAgent` then
`Set-Service TrueIDAgent -StartupType Disabled`. Verify the child also exited.
Choose whether to drain pending records to the authorized engine before
stopping. Do not reconnect to an unapproved recipient.

From the protected installation directory run
`.\net-identity-agent.exe --config C:\TrueID\config.toml uninstall` with your
actual absolute path. This removes service registration. The program,
configuration, key material, local queue and sidecars, logs, backups,
original Windows records, engine history and downstream copies can remain.
After verifying removal, follow the operator's retention decision, revoke
retired credentials and remove only the installation's own files when safe.
Deleting the queue can permanently lose unsent observations. Never remove
a shared CA or other applications' records as part of this cleanup.

## Engine, web application and integrations

These are separate from the Windows service. The engine can combine agent
observations with RADIUS, syslog, VPN and manual input. It stores event
history, raw observations, mappings, alerts and other records in SQLite.
Authorized API clients and dashboard users can read data within their
roles. Restrict the admin API, database files and backups independently.
Session cookies, accounts, API credentials and audit records require
protection. Configured LDAP or OIDC providers receive authentication
traffic. Use secure transports and limit permissions at both ends.

### Automatic reverse DNS

Starting with 0.8.2, the engine leaves automatic hostname enrichment **off**
unless the operator explicitly opts in. A PTR query encodes the address of an
active mapping. Configured resolvers and their upstream forwarders can learn
internal IP addresses. Before enabling this feature, verify authorization,
review the resolver and its forwarding policy, and restrict DNS egress.

The engine reads `TRUEID_REVERSE_DNS` from its process environment once at
startup, before automatic dotenv discovery. Only the exact value `true`
enables the background task. Missing, empty, unreadable and invalid values
leave it off. A deployment tool that cannot read its own required environment
file may instead refuse to start. Existing database interval and cache TTL
settings affect timing only. Upgrades without a choice now stop automatic
queries. Keep existing keys, data and explicit settings when upgrading.

- **Docker Compose** — in the project's private `.env` file set
  `TRUEID_REVERSE_DNS=true` to enable or `TRUEID_REVERSE_DNS=false` to disable.
  An exported shell value takes precedence. Run `unset TRUEID_REVERSE_DNS`
  to use the file and recreate the engine with
  `docker compose up -d --force-recreate engine`. Restarting the old container
  keeps its previous environment.
- **systemd** — set the same entry in the root-only `/opt/trueid/.env`
  read by the engine unit and run `systemctl restart trueid-engine.service`.
- **Direct execution** — provide the setting explicitly in the launch
  environment. A file discovered by the engine alone cannot enable PTR.

Allow the running engine to stop before assuming queries have ceased.
Opting out preserves existing cache entries under the usual retention policy.
It does not recall disclosures, prevent normal forward lookups or change
authentication, collection or transport.

### Other recipients

Optional, separately configured destinations may include:

- PAN-OS or FortiGate for user-to-IP updates, a SIEM for forwarded events,
  and managed network devices for SNMP queries.
- SMTP recipients, Slack, Microsoft Teams or webhooks for alerts or reports
  that can contain identity and network information.
- A Sycope appliance through the separate connector. Lookup synchronization
  sends current mappings. The optional event index can transfer history.
  A current lookup alone cannot attribute a past flow after address reuse.

Disable unused integrations, verify destinations and their administrators,
and review each recipient's contract, retention and privacy terms before
enabling delivery. Removing an integration does not recall delivered data.
Examples include [Slack](https://slack.com/trust/privacy/privacy-policy) and
[Microsoft](https://www.microsoft.com/en-us/privacy/privacystatement).
[Sycope's website policy](https://www.sycope.com/privacy-policy) concerns its
site. Obtain the terms for your appliance separately. Visiting the project
repository, downloading releases or filing a private vulnerability report
involves [GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

### Server retention

The initial database policies specify 90 days for events, alerts and report
snapshots, 180 for conflicts, 365 for audit records, 30 for notification
delivery and firewall push history, and 7 for DNS cache. Verify actual
settings, cleanup results, linked records, exports, logs and backups in each
deployment. These defaults provide no fixed deletion guarantee for all copies.
Current mapping expiry and historical record retention are separate.

Report product security defects privately via
[GitHub Security Advisories](https://github.com/TadeuszWolfGang/TrueIDv2/security/advisories).
Use synthetic examples and identify the affected version. Do not attach live
personal information or credentials.

# Windows agent acceptance

Upgrade the engine before the agents. Use an isolated Windows Server, synthetic
accounts and an mTLS-enabled test engine. Older engines may reject the new
`raw_user` and `dhcp_audit` fields.

## Installation and rollback

1. Select one Windows x64 build (MSVC or MinGW) from
   [GitHub Releases](https://github.com/TadeuszWolfGang/TrueIDv2/releases).
   Verify the ZIP and EXE hashes and source evidence using the
   [Code signing policy](CODE_SIGNING.md). The unsigned 0.8.2 EXE should
   report `NotSigned`, product `TrueID`, file and product version `0.8.2.0`,
   original filename `net-identity-agent.exe` and CLI version `0.8.2`.
   Stop if the distribution or your organization's policy disagrees.
2. Check the actual DLL imports for the chosen build and test in a clean
   Windows environment. When required by the MSVC imports, obtain the
   [supported x64 Visual C++ runtime](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170)
   from Microsoft. Do not copy random DLLs or rely on a developer PATH.
   MinGW must run without a separate MSYS2 toolchain.
3. Read the [Privacy policy](PRIVACY.md). Before any service change, confirm
   authorization for **LocalSystem**, automatic startup and sending AD or
   DHCP records to the configured engine. Use a protected directory such
   as `C:\TrueID`. Limit write access to the EXE, parent directory, absolute
   configuration, queue, certificates and keys to administrators and the
   service account. Avoid network shares. Set up [mutual TLS](INTEGRATION_GUIDE.md#34-generate-tls-certificates)
   and check that only the approved engine is reachable on the selected ports.
4. Check for any existing service, including its binary path and account.
   Never replace an unrelated service. On a new installation use the
   [service procedure](INTEGRATION_GUIDE.md#311-install-as-a-windows-service)
   from an elevated terminal. Installation registers the current executable
   without starting it immediately. Confirm service state, a heartbeat and
   fresh synthetic observations in the engine after starting.
5. To upgrade your own installation, record the old service configuration,
   verify the replacement and schedule downtime. Allow pending records to
   drain first. Stop the service and verify both wrapper and child have
   exited. Preserve the previous EXE, configuration, keys and a consistent
   offline backup of the queue including sidecars. Keep the queue path
   stable and its pending capacity sufficient. Replace the EXE at the
   registered path, start and verify again. Changing variant does not
   create a second service.
6. For rollback, stop the failed replacement and preserve the current
   queue. Restore the verified prior executable and compatible settings
   only if they can safely read this queue and talk to the engine. Otherwise
   keep the service stopped and reconcile events with the operator before
   recovery. Restoring an old queue over new observations can lose or replay
   data. Never make two instances share a queue.
7. To disable collection, stop foreground instances and run
   `Stop-Service TrueIDAgent` then `Set-Service TrueIDAgent -StartupType Disabled`.
   To remove your verified installation, run
   `.\net-identity-agent.exe --config C:\TrueID\config.toml uninstall` after
   stopping. Confirm removal once service handles close. Files, credentials,
   logs and queue data remain. Follow the [cleanup guidance](PRIVACY.md#limit-collection-and-remove-the-service)
   before removing files or revoking the agent credential.

## Select the source

On the Windows Server 2025 lab host, assignments and releases appeared as codes
10 and 12 in the IPv4 audit files. The [Operational channel](https://learn.microsoft.com/en-us/windows-server/networking/technologies/dhcp/dhcp-server-events)
contained IDs 73, 75, 76 and 86. Check the actual source on each server.
Run `Get-DhcpServerAuditLog | Select-Object Enable, Path` and confirm that the
agent service can read new lease rows in that directory.

Merge the relevant options into the existing [agent configuration](INTEGRATION_GUIDE.md#36-configure-the-agent-configtoml).

```toml
[agent]
mode = "both"
dhcp_audit_dir = 'C:\Windows\System32\dhcp'

[[agent.ad_aliases]]
account = "alexdoe"
domain = "EXAMPLE.TEST"
netbios = "EXAMPLE"
```

In `dhcp` or `both` mode, setting an absolute `dhcp_audit_dir` selects the local file
reader. Omitting it selects the existing `Microsoft-Windows-DHCP-Server/Operational`
XML subscription for IDs 10, 11, 12 and 15. Use XML only where those events
provide lease fields. The agent never switches sources on a read error.

- The reader follows `DhcpSrvLog-Mon.log` through `DhcpSrvLog-Sun.log` only.
  The first start with a new queue skips existing data, including any unfinished
  row. Subsequent starts resume at the saved offset with any partial row.
  The reader starts new files at byte zero and resets after detecting
  replacement, truncation or changes to the previous tail.
- Each pass reads up to 512 KiB per file, then sleeps one second. A missing
  directory or unreadable existing file fails startup. Missing weekday files
  are allowed. Later read errors produce warnings and retries.
- The reader accepts complete CSV lines up to 16 KiB, including the newline.
  The first seven columns are ID, date, time, description, IPv4, hostname
  and MAC. Local `MM/DD/YY HH:mm:ss` converts to UTC. Ambiguous or nonexistent
  local times leave `source_time` empty. Rows that fail parsing, oversized
  lines and invalid addresses count as drops. Other event codes are ignored.
- File rows carry `dhcp_audit: true`. Their synthetic `record_id` combines
  local day (16 bits), persisted file generation (8 bits) and starting byte
  offset (40 bits). Match it with agent, source and time.
  Keep the API's `windows_record_id` as a decimal string
  to avoid rounding these large IDs.

## Resolve explicit AD aliases

Only configure an account after verifying that its short name and UPN identify
the same principal. The example maps `alexdoe` to `alexdoe@EXAMPLE.TEST` when
`TargetDomainName` matches `EXAMPLE.TEST` or the optional NetBIOS name `EXAMPLE`.
All supplied domain evidence must agree. Comparisons ignore ASCII case.
Unqualified names without domain evidence and foreign accounts retain their
original spelling. Duplicate mappings for the same account and domain fail
configuration validation. When the spelling changes, the stored JSON in
`raw_data` preserves `observation.raw_user`. Existing history stays unchanged.

## Interpret observations

The inner `TrueID-Agent: WINDOWS` envelope carries a JSON observation
and outcome. XML events retain their Windows EventID and EventRecordID.
The server independently classifies the observation and rejects
contradictory claims and records on the wrong listener. For a known IP,
legacy frames, missing source times and uncertain results remain historical.
The system uses ingestion time for ordering observations without a source
time, leaving `source_time` null. No legacy frame can grant or release a session.

| Input | Effect |
|---|---|
| [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4770](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4770) | Success unless an explicit status contradicts it |
| [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) | Denied |
| [4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768), [4769](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) | Require explicit numeric zero |
| DHCP 10 or 11 | Grant or renew with a valid MAC and hostname |
| DHCP 12 | Release only a matching DHCP lease by IP, MAC, optional host and time. An empty host matches any hostname for that IP and MAC |
| DHCP 15 | Denied |

Audit times have one-second precision. When both observations identify the
same lease and have exactly the same timestamp, release wins in either
arrival order. A later successful renewal can make the lease active again.
File offsets alone cannot order observations across restarts or different
servers. SSE publishes selected owners. If the last session is released,
the active mappings API removes the address without a separate SSE deletion
event. Consumers that cache assignments should reconcile with the active API.

## Check task 05

1. Run the Windows cases in `apps/engine/src/publication/tests.rs` and the
   packaged `scripts/test-audit.sh ARCHIVE 05` check. Restart the configured
   agent before generating fresh records.
2. Exercise a successful network logon (4624), a denial (4625), and Kerberos
   records with zero, nonzero and unknown status. Verify that only successful
   observations can add a user. Check the configured alias and a foreign
   account with the same short name.
3. Generate an IPv4 assignment, renewal, denial and release. Record the source
   rows and times. Repeat a delayed grant and release with a newer lease and
   an independent RADIUS session. Both must survive the stale release.
4. Compare agent, event and record IDs, UTC source time and outcome in
   `/api/v1/events`. Check `selected_user` and `current_users` in
   `/api/v1/mappings?active=true` and notifications at the test receiver.
   Verify that a restart catches up on downtime and leaves acknowledged
   leases out of the replay.

## Agent recovery

The AD and DHCP subscriptions share a single limit of 1–1024 observations
(`buffer_size`, default 1000). Each XML channel queues up to 32 raw records
of up to 128 KiB each. Each framed observation has a maximum payload of
65,536 bytes including the delivery header. These bounds cover queued data.
Measure the total process working set separately.

**Upgrade the engine first.** Back up the database, apply migration 0043
and verify the new engine before enabling the new agent. Older agents still
use their original unacknowledged protocol. A new agent retries if the peer
does not send a valid receipt. It never falls back to counting socket writes.

Each new observation is sent in one octet-counted mTLS frame. Its payload is
`TrueID-Agent: DELIVERY1 <id> TrueID-Agent: WINDOWS <json>`. The ID is a fresh
128-bit random value encoded as 32 lowercase hex digits. One event per feed
can await a receipt at a time. Heartbeats use the existing one-way format.

The engine validates the Windows payload and feed, then stores the delivery ID
in the same SQLite transaction as the event, session changes and publication
outbox. After commit it replies with exactly `ACK <id>\n` on that TLS stream.
The receipt covers storage and the applicable outbox entries. External
receivers and secondary enrichment run independently. If a reply is lost,
the same ID and body return on reconnect. An identical committed event receives
another receipt with no duplicate history or publication. Different bytes
under the same ID fail. Separately observed duplicates get independent IDs.

TCP and TLS share 10 seconds, a write and flush share 5 seconds and reading
the matching receipt has a 30-second deadline. A disconnect, short or incorrect
receipt, timeout or failed commit leaves the same frame pending. Retry delays
double from the configured 1–60 seconds to at most 60 seconds.

At any local snapshot,
`events_received = events_sent + events_pending + events_dropped`.
Sent counts confirmed commits. Pending includes parsing and waiting for
the receipt. Retries are separate. At capacity the DHCP reader keeps its byte
position and Windows Event Log callbacks wait for space. Records still at the
source count as received only after admission. Malformed input, missing network
addresses and oversized messages can cause drops. Counters start over with
each process. Recovered frames count as received in the new process.

### Disk queue and source retention

Each instance owns one local SQLite database. By default `C:\TrueID\config.toml`
uses `C:\TrueID\config.queue.sqlite3`. Set `[agent].queue_path` to an absolute
file path to use a separate writable directory on a persistent local volume.
Create the directory first. Restrict its ACL to the service account and
administrators. The database, WAL and checkpoints contain identity data in
cleartext. Protect the volume and any backups. Do not copy, truncate or remove
individual files, including the `.lock` file. Stop the agent before relocating
the complete queue and its companion files.

SQLite uses WAL and FULL synchronization. One transaction saves the exact
framed bytes, delivery IDs and the source position. For Event Log this is a
bookmark per channel. For DHCP files it includes the offset, partial line and
a short tail used to detect rotation. Before the first subscription the agent
records the current end of each source. On restart it queues saved deliveries
in order per feed and resumes reading from the committed positions. Only a
matching receipt permits removing a delivery. If the process stops between
engine commit and local deletion, the same ID is retried. Heartbeats are
transient. If the queue is damaged, the disk fills or a bookmark is stale,
inspect the error and restore access to the original data. The agent will
not switch to a volatile queue. When opening a source fails, it attempts to
finish saved deliveries before exiting.

Keep the same agent name, mode, source directory, destination and ports.
Drain the queue before changing these settings. A new queue sets new source
baselines. Restore the previous buffer limit if it was reduced below the
saved backlog. One stalled feed can consume the shared budget. Unread records
must remain available at the source, including during downtime. Overwriting
a log before the agent catches up or losing the queue volume can lose events.
The engine recognizes a retry for the lifetime of the original event. Preserve
history for longer than the longest expected retry period.

For the portable drill, build `cargo build -p net-identity-agent --example recovery`
and run `python3 -IB scripts/test_agent_recovery.py target/debug/examples/recovery`
on Linux with Python and OpenSSL. The test deliberately withholds the third
receipt. It requires the same delivery ID on replay and all 10,000 observations
in order. A second run kills the local sender after the third observation,
restarts it from its SQLite queue and verifies byte-for-byte replay, the final
checkpoint and an empty pending table. Run `scripts/test-audit.sh ARCHIVE 11` with a packaged Linux engine
to verify rollback without a receipt, retry after an engine restart and
rejection of a reused ID with different contents.

### Reconcile the Windows file reader with the engine

Use a **second** console process of the installed agent on a disposable Windows
Server. Keep the service running on its normal ports. Give the trial a unique
agent hostname, DHCP-only mode, a new empty local directory, a 1024-entry
buffer, and a 5-second initial retry delay. Use a separate test port on a
private link to the lab engine's DHCP listener. Forward bytes unchanged so
that the server name, CA and client certificate checks stay in place.

1. Disconnect only the test link. Start the agent with
   `net-identity-agent.exe --config trial.toml run`. Capture stdout for that
   process with `RUST_LOG=info`. Sample the process's `PeakWorkingSet64` after
   refreshing it, including a final sample before exiting.
2. Wait for the first empty `Counts` entry. Write one fresh
   `DhcpSrvLog-Mon.log` into that directory. Use 10,000 ASCII rows with CRLF
   endings, no header or BOM, one unique hostname per line and no other input.
   The following Python snippet creates the fixture. Retain the exact bytes
   for comparison, including the line endings.

   ```python
   from datetime import datetime
   from pathlib import Path

   stamp = datetime.now().strftime("%m/%d/%y,%H:%M:%S")
   with Path("DhcpSrvLog-Mon.log").open("xb") as out:
       for i in range(1, 10001):
           name = f"node{i:05d}." + ("a" * 53 + ".") * 4 + "test"
           row = f"15,{stamp},NACK,192.0.2.77,{name},020000000043\r\n"
           out.write(row.encode("ascii"))
   ```

3. Keep the link down through the first full checkpoint. Expect 1024
   received, 1024 pending, zero sent and zero dropped. The other 8976 rows
   remain in the file. Reconnect and cut the link during replay. In the lab,
   the first outage lasted at least 65 seconds
   and the second started after forwarding about 16 KiB towards the engine,
   including the handshake. Withhold the next encrypted server reply and
   close the connection. Compare the committed row count with the sender
   while the link is down.
   Hold through another heartbeat with both sent and pending above zero and
   increased retries. Retries of the initial heartbeat itself do not count.
4. Restore the link. Wait for 10,000 confirmed events and zero pending
   observations. Stop only the trial process. Save the original fixture, a
   UTF-8 log with the checkpoints for that process only and an SQLite snapshot
   of the lab engine. Check that the denial IP has no active sessions.

```sh
python3 -IB scripts/check_windows_recovery.py engine.db trial-host DhcpSrvLog-Mon.log trial.log --require-exact
```

The check uses the date and byte offsets of **all** source rows, including
those beyond the first buffer. It requires a full checkpoint, a retry during
partial replay and a fully drained queue. It compares record IDs, distinct
delivery IDs, hostnames and outcomes, and fails on missing or duplicate events.
Use `--legacy` only to inspect a pre-ACK drill. In that mode `--require-exact`
also fails on any dropped inputs.


### Check recovery across an agent or Windows restart

Use two isolated trials with different agent names and empty audit directories.
Keep the same name, queue and source paths across the restart within each
trial. Use the fixture format described above, a single new weekday file in
each trial, CRLF line endings and the same UTC day for all its records.
Preserve the exact source bytes on the test host.

1. Configure a 1,024-event buffer. Start a test process with its own config
   and wait for its first heartbeat. Write the fixture to the source file.
   Use the test relay to withhold one engine reply after a confirmed write,
   close the stream and block reconnections. Save the last engine record ID
   and delivery ID. Confirm one more row in history than the agent reports
   as sent. Record its pending count.
2. In the first trial, use 700 rows. Once all are admitted, terminate only
   the test process without a graceful shutdown. Move the source file out of
   the directory. Restart the same agent with the link blocked. Compare the
   restored count with the pre-crash backlog and then unblock the link.
3. In the second trial, use 10,000 rows. Reboot the isolated Windows guest
   with a full queue and leave the source file in place. Check the changed
   boot time. Resume the test agent with its own original config. Verify
   the restored count and reconnect it. Confirm the saved backlog and the
   previously unread suffix reach the engine.
4. After each drain, require zero pending and zero dropped. Verify the last
   pre-interruption ID pair is unchanged and compare the entire engine history
   to the original file in order. Never sum process counters across restarts.

```sh
python3 -IB scripts/check_windows_restart.py "$DB" trial01 trial01.txt --expected-count 700
python3 -IB scripts/check_windows_restart.py "$DB" trial02 trial02.txt --expected-count 10000
```

The check requires a single distinct delivery ID per row, the expected source
ID, hostname, address, event code and outcome, and no session for the denial IP.

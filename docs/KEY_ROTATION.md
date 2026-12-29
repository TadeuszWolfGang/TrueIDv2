# Rotating TrueID secrets

Choose one operation at a time. A data key protects stored credentials. A JWT
signing secret authenticates access tokens. The service token authenticates web
to engine. Leave `ARGON2_PEPPER` unchanged throughout.

## Data key

**Never replace `CONFIG_ENCRYPTION_KEY` on an existing database without a
verified conversion.** The offline tool publishes a new snapshot. Activation
and rollback are separate operator decisions. Stop if a command fails.

1. Pause ingress, user writes, scheduled jobs and external delivery. Keep
   them paused through verification. Record the deployment version, project,
   Compose files, volume and secret versions. A rollback to a snapshot loses
   subsequent writes and can undo recovery-code use or repeat deliveries.
2. Keep the current key in a separate secret store. Export it privately as
   `old` and prepare a different `new` value. Each file must contain only
   64 hex digits, optionally followed by LF or CRLF. Use a private directory
   outside the checkout, backups and build context. Disable shell tracing.
   For a fresh random key in a new private directory, use
   `(umask 077 && set -C && openssl rand -hex 32 > "$keys/new")`.
   Escrow both versions and verify access before cutover. Retain each for at
   least the lifetime of every dependent backup, including off-site copies.
   Record the key ID with each backup. IDs are the first 16 hex digits of
   SHA-256 over the decoded key, never the key itself.
3. Use trusted standalone backups and the matching release and migrations.
   Allow space for both snapshots, SQLite journals and a fresh recovery
   volume. Protect the whole backup as sensitive data. Field encryption
   leaves other database contents readable. Keep any earlier binary paired
   with a backup made **before** upgrading. Older binaries cannot read the
   new envelope even if the key is unchanged.

### Docker Compose

Keep the existing project and profile throughout. Upgrade both services
with their existing key first. The tool uses the image of the stopped engine.
Keep the containers present so their keys and volume can be checked. Set
`keys` to the absolute path of the private directory on the Docker host.

```bash
docker compose stop web engine
make docker-rotate-key OLD_KEY_FILE="$keys/old" NEW_KEY_FILE="$keys/new"
```

Record **both** printed backup directories. The first is the rollback point.
Proceed only on zero exit and a verified rotated backup. The offline container
has no network, receives read-only key files and a read-only source snapshot,
and has no mount of the live volume. Keep the manifests with the snapshots.

1. Set the private Compose `CONFIG_ENCRYPTION_KEY` to the new value using
   your secret manager. Check shell overrides without printing secrets.
   Leave the existing volume selected and the services stopped.
2. Set `rotated` to the printed rotated backup directory. Run
   `make docker-restore BACKUP="$rotated"`. Record the returned volume.
3. Follow [activation](DEPLOYMENT.md#activate-and-verify) to persist and
   check the new volume and preserve any TLS overrides. Recreate engine
   and web together with `docker compose up -d --force-recreate --wait --wait-timeout 120 engine web`.
   A restart alone reuses the old mounts.
4. Complete [acceptance](#acceptance-and-recovery). Take a fresh backup
   with `make docker-backup` and check its key ID and source volume.

To roll back, stop web and engine. Restore the **previous** project file
list, volume selection and key together, then force-recreate both services
and verify. If the original volume is unavailable, restore the first backup
into a new volume with the old key and follow the same activation steps.
Never run both copies as publishers.

### Linux systemd

Stop the timer and both services. Wait for any backup already in progress.
Use a fresh private working directory and a separate key directory accessible
to the operator. Run the following in a root maintenance shell on the
standard [systemd installation](DEPLOYMENT.md#systemd-installation).
Set `keys` as above. Keep the run directory and export the backups to
protected storage.

```bash
set -eu
umask 077
systemctl stop trueid-backup.timer trueid-web.service trueid-engine.service
systemctl is-active --quiet trueid-backup.service && exit 1
export TRUEID_MIGRATIONS_DIR=/opt/trueid/current/migrations
export DATABASE_URL=sqlite:///opt/trueid/data/net-identity.db
tool=/opt/trueid/current/bin/trueid-key
work=$(mktemp -d /root/trueid-rotation.XXXXXXXX)
cd "$work"
# Open the stopped WAL database as its owner so SQLite can finalize its sidecars.
snapshot=$(runuser -u trueid -- mktemp -d /opt/trueid/backups/rotate-source.XXXXXXXX)
runuser -u trueid -- sqlite3 -batch -bail "file:/opt/trueid/data/net-identity.db?mode=rw" \
    ".backup '$snapshot/before.db'"
install -m 0600 "$snapshot/before.db" before.db
test "$(sqlite3 -batch -bail before.db 'PRAGMA journal_mode=DELETE')" = delete
"$tool" verify before.db "$keys/old"
"$tool" rotate before.db after.db "$keys/old" "$keys/new"
"$tool" verify after.db "$keys/new"
```

Use the packaged restore script as the data-directory owner. Give it a
private copy of the verified candidate. The script confirms replacement
interactively and retains the original. Record the path it prints.

```bash
stage=$(runuser -u trueid -- mktemp -d /opt/trueid/backups/rotate.XXXXXXXX)
install -o trueid -g trueid -m 0600 after.db "$stage/candidate.db"
cmp after.db "$stage/candidate.db"
cd /opt/trueid
runuser -u trueid -- env DATABASE_URL="$DATABASE_URL" \
    /opt/trueid/current/scripts/restore.sh "$stage/candidate.db"
```

Update only the data key in `/opt/trueid/.env` (root, mode 0600).
Start `trueid-engine.service` and `trueid-web.service`, then verify
before restarting `trueid-backup.timer`. Record the active key ID in
your backup inventory for each scheduled snapshot. To roll back, stop
both services and timer, use the same restore procedure with a fresh
stage and `"$work/before.db"`, reinstate the old key and repeat verification.

### Acceptance and recovery

- Check readiness for both services and the expected last event. Use a
  designated test account for fresh TOTP login and single-use recovery.
  Check OIDC sign-in and a controlled delivery to a test recipient.
  Verify access to the expected integration settings. Resume traffic only
  after all checks pass. If any writes reached the new database, reconcile
  them before rollback. Review sessions and used recovery codes.
- A wrong or mixed key, unreadable value, unverified schema, sidecar journal
  or failed comparison aborts conversion. A source without any encrypted
  value or rotation marker cannot prove possession of its key. Verify the
  configured key independently and save a known integration through the
  running application with the old key before retrying.
- After interruption, keep the old volume and key selected. Never activate
  a hidden `.snapshot-*` or `.rotation-*` directory. Once no worker is
  running, retry from the intact source with a fresh output name. Protect
  leftover working files like backups. Only dispose of them after checking
  recovery. A published snapshot alone never changes the running stack.

### What the tool verifies

New values use `enc:v1:<key_id>:<base64>`. AES-256-GCM authenticates the
header. The payload contains the 12-byte nonce, ciphertext and tag.
Legacy `enc:<base64>` remains readable. Unknown headers fail closed.
The [inventory](../crates/common/src/db/rotation.rs) includes disabled
entries and preserves absent and empty fields.

| Consumer | Stored fields |
|---|---|
| Sycope | `config.value` for `sycope_login` and `sycope_pass`, plus any other encrypted config values |
| LDAP | `ldap_config.bind_password_enc` |
| SNMP | `snmp_switches.community_encrypted` |
| Firewall | `firewall_targets.password_enc` |
| Notifications | `notification_channels.config_enc` |
| OIDC | `oidc_config.client_secret_enc` |
| Two-factor authentication | `users.totp_secret_enc` and `users.totp_backup_codes_enc` |

Legacy plaintext is accepted only for Sycope and OIDC. Rotation preserves
password hashes, the last accepted TOTP step and the remaining recovery codes.
Pending deliveries follow the new ciphertext only if both the channel ID
and old fingerprint match. The tool reopens the committed copy with the new
key and compares counts and an in-memory digest over field identities and
decrypted values. It publishes only a verified file at an unused path.
Both services check an encrypted marker on database open after rotation.
Test with `./scripts/test-rotation.sh` in a disposable Compose project.

## JWT signing secret

Use a fresh independent random `JWT_SECRET` of at least 32 characters.
Update the web configuration privately and recreate web
(`docker compose up -d --no-deps --force-recreate --wait web` or
`systemctl restart trueid-web.service`). Verify that an old access token
fails and a fresh login succeeds. Existing refresh sessions have independent
state. To force a full sign-out, revoke affected sessions as well.
`POST /api/auth/logout-all` applies only to the authenticated user.
Keep the data key and database unchanged.

## Engine service token

Pause administrative requests and stop web and engine. Set the same fresh
independent random `ENGINE_SERVICE_TOKEN` of at least 32 characters for both.
Recreate both containers with `--force-recreate --wait` or start both
systemd services. Check readiness and an authenticated engine operation
from web. Update any authorized internal callers. On a failed planned
cutover, restore the previous token on both sides together if it remains
trusted. Keep the data key and database unchanged.

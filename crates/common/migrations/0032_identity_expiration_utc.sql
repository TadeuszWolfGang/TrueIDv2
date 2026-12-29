-- SQLx writes RFC3339 with offsets, SQLite defaults use a space and no zone.
-- Index UTC milliseconds for both historical and future rows. Keep original
-- timestamps (including finer fractions) for history and existing cursors.
-- Unparseable activity sorts before any valid cutoff and expires safely.
-- Retention keys below stay NULL on parse failure to prevent data loss.
ALTER TABLE mappings ADD COLUMN last_seen_utc TEXT
    GENERATED ALWAYS AS (COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', last_seen), '')) VIRTUAL;
CREATE INDEX idx_mappings_utc ON mappings(is_active, last_seen_utc, ip);

ALTER TABLE ip_sessions ADD COLUMN last_seen_utc TEXT
    GENERATED ALWAYS AS (COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', last_seen), '')) VIRTUAL;
CREATE INDEX idx_ip_sessions_active_utc ON ip_sessions(last_seen_utc) WHERE is_active = 1;
-- A surviving session must not inherit the expired owner's metadata.
ALTER TABLE ip_sessions ADD COLUMN confidence INTEGER;
ALTER TABLE ip_sessions ADD COLUMN vendor TEXT;

ALTER TABLE conflicts ADD COLUMN detected_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', detected_at)) VIRTUAL;
CREATE INDEX idx_conflicts_detected_utc ON conflicts(detected_at_utc);
CREATE INDEX idx_conflicts_open_utc ON conflicts(conflict_type, detected_at_utc)
    WHERE resolved_at IS NULL;

-- The retention executor and the oldest-row summaries use these same keys.
ALTER TABLE events ADD COLUMN timestamp_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', timestamp)) VIRTUAL;
CREATE INDEX idx_events_timestamp_utc ON events(timestamp_utc);

ALTER TABLE alert_history ADD COLUMN fired_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', fired_at)) VIRTUAL;
CREATE INDEX idx_alert_history_fired_utc ON alert_history(fired_at_utc);

ALTER TABLE audit_log ADD COLUMN timestamp_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', timestamp)) VIRTUAL;
CREATE INDEX idx_audit_log_timestamp_utc ON audit_log(timestamp_utc);

ALTER TABLE notification_deliveries ADD COLUMN delivered_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', delivered_at)) VIRTUAL;
CREATE INDEX idx_notification_deliveries_utc ON notification_deliveries(delivered_at_utc);

ALTER TABLE firewall_push_history ADD COLUMN pushed_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', pushed_at)) VIRTUAL;
CREATE INDEX idx_firewall_push_history_utc ON firewall_push_history(pushed_at_utc);

ALTER TABLE report_snapshots ADD COLUMN generated_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', generated_at)) VIRTUAL;
CREATE INDEX idx_report_snapshots_utc ON report_snapshots(generated_at_utc);

ALTER TABLE dns_cache ADD COLUMN resolved_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ', resolved_at)) VIRTUAL;
CREATE INDEX idx_dns_cache_resolved_utc ON dns_cache(resolved_at_utc);

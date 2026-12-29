-- The SQLite embedded in the engine clamps fractions >= .9995 to .999.
-- Older backup clients can round the same value into the following second.
-- Pin the final millisecond before UTC conversion on both readers. Only
-- generated keys change. Keep the original precision, offset and history.
-- Rebuild the affected indexes so this also repairs existing databases.

DROP INDEX idx_mappings_utc;
ALTER TABLE mappings DROP COLUMN last_seen_utc;
ALTER TABLE mappings ADD COLUMN last_seen_utc TEXT
    GENERATED ALWAYS AS (COALESCE(CASE WHEN substr(last_seen, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(last_seen, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', last_seen) END, '')) VIRTUAL;
CREATE INDEX idx_mappings_utc ON mappings(is_active, last_seen_utc, ip);

DROP INDEX idx_ip_sessions_active_utc;
ALTER TABLE ip_sessions DROP COLUMN last_seen_utc;
ALTER TABLE ip_sessions ADD COLUMN last_seen_utc TEXT
    GENERATED ALWAYS AS (COALESCE(CASE WHEN substr(last_seen, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(last_seen, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', last_seen) END, '')) VIRTUAL;
CREATE INDEX idx_ip_sessions_active_utc ON ip_sessions(last_seen_utc) WHERE is_active = 1;

DROP INDEX idx_conflicts_detected_utc;
DROP INDEX idx_conflicts_open_utc;
ALTER TABLE conflicts DROP COLUMN detected_at_utc;
ALTER TABLE conflicts ADD COLUMN detected_at_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(detected_at, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(detected_at, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', detected_at) END) VIRTUAL;
CREATE INDEX idx_conflicts_detected_utc ON conflicts(detected_at_utc);
CREATE INDEX idx_conflicts_open_utc ON conflicts(conflict_type, detected_at_utc)
    WHERE resolved_at IS NULL;

DROP INDEX idx_events_timestamp_utc;
ALTER TABLE events DROP COLUMN timestamp_utc;
ALTER TABLE events ADD COLUMN timestamp_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(timestamp, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(timestamp, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', timestamp) END) VIRTUAL;
CREATE INDEX idx_events_timestamp_utc ON events(timestamp_utc);

DROP INDEX idx_alert_history_fired_utc;
ALTER TABLE alert_history DROP COLUMN fired_at_utc;
ALTER TABLE alert_history ADD COLUMN fired_at_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(fired_at, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(fired_at, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', fired_at) END) VIRTUAL;
CREATE INDEX idx_alert_history_fired_utc ON alert_history(fired_at_utc);

DROP INDEX idx_audit_log_timestamp_utc;
ALTER TABLE audit_log DROP COLUMN timestamp_utc;
ALTER TABLE audit_log ADD COLUMN timestamp_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(timestamp, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(timestamp, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', timestamp) END) VIRTUAL;
CREATE INDEX idx_audit_log_timestamp_utc ON audit_log(timestamp_utc);

DROP INDEX idx_notification_deliveries_utc;
ALTER TABLE notification_deliveries DROP COLUMN delivered_at_utc;
ALTER TABLE notification_deliveries ADD COLUMN delivered_at_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(delivered_at, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(delivered_at, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', delivered_at) END) VIRTUAL;
CREATE INDEX idx_notification_deliveries_utc ON notification_deliveries(delivered_at_utc);

DROP INDEX idx_firewall_push_history_utc;
ALTER TABLE firewall_push_history DROP COLUMN pushed_at_utc;
ALTER TABLE firewall_push_history ADD COLUMN pushed_at_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(pushed_at, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(pushed_at, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', pushed_at) END) VIRTUAL;
CREATE INDEX idx_firewall_push_history_utc ON firewall_push_history(pushed_at_utc);

DROP INDEX idx_report_snapshots_utc;
ALTER TABLE report_snapshots DROP COLUMN generated_at_utc;
ALTER TABLE report_snapshots ADD COLUMN generated_at_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(generated_at, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(generated_at, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', generated_at) END) VIRTUAL;
CREATE INDEX idx_report_snapshots_utc ON report_snapshots(generated_at_utc);

DROP INDEX idx_dns_cache_resolved_utc;
ALTER TABLE dns_cache DROP COLUMN resolved_at_utc;
ALTER TABLE dns_cache ADD COLUMN resolved_at_utc TEXT
    GENERATED ALWAYS AS (CASE WHEN substr(resolved_at, 20, 4) = '.999'
        THEN strftime('%Y-%m-%dT%H:%M:%S.999Z', replace(resolved_at, '.999', '.000'))
        ELSE strftime('%Y-%m-%dT%H:%M:%fZ', resolved_at) END) VIRTUAL;
CREATE INDEX idx_dns_cache_resolved_utc ON dns_cache(resolved_at_utc);

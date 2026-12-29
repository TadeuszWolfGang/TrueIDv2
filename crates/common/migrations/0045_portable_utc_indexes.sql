-- SQLite versions disagree on half-millisecond ties (e.g. .230500).
-- Round decimal fractions before UTC conversion, keeping 0036's .999 cap.
-- Rebuild the generated keys, including the export index added in 0041.
-- The original timestamps, offsets and submillisecond precision stay intact.

DROP INDEX idx_export_mappings;
DROP INDEX idx_mappings_utc;
ALTER TABLE mappings DROP COLUMN last_seen_utc;
ALTER TABLE mappings ADD COLUMN last_seen_utc TEXT
    GENERATED ALWAYS AS (COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(last_seen, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(last_seen, 1, 20) ||
                printf('%03d', min(999, CAST(substr(last_seen, 21, 3) AS INTEGER) +
                    (substr(last_seen, 24, 1) >= '5'))) ||
                ltrim(substr(last_seen, 24), '0123456789')
            ELSE last_seen END), '')) VIRTUAL;
CREATE INDEX idx_mappings_utc ON mappings(is_active, last_seen_utc, ip);
CREATE INDEX idx_export_mappings ON mappings(last_seen_utc DESC, ip ASC);

DROP INDEX idx_ip_sessions_active_utc;
ALTER TABLE ip_sessions DROP COLUMN last_seen_utc;
ALTER TABLE ip_sessions ADD COLUMN last_seen_utc TEXT
    GENERATED ALWAYS AS (COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(last_seen, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(last_seen, 1, 20) ||
                printf('%03d', min(999, CAST(substr(last_seen, 21, 3) AS INTEGER) +
                    (substr(last_seen, 24, 1) >= '5'))) ||
                ltrim(substr(last_seen, 24), '0123456789')
            ELSE last_seen END), '')) VIRTUAL;
CREATE INDEX idx_ip_sessions_active_utc ON ip_sessions(last_seen_utc) WHERE is_active = 1;

DROP INDEX idx_conflicts_detected_utc;
DROP INDEX idx_conflicts_open_utc;
ALTER TABLE conflicts DROP COLUMN detected_at_utc;
ALTER TABLE conflicts ADD COLUMN detected_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(detected_at, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(detected_at, 1, 20) ||
                printf('%03d', min(999, CAST(substr(detected_at, 21, 3) AS INTEGER) +
                    (substr(detected_at, 24, 1) >= '5'))) ||
                ltrim(substr(detected_at, 24), '0123456789')
            ELSE detected_at END)) VIRTUAL;
CREATE INDEX idx_conflicts_detected_utc ON conflicts(detected_at_utc);
CREATE INDEX idx_conflicts_open_utc ON conflicts(conflict_type, detected_at_utc)
    WHERE resolved_at IS NULL;

DROP INDEX idx_events_timestamp_utc;
ALTER TABLE events DROP COLUMN timestamp_utc;
ALTER TABLE events ADD COLUMN timestamp_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(timestamp, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(timestamp, 1, 20) ||
                printf('%03d', min(999, CAST(substr(timestamp, 21, 3) AS INTEGER) +
                    (substr(timestamp, 24, 1) >= '5'))) ||
                ltrim(substr(timestamp, 24), '0123456789')
            ELSE timestamp END)) VIRTUAL;
CREATE INDEX idx_events_timestamp_utc ON events(timestamp_utc);

DROP INDEX idx_alert_history_fired_utc;
ALTER TABLE alert_history DROP COLUMN fired_at_utc;
ALTER TABLE alert_history ADD COLUMN fired_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(fired_at, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(fired_at, 1, 20) ||
                printf('%03d', min(999, CAST(substr(fired_at, 21, 3) AS INTEGER) +
                    (substr(fired_at, 24, 1) >= '5'))) ||
                ltrim(substr(fired_at, 24), '0123456789')
            ELSE fired_at END)) VIRTUAL;
CREATE INDEX idx_alert_history_fired_utc ON alert_history(fired_at_utc);

DROP INDEX idx_audit_log_timestamp_utc;
ALTER TABLE audit_log DROP COLUMN timestamp_utc;
ALTER TABLE audit_log ADD COLUMN timestamp_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(timestamp, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(timestamp, 1, 20) ||
                printf('%03d', min(999, CAST(substr(timestamp, 21, 3) AS INTEGER) +
                    (substr(timestamp, 24, 1) >= '5'))) ||
                ltrim(substr(timestamp, 24), '0123456789')
            ELSE timestamp END)) VIRTUAL;
CREATE INDEX idx_audit_log_timestamp_utc ON audit_log(timestamp_utc);

DROP INDEX idx_notification_deliveries_utc;
ALTER TABLE notification_deliveries DROP COLUMN delivered_at_utc;
ALTER TABLE notification_deliveries ADD COLUMN delivered_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(delivered_at, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(delivered_at, 1, 20) ||
                printf('%03d', min(999, CAST(substr(delivered_at, 21, 3) AS INTEGER) +
                    (substr(delivered_at, 24, 1) >= '5'))) ||
                ltrim(substr(delivered_at, 24), '0123456789')
            ELSE delivered_at END)) VIRTUAL;
CREATE INDEX idx_notification_deliveries_utc ON notification_deliveries(delivered_at_utc);

DROP INDEX idx_firewall_push_history_utc;
ALTER TABLE firewall_push_history DROP COLUMN pushed_at_utc;
ALTER TABLE firewall_push_history ADD COLUMN pushed_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(pushed_at, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(pushed_at, 1, 20) ||
                printf('%03d', min(999, CAST(substr(pushed_at, 21, 3) AS INTEGER) +
                    (substr(pushed_at, 24, 1) >= '5'))) ||
                ltrim(substr(pushed_at, 24), '0123456789')
            ELSE pushed_at END)) VIRTUAL;
CREATE INDEX idx_firewall_push_history_utc ON firewall_push_history(pushed_at_utc);

DROP INDEX idx_report_snapshots_utc;
ALTER TABLE report_snapshots DROP COLUMN generated_at_utc;
ALTER TABLE report_snapshots ADD COLUMN generated_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(generated_at, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(generated_at, 1, 20) ||
                printf('%03d', min(999, CAST(substr(generated_at, 21, 3) AS INTEGER) +
                    (substr(generated_at, 24, 1) >= '5'))) ||
                ltrim(substr(generated_at, 24), '0123456789')
            ELSE generated_at END)) VIRTUAL;
CREATE INDEX idx_report_snapshots_utc ON report_snapshots(generated_at_utc);

DROP INDEX idx_dns_cache_resolved_utc;
ALTER TABLE dns_cache DROP COLUMN resolved_at_utc;
ALTER TABLE dns_cache ADD COLUMN resolved_at_utc TEXT
    GENERATED ALWAYS AS (strftime('%Y-%m-%dT%H:%M:%fZ',
        CASE WHEN substr(resolved_at, 20, 5) GLOB '.[0-9][0-9][0-9][0-9]'
            THEN substr(resolved_at, 1, 20) ||
                printf('%03d', min(999, CAST(substr(resolved_at, 21, 3) AS INTEGER) +
                    (substr(resolved_at, 24, 1) >= '5'))) ||
                ltrim(substr(resolved_at, 24), '0123456789')
            ELSE resolved_at END)) VIRTUAL;
CREATE INDEX idx_dns_cache_resolved_utc ON dns_cache(resolved_at_utc);

-- Event references survive independent retention of the original history.
ALTER TABLE conflicts ADD COLUMN event_id INTEGER;
ALTER TABLE alert_history ADD COLUMN event_id INTEGER;
ALTER TABLE notification_deliveries ADD COLUMN delivery_id TEXT;
CREATE UNIQUE INDEX idx_notification_delivery_id ON notification_deliveries(delivery_id);

-- Cooldown is independent of the optional audit log. A suppressed firing
-- never extends the window. Only one day can matter (max cooldown 86400).
CREATE TABLE alert_cooldowns (
    rule_id INTEGER NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    ip TEXT NOT NULL, mac TEXT NOT NULL, username TEXT NOT NULL, source TEXT NOT NULL,
    last_ms INTEGER NOT NULL,
    PRIMARY KEY (rule_id, ip, mac, username, source)
) WITHOUT ROWID;
CREATE INDEX idx_alert_cooldowns_last ON alert_cooldowns(last_ms);
INSERT INTO alert_cooldowns
SELECT rule_id, coalesce(ip,''), coalesce(mac,''), coalesce(user_name,''), coalesce(source,''),
       max(round(unixepoch(fired_at_utc, 'subsec') * 1000))
FROM alert_history
WHERE webhook_status IS NOT 'skipped'
  AND fired_at_utc > strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 day')
  AND EXISTS (SELECT 1 FROM alert_rules r WHERE r.id = rule_id)
GROUP BY 1,2,3,4,5;

-- One independent acknowledgement per recipient. Only pending work is
-- retained here. The payload excludes webhook headers and channel secrets.
CREATE TABLE publication_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL UNIQUE DEFAULT (lower(hex(randomblob(16)))),
    event_id INTEGER,
    alert_history_id INTEGER REFERENCES alert_history(id) ON DELETE SET NULL,
    destination TEXT NOT NULL CHECK (destination IN ('sse','siem','webhook','channel')),
    target_id INTEGER NOT NULL,
    target_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    ready_at INTEGER NOT NULL DEFAULT (unixepoch()),
    last_error TEXT
);
CREATE INDEX idx_publication_ready ON publication_outbox(ready_at,seq);
CREATE INDEX idx_publication_recipient ON publication_outbox(destination,target_id,seq);

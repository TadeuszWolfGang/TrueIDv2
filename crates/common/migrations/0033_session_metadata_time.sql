-- A session can receive observations without a MAC. Keep the time of its
-- last hardware observation separate from its latest identity observation.
ALTER TABLE ip_sessions ADD COLUMN metadata_at DATETIME;

-- A session written before 0032 has no confidence or vendor of its own.
-- Recover them only from the same observation, never from another owner.
UPDATE ip_sessions AS s
SET confidence = m.confidence, vendor = COALESCE(s.vendor, m.vendor)
FROM mappings AS m
WHERE s.confidence IS NULL AND s.is_active = 1 AND m.is_active = 1
  AND m.ip = s.ip AND m.user = s.user AND m.source = s.source
  AND m.last_seen_utc = s.last_seen_utc AND s.last_seen_utc <> ''
  AND m.mac IS s.mac;

-- Preserve active mappings created before per-user sessions existed.
INSERT INTO ip_sessions (ip, user, source, session_start, last_seen, mac, vendor, confidence)
SELECT m.ip, m.user, m.source, m.last_seen, m.last_seen, m.mac, m.vendor, m.confidence
FROM mappings m
WHERE m.is_active = 1 AND m.last_seen_utc <> ''
  AND NOT EXISTS (SELECT 1 FROM ip_sessions s WHERE s.ip = m.ip);

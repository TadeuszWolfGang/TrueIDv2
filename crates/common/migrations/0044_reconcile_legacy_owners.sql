-- Legacy deletion removed the mapping but could leave a live session.
-- Preserve the session history, without letting that owner reappear.
UPDATE ip_sessions AS s SET is_active = 0
WHERE s.is_active = 1 AND NOT EXISTS (SELECT 1 FROM mappings AS m WHERE m.ip = s.ip);

-- Before 0034 the last arrival could also override a *newer* observation
-- from the same source. Keep the existing policy revision (including custom
-- priorities). The engine consumes this marker in the projection transaction.
INSERT INTO config (key, value)
SELECT 'rebuild_legacy_owners_44', '1'
WHERE EXISTS (SELECT ip FROM ip_sessions WHERE is_active = 1 GROUP BY ip HAVING count(*) > 1);

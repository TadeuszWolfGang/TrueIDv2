-- Keep the four existing pairs in config. VPN used to have fixed priority 2.
INSERT INTO config (key, value) VALUES
    ('source_priority_vpn_anyconnect', '2'),
    ('source_priority_vpn_globalprotect', '2'),
    ('source_priority_vpn_fortinet', '2'),
    ('default_confidence_vpn_anyconnect', '80'),
    ('default_confidence_vpn_globalprotect', '80'),
    ('default_confidence_vpn_fortinet', '80')
ON CONFLICT(key) DO NOTHING;

-- Only an existing competition between sources can have the wrong winner.
-- Zero requests a one-time rebuild before serving traffic after the upgrade.
INSERT INTO config (key, value)
SELECT 'identity_policy_version', CASE WHEN EXISTS (
    SELECT ip FROM ip_sessions WHERE is_active = 1
    GROUP BY ip HAVING MIN(source) <> MAX(source)
) THEN '0' ELSE '1' END;

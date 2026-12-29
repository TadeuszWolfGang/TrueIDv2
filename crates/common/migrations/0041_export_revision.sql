-- Export version is separate from the connector's ownership snapshot.
CREATE TABLE export_revision (kind TEXT PRIMARY KEY, version TEXT NOT NULL);
INSERT INTO export_revision VALUES ('mappings',hex(randomblob(16))), ('events',hex(randomblob(16)));
CREATE INDEX idx_export_mappings ON mappings(last_seen_utc DESC, ip ASC);
CREATE TRIGGER export_events_update AFTER UPDATE ON events BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='events';
END;
CREATE TRIGGER export_events_delete AFTER DELETE ON events BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='events';
END;
CREATE TRIGGER export_events_insert AFTER INSERT ON events BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='events';
END;
CREATE TRIGGER export_subnets_update AFTER UPDATE ON subnets BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_subnets_delete AFTER DELETE ON subnets BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_subnets_insert AFTER INSERT ON subnets BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_dns_cache_update AFTER UPDATE ON dns_cache BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_dns_cache_delete AFTER DELETE ON dns_cache BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_dns_cache_insert AFTER INSERT ON dns_cache BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_ip_sessions_update AFTER UPDATE ON ip_sessions BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_ip_sessions_delete AFTER DELETE ON ip_sessions BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_ip_sessions_insert AFTER INSERT ON ip_sessions BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_ip_tags_update AFTER UPDATE ON ip_tags BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_ip_tags_delete AFTER DELETE ON ip_tags BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_ip_tags_insert AFTER INSERT ON ip_tags BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_user_groups_update AFTER UPDATE ON user_groups BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_user_groups_delete AFTER DELETE ON user_groups BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;
CREATE TRIGGER export_user_groups_insert AFTER INSERT ON user_groups BEGIN
    UPDATE export_revision SET version=hex(randomblob(16)) WHERE kind='mappings';
END;

-- New opaque version in the same commit, including after a database restore.
CREATE TABLE mapping_snapshot (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version TEXT NOT NULL);
INSERT INTO mapping_snapshot VALUES (1, hex(randomblob(16)));
CREATE TRIGGER mapping_snapshot_insert AFTER INSERT ON mappings BEGIN
    UPDATE mapping_snapshot SET version=hex(randomblob(16)) WHERE singleton=1;
END;
CREATE TRIGGER mapping_snapshot_update AFTER UPDATE ON mappings BEGIN
    UPDATE mapping_snapshot SET version=hex(randomblob(16)) WHERE singleton=1;
END;
CREATE TRIGGER mapping_snapshot_delete AFTER DELETE ON mappings BEGIN
    UPDATE mapping_snapshot SET version=hex(randomblob(16)) WHERE singleton=1;
END;

-- One durable FIFO per destination. Include jobs created before this migration.
ALTER TABLE siem_targets ADD COLUMN queue_limit INTEGER NOT NULL DEFAULT 10000 CHECK(queue_limit>0);
ALTER TABLE siem_targets ADD COLUMN events_pending INTEGER NOT NULL DEFAULT 0;
ALTER TABLE siem_targets ADD COLUMN events_rejected INTEGER NOT NULL DEFAULT 0;
ALTER TABLE siem_targets ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
UPDATE siem_targets SET events_pending = (SELECT COUNT(*) FROM publication_outbox
    WHERE destination='siem' AND target_id=siem_targets.id);
CREATE TRIGGER siem_enqueue AFTER INSERT ON publication_outbox WHEN NEW.destination='siem' BEGIN
    UPDATE siem_targets SET events_pending=events_pending+1 WHERE id=NEW.target_id;
END;
CREATE TRIGGER siem_dequeue AFTER DELETE ON publication_outbox WHEN OLD.destination='siem' BEGIN
    UPDATE siem_targets SET events_pending=events_pending-1 WHERE id=OLD.target_id;
END;

-- event id is the Windows event type. Record id is the channel-local sequence.
ALTER TABLE events ADD COLUMN windows_event_id INTEGER;
ALTER TABLE events ADD COLUMN windows_record_id TEXT;
ALTER TABLE events ADD COLUMN agent TEXT;
ALTER TABLE events ADD COLUMN event_kind TEXT;
ALTER TABLE events ADD COLUMN outcome TEXT;
ALTER TABLE events ADD COLUMN source_time TEXT;
ALTER TABLE events ADD COLUMN received_at TEXT;
ALTER TABLE events ADD COLUMN source_status TEXT;
CREATE TABLE dhcp_releases (
    ip TEXT NOT NULL, mac TEXT NOT NULL, released_at TEXT NOT NULL,
    PRIMARY KEY (ip, mac)
);

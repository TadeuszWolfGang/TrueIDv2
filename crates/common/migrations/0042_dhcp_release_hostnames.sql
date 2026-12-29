-- A named release applies only to that host. A release without a host
-- still covers any host using the same address and hardware.
CREATE TABLE dhcp_releases_v42 (
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    hostname TEXT NOT NULL COLLATE NOCASE DEFAULT '',
    released_at TEXT NOT NULL,
    PRIMARY KEY (ip, mac, hostname)
);

-- Older releases carried no hostname. Preserve their replay protection.
INSERT INTO dhcp_releases_v42 (ip, mac, released_at)
SELECT ip, mac, released_at FROM dhcp_releases;
DROP TABLE dhcp_releases;
ALTER TABLE dhcp_releases_v42 RENAME TO dhcp_releases;

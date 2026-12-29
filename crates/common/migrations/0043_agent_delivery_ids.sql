-- Acknowledged Windows deliveries deduplicate for the lifetime of the event.
-- Historical events and other sources have no delivery ID.
ALTER TABLE events ADD COLUMN agent_delivery_id TEXT;
CREATE UNIQUE INDEX idx_events_agent_delivery_id ON events (agent_delivery_id)
    WHERE agent_delivery_id IS NOT NULL;

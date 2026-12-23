-- An audit query naming a client, an event type and a start time. With only
-- single-column indexes SQLite reads every row of the client it names, and one
-- client can be most of the table.
--
-- idx_events_client and idx_events_type stay: a cursor read by either one
-- depends on their entries being in id order, which a timestamp column breaks.
CREATE INDEX IF NOT EXISTS idx_events_client_type_time ON events(client_ip, event_type, timestamp);

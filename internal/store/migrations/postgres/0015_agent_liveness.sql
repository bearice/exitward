-- Exitward: server-side gateway liveness (agent lost alerts).
--
-- agents.lost_at is when the liveness monitor declared the gateway lost (no
-- heartbeat received for the lost threshold); lost_last_heartbeat_at is the
-- last heartbeat received before that outage. Both are NULL when the gateway
-- is not lost. Persisting them keeps one alert per outage across server
-- restarts and lets a recovery that happened while the server was down still
-- send its recovery notice. Additive only: existing rows start not lost.
--
-- heartbeat_seq counts received heartbeats and lost_heartbeat_seq records it
-- when the gateway was declared lost: any heartbeat received afterwards ends
-- the outage, whatever the server wall clock did in between (a backward clock
-- step must not keep a reporting gateway lost).
ALTER TABLE agents ADD COLUMN lost_at TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN lost_last_heartbeat_at TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN heartbeat_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN lost_heartbeat_seq BIGINT;

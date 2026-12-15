-- Run ONCE as a dedicated non-login owner in a trusted, durable PostgreSQL 17+ database.
-- The operator creates the mcpshield_guard role separately. No runtime DDL.
BEGIN;
CREATE SCHEMA mcpshield;
REVOKE ALL ON SCHEMA mcpshield FROM PUBLIC;
CREATE TABLE mcpshield.clock (
    singleton boolean PRIMARY KEY CHECK (singleton),
    ledger_id uuid NOT NULL,
    last_seen bigint NOT NULL
);
INSERT INTO mcpshield.clock VALUES (true, pg_catalog.gen_random_uuid(), 0);
CREATE TABLE mcpshield.spent (grant_id uuid PRIMARY KEY);

CREATE FUNCTION mcpshield.consume_v1(expected uuid, token uuid, issued bigint, expires bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    previous bigint;
    observed bigint;
BEGIN
    SELECT last_seen INTO STRICT previous FROM mcpshield.clock
        WHERE singleton AND ledger_id = expected FOR UPDATE;
    observed := floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF observed < previous OR observed < issued OR observed >= expires
       OR expires - issued > 300 OR current_setting('fsync') <> 'on' THEN
        RETURN false;
    END IF;
    INSERT INTO mcpshield.spent VALUES (token) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    UPDATE mcpshield.clock SET last_seen = observed WHERE singleton;
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION mcpshield.consume_v1(uuid, uuid, bigint, bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA mcpshield TO mcpshield_guard;
GRANT EXECUTE ON FUNCTION mcpshield.consume_v1(uuid, uuid, bigint, bigint) TO mcpshield_guard;
COMMIT;
SELECT ledger_id FROM mcpshield.clock;

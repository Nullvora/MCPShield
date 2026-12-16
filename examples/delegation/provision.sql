-- Run once as a dedicated non-login owner. The admin creates mcpshield_guard separately.
-- The guard role cannot revoke, reset or inspect usage; only the trusted owner can revoke.
BEGIN;
CREATE SCHEMA mcpshield_delegate;
REVOKE ALL ON SCHEMA mcpshield_delegate FROM PUBLIC;
CREATE TABLE mcpshield_delegate.clock (singleton boolean PRIMARY KEY CHECK(singleton), ledger_id uuid NOT NULL, last_seen bigint NOT NULL);
INSERT INTO mcpshield_delegate.clock VALUES (true, pg_catalog.gen_random_uuid(), 0);
CREATE TABLE mcpshield_delegate.used (id uuid PRIMARY KEY, digest text NOT NULL, units bigint NOT NULL CHECK (units > 0));
CREATE TABLE mcpshield_delegate.revoked (id uuid PRIMARY KEY);
CREATE FUNCTION mcpshield_delegate.consume_v1(expected uuid, chain jsonb, amount bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    previous bigint;
    observed bigint;
    entry record;
    prior record;
    total integer;
BEGIN
    SELECT last_seen INTO STRICT previous FROM mcpshield_delegate.clock WHERE singleton AND ledger_id=expected FOR UPDATE;
    observed := floor(extract(epoch FROM clock_timestamp()))::bigint;
    total := jsonb_array_length(chain);
    IF total NOT BETWEEN 2 AND 8 OR amount NOT BETWEEN 1 AND 9007199254740991
       OR observed < previous OR current_setting('fsync') <> 'on' THEN RETURN false; END IF;
    IF (SELECT count(DISTINCT value->>'id') FROM jsonb_array_elements(chain)) <> total THEN RETURN false; END IF;
    -- All validation precedes all writes. Trusted guard validates signatures and chain scope.
    FOR entry IN SELECT value, ordinality FROM jsonb_array_elements(chain) WITH ORDINALITY LOOP
        IF entry.value->>'id' IS NULL OR entry.value->>'digest' IS NULL OR entry.value->>'limit' IS NULL
           OR entry.value->>'issued' IS NULL OR entry.value->>'expires' IS NULL
           OR (entry.value->>'issued')::bigint > observed OR (entry.value->>'expires')::bigint <= observed
           OR (entry.value->>'expires')::bigint - (entry.value->>'issued')::bigint NOT BETWEEN 1 AND 300
           OR (entry.value->>'limit')::bigint NOT BETWEEN amount AND 9007199254740991
           OR EXISTS (SELECT 1 FROM mcpshield_delegate.revoked WHERE id=(entry.value->>'id')::uuid) THEN RETURN false; END IF;
        SELECT digest, units INTO prior FROM mcpshield_delegate.used WHERE id=(entry.value->>'id')::uuid;
        IF FOUND AND (prior.digest <> (entry.value->>'digest') OR entry.ordinality=total
                      OR prior.units > (entry.value->>'limit')::bigint-amount) THEN RETURN false; END IF;
    END LOOP;
    FOR entry IN SELECT value FROM jsonb_array_elements(chain) LOOP
        INSERT INTO mcpshield_delegate.used AS u VALUES ((entry.value->>'id')::uuid, entry.value->>'digest', amount)
        ON CONFLICT(id) DO UPDATE SET units=u.units+excluded.units;
    END LOOP;
    UPDATE mcpshield_delegate.clock SET last_seen=observed WHERE singleton;
    RETURN true;
END;
$$;
CREATE FUNCTION mcpshield_delegate.revoke_v1(expected uuid, target uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER STRICT
SET search_path = pg_catalog, pg_temp AS $$
DECLARE previous bigint; observed bigint;
BEGIN
    SELECT last_seen INTO STRICT previous FROM mcpshield_delegate.clock WHERE singleton AND ledger_id=expected FOR UPDATE;
    observed := floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF observed < previous OR current_setting('fsync') <> 'on' THEN RAISE EXCEPTION 'invalid ledger clock or durability'; END IF;
    PERFORM set_config('synchronous_commit', 'on', true);
    INSERT INTO mcpshield_delegate.revoked VALUES(target) ON CONFLICT DO NOTHING;
    UPDATE mcpshield_delegate.clock SET last_seen=observed WHERE singleton;
END;
$$;
REVOKE ALL ON FUNCTION mcpshield_delegate.consume_v1(uuid,jsonb,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION mcpshield_delegate.revoke_v1(uuid,uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA mcpshield_delegate TO mcpshield_guard;
GRANT EXECUTE ON FUNCTION mcpshield_delegate.consume_v1(uuid,jsonb,bigint) TO mcpshield_guard;
COMMIT;
SELECT ledger_id FROM mcpshield_delegate.clock;

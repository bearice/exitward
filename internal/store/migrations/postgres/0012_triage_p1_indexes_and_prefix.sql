-- Exitward triage P1 (PostgreSQL dialect): additive only.
--
-- 1. flow_summaries target lookups (get_flow_timeline / GET /api/v1/flows
--    ?target=). An IP literal target matches dst_ip only and walks
--    idx_flows_dst (0001); a domain target is one bounded index walk per
--    column (matched_domain via idx_flows_domain from 0001, sni and
--    http_host via the indexes below) merged with UNION. The former single
--    OR across unindexed sni / http_host scanned every flow of the network.
CREATE INDEX IF NOT EXISTS idx_flow_summaries_net_sni_started ON flow_summaries (network_id, sni, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_flow_summaries_net_http_host_started ON flow_summaries (network_id, http_host, started_at DESC);

-- 2. signal_suppressions.match_kind also admits 'signature_prefix'
--    (case-insensitive prefix match on signature_or_scenario for
--    rotating-SID families). Replace ONLY the original 0005 CHECK
--    (match_kind IN ('sid', 'scenario_exact')), identified by its normalized
--    definition (pg_get_constraintdef) computed by PostgreSQL itself from an
--    identical constraint on a temporary probe table, whatever its name.
--    Every other CHECK constraint is left intact. The migration fails closed
--    when the original constraint is missing or present more than once. No
--    rows are rewritten; indexes are untouched.
DO $$
DECLARE
    expected text;
    matched  text[];
BEGIN
    CREATE TEMP TABLE exitward_0012_match_kind_probe (
        match_kind TEXT NOT NULL CHECK (match_kind IN ('sid', 'scenario_exact'))
    ) ON COMMIT DROP;
    SELECT pg_get_constraintdef(con.oid) INTO STRICT expected
    FROM pg_constraint con
    WHERE con.conrelid = 'exitward_0012_match_kind_probe'::regclass AND con.contype = 'c';
    DROP TABLE exitward_0012_match_kind_probe;

    SELECT array_agg(con.conname::text ORDER BY con.conname) INTO matched
    FROM pg_constraint con
    WHERE con.conrelid = 'signal_suppressions'::regclass
      AND con.contype = 'c'
      AND pg_get_constraintdef(con.oid) = expected;

    IF matched IS NULL OR array_length(matched, 1) <> 1 THEN
        RAISE EXCEPTION '0012_triage_p1_indexes_and_prefix: expected exactly one signal_suppressions constraint %, found %',
            expected, COALESCE(matched, ARRAY[]::text[])
            USING HINT = 'Restore the original match_kind CHECK from 0005 (or remove the duplicate) and re-run the migration.';
    END IF;
    EXECUTE format('ALTER TABLE signal_suppressions DROP CONSTRAINT %I', matched[1]);
END
$$;

ALTER TABLE signal_suppressions ADD CONSTRAINT signal_suppressions_match_kind_check
    CHECK (match_kind IN ('sid', 'scenario_exact', 'signature_prefix'));

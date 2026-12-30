-- Exitward host_address_bindings source "k8s_pod" (PostgreSQL dialect).
-- Kubernetes Pod workload identity adapter (internal/adapters/k8s) bindings.
-- Replace ONLY the original 0001_init CHECK
--   (source IN ('static_inventory', 'cidr_map', 'observed'))
-- with one that also allows 'k8s_pod'. The original is identified by its
-- normalized definition (pg_get_constraintdef), computed by PostgreSQL itself
-- from an identical constraint on a temporary probe table, whatever its name.
-- Every other CHECK constraint (e.g. a site-specific CHECK (source <> ...))
-- is left intact. The migration fails closed when the original constraint is
-- missing or present more than once. No rows are rewritten; foreign keys and
-- indexes are untouched.
DO $$
DECLARE
    expected text;
    matched  text[];
BEGIN
    CREATE TEMP TABLE exitward_0011_source_probe (
        source TEXT NOT NULL CHECK (source IN ('static_inventory', 'cidr_map', 'observed'))
    ) ON COMMIT DROP;
    SELECT pg_get_constraintdef(con.oid) INTO STRICT expected
    FROM pg_constraint con
    WHERE con.conrelid = 'exitward_0011_source_probe'::regclass AND con.contype = 'c';
    DROP TABLE exitward_0011_source_probe;

    SELECT array_agg(con.conname::text ORDER BY con.conname) INTO matched
    FROM pg_constraint con
    WHERE con.conrelid = 'host_address_bindings'::regclass
      AND con.contype = 'c'
      AND pg_get_constraintdef(con.oid) = expected;

    IF matched IS NULL OR array_length(matched, 1) <> 1 THEN
        RAISE EXCEPTION '0011_k8s_pod_source: expected exactly one host_address_bindings constraint %, found %',
            expected, COALESCE(matched, ARRAY[]::text[])
            USING HINT = 'Restore the original source CHECK from 0001_init (or remove the duplicate) and re-run the migration.';
    END IF;
    EXECUTE format('ALTER TABLE host_address_bindings DROP CONSTRAINT %I', matched[1]);
END
$$;

ALTER TABLE host_address_bindings ADD CONSTRAINT host_address_bindings_source_check
    CHECK (source IN ('static_inventory', 'cidr_map', 'observed', 'k8s_pod'));

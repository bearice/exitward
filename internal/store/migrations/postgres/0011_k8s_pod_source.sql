-- Exitward host_address_bindings source "k8s_pod" (PostgreSQL dialect).
-- Kubernetes Pod workload identity adapter (internal/adapters/k8s) bindings.
-- Replace the host_address_bindings.source CHECK constraint with one that also
-- allows 'k8s_pod'. 0001_init declared it inline (normally named
-- host_address_bindings_source_check); drop every CHECK constraint covering
-- exactly the source column, whatever its name, before adding the canonical
-- one. No rows are rewritten; foreign keys and indexes are untouched.
DO $$
DECLARE
    c RECORD;
BEGIN
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        JOIN pg_attribute att
          ON att.attrelid = con.conrelid
         AND att.attname = 'source'
        WHERE con.conrelid = 'host_address_bindings'::regclass
          AND con.contype = 'c'
          AND con.conkey = ARRAY[att.attnum]
    LOOP
        EXECUTE format('ALTER TABLE host_address_bindings DROP CONSTRAINT %I', c.conname);
    END LOOP;
END
$$;

ALTER TABLE host_address_bindings ADD CONSTRAINT host_address_bindings_source_check
    CHECK (source IN ('static_inventory', 'cidr_map', 'observed', 'k8s_pod'));

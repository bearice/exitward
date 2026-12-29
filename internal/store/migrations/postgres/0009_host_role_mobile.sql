-- Exitward host role "mobile" (PostgreSQL dialect).
-- Replace the hosts.role CHECK constraint with one that also allows 'mobile'.
-- 0001_init declared it inline, so its name is normally the auto-generated
-- hosts_role_check; drop every CHECK constraint that covers exactly the role
-- column (whatever its name) before adding the canonical one, so no stricter
-- leftover constraint can keep rejecting 'mobile'. No rows are rewritten and no
-- child rows (host_address_bindings, host_mac_aliases) are touched.
DO $$
DECLARE
    c RECORD;
BEGIN
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        JOIN pg_attribute att
          ON att.attrelid = con.conrelid
         AND att.attname = 'role'
        WHERE con.conrelid = 'hosts'::regclass
          AND con.contype = 'c'
          AND con.conkey = ARRAY[att.attnum]
    LOOP
        EXECUTE format('ALTER TABLE hosts DROP CONSTRAINT %I', c.conname);
    END LOOP;
END
$$;

ALTER TABLE hosts ADD CONSTRAINT hosts_role_check
    CHECK (role IN ('server', 'workstation', 'mobile', 'infra', 'iot', 'container', 'vpn_client', 'unknown'));

-- Match Supabase service-role passwords to the provisioned Postgres password.
\set pgpass `echo "$POSTGRES_PASSWORD"`
CREATE OR REPLACE FUNCTION themis_set_role_passwords(pass text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticator') THEN EXECUTE format('ALTER USER authenticator WITH PASSWORD %L', pass); END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supabase_auth_admin') THEN EXECUTE format('ALTER USER supabase_auth_admin WITH PASSWORD %L', pass); END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supabase_functions_admin') THEN EXECUTE format('ALTER USER supabase_functions_admin WITH PASSWORD %L', pass); END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supabase_storage_admin') THEN EXECUTE format('ALTER USER supabase_storage_admin WITH PASSWORD %L', pass); END IF;
END
$$;
SELECT themis_set_role_passwords(:'pgpass');
DROP FUNCTION themis_set_role_passwords;

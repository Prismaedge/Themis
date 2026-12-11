-- Themis uses the service connection for migrations. No public table grants are
-- created here; anon and authenticated users do not receive event history.
CREATE SCHEMA IF NOT EXISTS themis;

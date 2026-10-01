-- Run from an interactive psql session connected to the existing application database
-- as its PostgreSQL administrator. Password prompts are silent; values are not echoed.
\set ON_ERROR_STOP on
SELECT current_database() AS current_db \gset
\prompt 'OpsPilot application database role: ' OPSPILOT_DB_USER
\prompt -s 'OpsPilot application database password: ' OPSPILOT_DB_PASSWORD
\prompt 'OpsPilot Bridge database role: ' OPSPILOT_BRIDGE_DB_USER
\prompt -s 'OpsPilot Bridge database password: ' OPSPILOT_BRIDGE_DB_PASSWORD

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'OPSPILOT_DB_USER', :'OPSPILOT_DB_PASSWORD')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'OPSPILOT_DB_USER')\gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'OPSPILOT_DB_USER', :'OPSPILOT_DB_PASSWORD')\gexec
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'OPSPILOT_BRIDGE_DB_USER', :'OPSPILOT_BRIDGE_DB_PASSWORD')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'OPSPILOT_BRIDGE_DB_USER')\gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'OPSPILOT_BRIDGE_DB_USER', :'OPSPILOT_BRIDGE_DB_PASSWORD')\gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'current_db', :'OPSPILOT_DB_USER')\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'current_db', :'OPSPILOT_BRIDGE_DB_USER')\gexec
SELECT format('CREATE SCHEMA IF NOT EXISTS opspilot_app AUTHORIZATION %I', :'OPSPILOT_DB_USER')
WHERE NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='opspilot_app')\gexec
SELECT format('ALTER SCHEMA opspilot_app OWNER TO %I', :'OPSPILOT_DB_USER')\gexec
SELECT format('CREATE SCHEMA IF NOT EXISTS opspilot_bridge AUTHORIZATION %I', :'OPSPILOT_BRIDGE_DB_USER')
WHERE NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='opspilot_bridge')\gexec
SELECT format('ALTER SCHEMA opspilot_bridge OWNER TO %I', :'OPSPILOT_BRIDGE_DB_USER')\gexec
SELECT format('GRANT USAGE, CREATE ON SCHEMA opspilot_app TO %I', :'OPSPILOT_DB_USER')\gexec
SELECT format('GRANT USAGE, CREATE ON SCHEMA opspilot_bridge TO %I', :'OPSPILOT_BRIDGE_DB_USER')\gexec
SELECT format('REVOKE CREATE ON SCHEMA public FROM %I', :'OPSPILOT_DB_USER')\gexec
SELECT format('REVOKE CREATE ON SCHEMA public FROM %I', :'OPSPILOT_BRIDGE_DB_USER')\gexec

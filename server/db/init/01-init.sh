#!/bin/sh
# Runs once, the first time the PostgreSQL container starts with an empty data volume.
# Creates the messages table and a least-privilege role for the API server.
set -eu

psql -v ON_ERROR_STOP=1 \
     -v app_password="$APP_DB_PASSWORD" \
     -v db_name="$POSTGRES_DB" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'

-- Cipher text only. The server can't decrypt anything stored here.
-- These CHECKs repeat the API's validation so bad data can't get in
-- even if the API code has a bug.
CREATE TABLE messages (
    msg_index   VARCHAR(64) PRIMARY KEY
                CHECK (msg_index ~ '^[A-Za-z0-9_-]{1,64}$'),
    version     SMALLINT    NOT NULL CHECK (version >= 1),
    kdf         TEXT        NOT NULL CHECK (kdf = 'PBKDF2-SHA256'),
    iterations  INTEGER     NOT NULL CHECK (iterations BETWEEN 100000 AND 2000000),
    salt        BYTEA       NOT NULL CHECK (octet_length(salt) = 16),
    iv          BYTEA       NOT NULL CHECK (octet_length(iv) = 12),
    ciphertext  BYTEA       NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65536),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The API connects as this role. It can read and add messages, but it can't
-- change or delete them, alter tables, or create new objects.
CREATE ROLE msgboard_app LOGIN PASSWORD :'app_password';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO msgboard_app;
GRANT USAGE ON SCHEMA public TO msgboard_app;
GRANT SELECT, INSERT ON messages TO msgboard_app;
SQL

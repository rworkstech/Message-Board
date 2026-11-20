#!/bin/sh
# Users, login challenges, and sessions. See user-keys-writeup.md.
#
# Runs automatically after 01-init.sh when the data volume is empty. To add these tables to
# a database that already exists, run it once by hand:
#   docker compose exec db sh /docker-entrypoint-initdb.d/02-users.sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'

-- Only public keys are stored. The server never sees a private key.
-- Usernames are stored lowercased, so "Alice" and "alice" are the same user.
CREATE TABLE users (
    username        VARCHAR(32) PRIMARY KEY
                    CHECK (username ~ '^[a-z][a-z0-9_-]{2,31}$'),
    -- SPKI DER. RSA-3072 with e = 65537 is always 422 bytes; P-256 is always 91 bytes.
    enc_public_key  BYTEA       NOT NULL CHECK (octet_length(enc_public_key) = 422),
    sign_public_key BYTEA       NOT NULL CHECK (octet_length(sign_public_key) = 91),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Each challenge is deleted when it is used, so it can only be tried once.
CREATE TABLE login_challenges (
    challenge   BYTEA       PRIMARY KEY CHECK (octet_length(challenge) = 32),
    username    VARCHAR(32) NOT NULL REFERENCES users (username) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX login_challenges_username ON login_challenges (username);
CREATE INDEX login_challenges_expires ON login_challenges (expires_at);

-- Only the SHA-256 of the session token is stored, so a copy of this table
-- can't be used to log in.
CREATE TABLE sessions (
    token_hash      BYTEA       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    username        VARCHAR(32) NOT NULL REFERENCES users (username) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    CHECK (idle_expires_at <= expires_at)
);
CREATE INDEX sessions_expires ON sessions (expires_at);

-- The API can add users but not change or delete them. Challenges and sessions
-- are short-lived, so it can delete those.
GRANT SELECT, INSERT ON users TO msgboard_app;
GRANT SELECT, INSERT, DELETE ON login_challenges TO msgboard_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions TO msgboard_app;
SQL

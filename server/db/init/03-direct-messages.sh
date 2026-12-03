#!/bin/sh
# Direct messages between users: end-to-end encrypted in the browser.
#
# Runs automatically after 02-users.sh when the data volume is empty. To add this table to a
# database that already exists, run it once by hand:
#   docker compose exec db sh /docker-entrypoint-initdb.d/03-direct-messages.sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'

-- Cipher text only. The AES key that encrypted each message is stored wrapped with the
-- recipient's RSA public key, and only the recipient's browser holds the private key, so
-- the server can't read any message here.
-- What the server can see: who sent a message, to whom, when, and how long it is.
-- These CHECKs repeat the API's validation so bad data can't get in even if the API has a bug.
CREATE TABLE direct_messages (
    -- 128 random bits chosen by the sender's browser and covered by the signature.
    msg_id      CHAR(32)    PRIMARY KEY CHECK (msg_id ~ '^[0-9a-f]{32}$'),
    version     SMALLINT    NOT NULL CHECK (version = 1),
    -- Set by the API from the login session, never from the request body.
    sender      VARCHAR(32) NOT NULL REFERENCES users (username),
    recipient   VARCHAR(32) NOT NULL REFERENCES users (username),
    -- RSA-OAEP with a 3072-bit key always produces 384 bytes.
    wrapped_key BYTEA       NOT NULL CHECK (octet_length(wrapped_key) = 384),
    iv          BYTEA       NOT NULL CHECK (octet_length(iv) = 12),
    ciphertext  BYTEA       NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65536),
    -- Raw ECDSA P-256 signature (r || s) by the sender's signing key.
    signature   BYTEA       NOT NULL CHECK (octet_length(signature) = 64),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Every read is "messages for this recipient, newest first".
CREATE INDEX direct_messages_inbox ON direct_messages (recipient, created_at DESC);

-- The API can add and read messages, but can't change or delete them.
GRANT SELECT, INSERT ON direct_messages TO msgboard_app;
SQL

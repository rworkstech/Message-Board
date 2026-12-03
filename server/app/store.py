"""Database access. Every query uses psycopg placeholders (%s); values are sent to
PostgreSQL separately from the SQL text, so user input can never change the query.
Never build SQL with f-strings, % formatting, or string concatenation.

Every method takes domain primitives (domain.py), not plain str or bytes, and checks it got
them. The database's CHECK constraints are the last line of defence, not the first.
"""

from psycopg_pool import ConnectionPool

from .domain import (
    CHALLENGE_BYTES,
    DirectMessage,
    EncryptionPublicKey,
    InboxEntry,
    MessageId,
    MessageIndex,
    PublicKeys,
    ReceivedMessage,
    SessionToken,
    SigningPublicKey,
    StoredMessage,
    Username,
    require_type,
)


class MessageStore:
    def __init__(self, pool: ConnectionPool):
        self._pool = pool

    def insert(self, index: MessageIndex, msg: StoredMessage) -> bool:
        """Insert a message. Returns False if the index is already taken (nothing is overwritten)."""
        require_type(index, MessageIndex, "index")
        require_type(msg, StoredMessage, "msg")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO messages (msg_index, version, kdf, iterations, salt, iv, ciphertext)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (msg_index) DO NOTHING
                RETURNING msg_index
                """,
                (index.value, msg.version, msg.kdf, msg.iterations, msg.salt, msg.iv, msg.ciphertext),
            ).fetchone()
            return row is not None

    def get(self, index: MessageIndex) -> StoredMessage | None:
        require_type(index, MessageIndex, "index")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                SELECT version, kdf, iterations, salt, iv, ciphertext
                FROM messages
                WHERE msg_index = %s
                """,
                (index.value,),
            ).fetchone()
        if row is None:
            return None
        version, kdf, iterations, salt, iv, ciphertext = row
        # StoredMessage checks itself, so a bad row is an error here, never sent to a browser.
        return StoredMessage(
            version=version,
            kdf=kdf,
            iterations=iterations,
            salt=bytes(salt),
            iv=bytes(iv),
            ciphertext=bytes(ciphertext),
        )


class UserStore:
    """Users, login challenges, and sessions. Every time comparison uses the database's
    now(), so the API server's clock doesn't matter."""

    def __init__(self, pool: ConnectionPool):
        self._pool = pool

    # ---- users ----

    def create_user(
        self, username: Username, enc_key: EncryptionPublicKey, sign_key: SigningPublicKey
    ) -> bool:
        """Returns False if the username is taken (nothing is overwritten).

        The key types can only be built by passing their checks (domain.py), so a user can't
        be created here with an unchecked or swapped key.
        """
        require_type(username, Username, "username")
        require_type(enc_key, EncryptionPublicKey, "enc_key")
        require_type(sign_key, SigningPublicKey, "sign_key")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO users (username, enc_public_key, sign_public_key)
                VALUES (%s, %s, %s)
                ON CONFLICT (username) DO NOTHING
                RETURNING username
                """,
                (username.value, enc_key.der, sign_key.der),
            ).fetchone()
            return row is not None

    def user_exists(self, username: Username) -> bool:
        require_type(username, Username, "username")
        with self._pool.connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM users WHERE username = %s", (username.value,)
            ).fetchone()
        return row is not None

    def get_sign_public_key(self, username: Username) -> SigningPublicKey | None:
        require_type(username, Username, "username")
        with self._pool.connection() as conn:
            row = conn.execute(
                "SELECT sign_public_key FROM users WHERE username = %s", (username.value,)
            ).fetchone()
        return None if row is None else SigningPublicKey(bytes(row[0]))

    def get_public_keys(self, username: Username) -> PublicKeys | None:
        require_type(username, Username, "username")
        with self._pool.connection() as conn:
            row = conn.execute(
                "SELECT enc_public_key, sign_public_key FROM users WHERE username = %s",
                (username.value,),
            ).fetchone()
        if row is None:
            return None
        return PublicKeys(
            username=username,
            enc=EncryptionPublicKey(bytes(row[0])),
            sign=SigningPublicKey(bytes(row[1])),
        )

    # ---- login challenges ----

    def create_challenge(
        self, username: Username, challenge: bytes, ttl_seconds: int, max_open: int
    ) -> bool:
        """Stores a challenge. Returns False if the user already has max_open unexpired ones."""
        require_type(username, Username, "username")
        require_type(challenge, bytes, "challenge")
        if len(challenge) != CHALLENGE_BYTES:
            raise ValueError(f"challenge must be {CHALLENGE_BYTES} bytes")
        with self._pool.connection() as conn:
            # Without this lock, two requests at the same moment could both count 4 open
            # challenges and both insert. The advisory lock makes them take turns, per
            # username, until this transaction ends. It needs no table privileges, so the
            # API role still can't UPDATE users (which SELECT ... FOR UPDATE would require).
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (username.value,))
            conn.execute("DELETE FROM login_challenges WHERE expires_at <= now()")
            row = conn.execute(
                """
                INSERT INTO login_challenges (challenge, username, expires_at)
                SELECT %s, %s, now() + make_interval(secs => %s)
                WHERE (SELECT count(*) FROM login_challenges WHERE username = %s) < %s
                RETURNING 1
                """,
                (challenge, username.value, ttl_seconds, username.value, max_open),
            ).fetchone()
            return row is not None

    def consume_challenge(self, username: Username, challenge: bytes) -> bool:
        """Deletes the challenge and returns True if it existed for this user and hadn't expired.
        It is deleted either way, so each challenge can be tried only once."""
        require_type(username, Username, "username")
        require_type(challenge, bytes, "challenge")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                DELETE FROM login_challenges
                WHERE challenge = %s AND username = %s
                RETURNING expires_at > now()
                """,
                (challenge, username.value),
            ).fetchone()
        return row is not None and row[0]

    # ---- sessions ----
    # These take the SessionToken itself and hash it here, so no caller can store the raw
    # token by mistake.

    def create_session(
        self, token: SessionToken, username: Username, idle_seconds: int, max_seconds: int
    ) -> None:
        require_type(token, SessionToken, "token")
        require_type(username, Username, "username")
        with self._pool.connection() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE expires_at <= now() OR idle_expires_at <= now()"
            )
            conn.execute(
                """
                INSERT INTO sessions (token_hash, username, idle_expires_at, expires_at)
                VALUES (%s, %s, now() + make_interval(secs => %s), now() + make_interval(secs => %s))
                """,
                (token.hash(), username.value, idle_seconds, max_seconds),
            )

    def touch_session(self, token: SessionToken, idle_seconds: int) -> Username | None:
        """Returns the username if the session is still valid, and pushes back its idle timeout
        (never past the absolute expiry)."""
        require_type(token, SessionToken, "token")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE sessions
                SET idle_expires_at = LEAST(now() + make_interval(secs => %s), expires_at)
                WHERE token_hash = %s AND idle_expires_at > now() AND expires_at > now()
                RETURNING username
                """,
                (idle_seconds, token.hash()),
            ).fetchone()
        return None if row is None else Username(row[0])

    def delete_session(self, token: SessionToken) -> None:
        require_type(token, SessionToken, "token")
        with self._pool.connection() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = %s", (token.hash(),))


class DirectMessageStore:
    """End-to-end encrypted messages between users.

    Every read takes the recipient and puts it in the WHERE clause, so a user can only ever get
    their own messages. That rule is in the query itself, not in a check after it."""

    def __init__(self, pool: ConnectionPool):
        self._pool = pool

    def insert(self, msg: DirectMessage) -> bool:
        """Returns False if the id is already used (nothing is overwritten)."""
        require_type(msg, DirectMessage, "msg")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO direct_messages
                    (msg_id, version, sender, recipient, wrapped_key, iv, ciphertext, signature)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (msg_id) DO NOTHING
                RETURNING msg_id
                """,
                (
                    msg.id.value,
                    msg.version,
                    msg.sender.value,
                    msg.recipient.value,
                    msg.wrapped_key,
                    msg.iv,
                    msg.ciphertext,
                    msg.signature,
                ),
            ).fetchone()
            return row is not None

    def inbox(self, recipient: Username, limit: int) -> list[InboxEntry]:
        """The newest messages sent to recipient: id, sender, and time only."""
        require_type(recipient, Username, "recipient")
        require_type(limit, int, "limit")
        with self._pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT msg_id, sender, created_at
                FROM direct_messages
                WHERE recipient = %s
                ORDER BY created_at DESC, msg_id
                LIMIT %s
                """,
                (recipient.value, limit),
            ).fetchall()
        return [
            InboxEntry(id=MessageId(msg_id), sender=Username(sender), sent_at=created_at)
            for msg_id, sender, created_at in rows
        ]

    def get_for_recipient(self, recipient: Username, msg_id: MessageId) -> ReceivedMessage | None:
        """The message, only if it was sent to recipient. A message sent to someone else is
        reported exactly like one that doesn't exist."""
        require_type(recipient, Username, "recipient")
        require_type(msg_id, MessageId, "msg_id")
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                SELECT version, sender, wrapped_key, iv, ciphertext, signature, created_at
                FROM direct_messages
                WHERE msg_id = %s AND recipient = %s
                """,
                (msg_id.value, recipient.value),
            ).fetchone()
        if row is None:
            return None
        version, sender, wrapped_key, iv, ciphertext, signature, created_at = row
        # DirectMessage checks itself, so a bad row is an error here, never sent to a browser.
        return ReceivedMessage(
            message=DirectMessage(
                id=msg_id,
                version=version,
                sender=Username(sender),
                recipient=recipient,
                wrapped_key=bytes(wrapped_key),
                iv=bytes(iv),
                ciphertext=bytes(ciphertext),
                signature=bytes(signature),
            ),
            sent_at=created_at,
        )

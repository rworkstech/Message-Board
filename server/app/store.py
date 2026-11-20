"""Database access. Every query uses psycopg placeholders (%s); values are sent to
PostgreSQL separately from the SQL text, so user input can never change the query.
Never build SQL with f-strings, % formatting, or string concatenation.
"""

from dataclasses import dataclass

from psycopg_pool import ConnectionPool


@dataclass(frozen=True)
class StoredMessage:
    version: int
    kdf: str
    iterations: int
    salt: bytes
    iv: bytes
    ciphertext: bytes


class MessageStore:
    def __init__(self, pool: ConnectionPool):
        self._pool = pool

    def insert(self, index: str, msg: StoredMessage) -> bool:
        """Insert a message. Returns False if the index is already taken (nothing is overwritten)."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO messages (msg_index, version, kdf, iterations, salt, iv, ciphertext)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (msg_index) DO NOTHING
                RETURNING msg_index
                """,
                (index, msg.version, msg.kdf, msg.iterations, msg.salt, msg.iv, msg.ciphertext),
            ).fetchone()
            return row is not None

    def get(self, index: str) -> StoredMessage | None:
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                SELECT version, kdf, iterations, salt, iv, ciphertext
                FROM messages
                WHERE msg_index = %s
                """,
                (index,),
            ).fetchone()
        if row is None:
            return None
        version, kdf, iterations, salt, iv, ciphertext = row
        return StoredMessage(version, kdf, iterations, bytes(salt), bytes(iv), bytes(ciphertext))


class UserStore:
    """Users, login challenges, and sessions. Every time comparison uses the database's
    now(), so the API server's clock doesn't matter."""

    def __init__(self, pool: ConnectionPool):
        self._pool = pool

    # ---- users ----

    def create_user(self, username: str, enc_public_key: bytes, sign_public_key: bytes) -> bool:
        """Returns False if the username is taken (nothing is overwritten)."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO users (username, enc_public_key, sign_public_key)
                VALUES (%s, %s, %s)
                ON CONFLICT (username) DO NOTHING
                RETURNING username
                """,
                (username, enc_public_key, sign_public_key),
            ).fetchone()
            return row is not None

    def get_sign_public_key(self, username: str) -> bytes | None:
        with self._pool.connection() as conn:
            row = conn.execute(
                "SELECT sign_public_key FROM users WHERE username = %s", (username,)
            ).fetchone()
        return None if row is None else bytes(row[0])

    # ---- login challenges ----

    def create_challenge(
        self, username: str, challenge: bytes, ttl_seconds: int, max_open: int
    ) -> bool:
        """Stores a challenge. Returns False if the user already has max_open unexpired ones."""
        with self._pool.connection() as conn:
            conn.execute("DELETE FROM login_challenges WHERE expires_at <= now()")
            row = conn.execute(
                """
                INSERT INTO login_challenges (challenge, username, expires_at)
                SELECT %s, %s, now() + make_interval(secs => %s)
                WHERE (SELECT count(*) FROM login_challenges WHERE username = %s) < %s
                RETURNING 1
                """,
                (challenge, username, ttl_seconds, username, max_open),
            ).fetchone()
            return row is not None

    def consume_challenge(self, username: str, challenge: bytes) -> bool:
        """Deletes the challenge and returns True if it existed for this user and hadn't expired.
        It is deleted either way, so each challenge can be tried only once."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                DELETE FROM login_challenges
                WHERE challenge = %s AND username = %s
                RETURNING expires_at > now()
                """,
                (challenge, username),
            ).fetchone()
        return row is not None and row[0]

    # ---- sessions ----

    def create_session(
        self, token_hash: bytes, username: str, idle_seconds: int, max_seconds: int
    ) -> None:
        with self._pool.connection() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE expires_at <= now() OR idle_expires_at <= now()"
            )
            conn.execute(
                """
                INSERT INTO sessions (token_hash, username, idle_expires_at, expires_at)
                VALUES (%s, %s, now() + make_interval(secs => %s), now() + make_interval(secs => %s))
                """,
                (token_hash, username, idle_seconds, max_seconds),
            )

    def touch_session(self, token_hash: bytes, idle_seconds: int) -> str | None:
        """Returns the username if the session is still valid, and pushes back its idle timeout
        (never past the absolute expiry)."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE sessions
                SET idle_expires_at = LEAST(now() + make_interval(secs => %s), expires_at)
                WHERE token_hash = %s AND idle_expires_at > now() AND expires_at > now()
                RETURNING username
                """,
                (idle_seconds, token_hash),
            ).fetchone()
        return None if row is None else row[0]

    def delete_session(self, token_hash: bytes) -> None:
        with self._pool.connection() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = %s", (token_hash,))

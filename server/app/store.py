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

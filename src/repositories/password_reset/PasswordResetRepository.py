from datetime import datetime
from typing import Any

import asyncpg

from src.repositories.models.models import AuthPasswordResetToken, map_row
from src.repositories.password_reset.PasswordResetRepositoryBase import PasswordResetRepository

_COLUMNS = "id, user_id, token_hash, created_at, expires_at, used_at"


class PostgresPasswordResetRepository(PasswordResetRepository):
  def __init__(self, pool: asyncpg.Pool) -> None:
    self._pool = pool
  
  def _db(self, conn: Any) -> Any:
    return conn if conn is not None else self._pool
    
  async def create(self, *, user_id: int, token_hash: str, expires_at: datetime, now: datetime, conn: Any = None) -> AuthPasswordResetToken:
    row = await self._db(conn).fetchrow(
      f"""
      INSERT INTO password_reset_tokens (user_id, token_hash, created_at, expires_at)
      VALUES ($1, $2, $3, $4)
      RETURNING {_COLUMNS}
      """,  # noqa: S608
      user_id, token_hash, now, expires_at,
    )
    return map_row(AuthPasswordResetToken, row)

  async def get_by_hash_for_update(
    self, *, token_hash: str, conn: Any = None
  ) -> AuthPasswordResetToken | None:
    # the row lock only means something inside a transaction: always pass conn
    row = await self._db(conn).fetchrow(
      f"SELECT {_COLUMNS} FROM password_reset_tokens WHERE token_hash = $1 FOR UPDATE",  # noqa: S608
      token_hash,
    )
    return map_row(AuthPasswordResetToken, row) if row is not None else None

  async def mark_used(self, *, token_id: int, now: datetime, conn: Any = None) -> bool:
    row = await self._db(conn).fetchrow(
      "UPDATE password_reset_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL RETURNING id",
      token_id, now,
    )
    return row is not None

  async def invalidate_for_user(self, *, user_id: int, now: datetime, conn: Any = None) -> int:
    rows = await self._db(conn).fetch(
      """
      UPDATE password_reset_tokens SET used_at = $2
      WHERE user_id = $1 AND used_at IS NULL
      RETURNING id
      """,
      user_id, now,
    )
    return len(rows)

from datetime import datetime
from typing import Any

import asyncpg

from src.repositories.models.models import AuthRefreshToken, map_row
from src.repositories.refresh_token import RefreshTokenRepository 

_COLUMNS = (
  "id, session_id, token_hash, parent_token_id, replaced_by_id, "
  "created_at, expires_at, used_at, revoked_at"
)


class PostgresRefreshTokenRepository(RefreshTokenRepository):
  def __init__(self, pool: asyncpg.Pool) -> None:
      self._pool = pool
      
  def _db(self, conn: Any) -> None:
      return conn if conn is not None else self._pool    
  
  async def create(
      self,
      *,
      session_id: int,
      token_hash: str,
      parent_token_id: int | None,
      now: datetime,
      expires_at: datetime,
      conn: Any = None,
  ) -> AuthRefreshToken:
      row = await self._db(conn).fetchrow(
          f"""
          INSERT INTO refresh_tokens (session_id, token_hash, parent_token_id, created_at, expires_at)
          VALUES ($1, $2, $3, $4, $5)
          RETURNING {_COLUMNS}
          """,
          session_id,
          token_hash,
          parent_token_id,
          now,
          expires_at,
      )
      return map_row(AuthRefreshToken, row)
  
  async def get_by_hash_for_update(self, *, token_hash: str, conn: Any = None) -> AuthRefreshToken | None:
    row = await self._db(conn).fetchrow(
    f"SELECT {_COLUMNS} FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE",  # noqa: S608
    token_hash,)
    return map_row(AuthRefreshToken, row) if row is not None else None

  async def mark_used(self, *, token_id: int, replaced_by_id: int, now: datetime, conn: Any = None) -> bool:
    row = await self._db(conn).fetchrow(
      """
      UPDATE refresh_tokens
      SET used_at = $2, replaced_by_id = $3
      WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL
      RETURNING id
      """,
      token_id, now, replaced_by_id,
    )
    return row is not None
    
  async def revoke_all_for_session(self, *, session_id: int, now: datetime, conn: Any = None) -> int:
    rows = await self._db(conn).fetch(
      """
      UPDATE refresh_tokens SET revoked_at = $2
      WHERE session_id = $1 AND revoked_at IS NULL AND used_at IS NULL
      RETURNING id
      """,
      session_id, now,
    )
    return len(rows)


# Keep the existing dependency factory import working while exposing the
# explicit adapter name used by integration tests.
RefreshTokenRepository = PostgresRefreshTokenRepository

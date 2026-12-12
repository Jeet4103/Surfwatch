from datetime import datetime
from typing import Any
from dataclasses import replace

from src.repositories.refresh_token.__init__ import RefreshTokenRepository
from src.repositories.models.models import AuthRefreshToken

class FakeRefreshTokenRepository(RefreshTokenRepository):
  def __init__(self) -> None:
    self._rows: dict[int, AuthRefreshToken] = {}
    self._next_id = 1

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
    if any(t.token_hash == token_hash for t in self._rows.values()):
      raise ValueError("duplicate token_hash")
    token = AuthRefreshToken(
      id=self._next_id,
      session_id=session_id,
      token_hash=token_hash,
      parent_token_id=parent_token_id,
      replaced_by_id=None,
      created_at=now,
      expires_at=expires_at,
      used_at=None,
      revoked_at=None,
    )
    self._rows[token.id] = token
    self._next_id += 1
    return token
  
  async def get_by_hash_for_update(self, *, token_hash: str, conn: Any = None) -> AuthRefreshToken | None:
    return next((t for t in self._rows.values() if t.token_hash == token_hash), None)

  async def mark_used(self, *, token_id: int, replaced_by_id: int, now: datetime, conn: Any = None) -> bool:
    t = self._rows.get(token_id)
    if t is None or t.used_at is not None or t.revoked_at is not None:
      return False
    self._rows[token_id] = replace(t, used_at=now, replaced_by_id=replaced_by_id)
    return True
  
  async def revoke_all_for_session(self, *, session_id: int, now: datetime, conn: Any = None) -> int:
    count = 0
    for tid, t in list(self._rows.items()):
      if t.session_id == session_id and t.revoked_at is None and t.used_at is None:
        self._rows[tid] = replace(t, revoked_at=now)
        count += 1
    return count

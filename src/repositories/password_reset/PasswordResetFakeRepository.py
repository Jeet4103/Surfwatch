from dataclasses import replace
from datetime import datetime
from typing import Any

from src.repositories.models.models import AuthPasswordResetToken
from src.repositories.password_reset.PasswordResetRepositoryBase import PasswordResetRepository


class FakePasswordResetRepository(PasswordResetRepository):
  def __init__(self) -> None:
    self._rows: dict[int, AuthPasswordResetToken] = {}
    self._next_id = 1

  async def create( self, *, user_id: int, token_hash: str, now: datetime, expires_at: datetime, conn: Any = None, ) -> AuthPasswordResetToken:
    if any(t.token_hash == token_hash for t in self._rows.values()):
      raise ValueError("duplicate token_hash")
    
    token = AuthPasswordResetToken( id=self._next_id, user_id=user_id, token_hash=token_hash, created_at=now, expires_at=expires_at, used_at=None, )
    self._rows[token.id] = token
    self._next_id += 1
    return token

  async def get_by_hash_for_update(self, *, token_hash: str, conn: Any = None) -> AuthPasswordResetToken | None:
    return next((t for t in self._rows.values() if t.token_hash == token_hash), None)

  async def mark_used(self, *, token_id: int, now: datetime, conn: Any = None) -> bool:
    t = self._rows.get(token_id)
    if t is None or t.used_at is not None:
      return False
    self._rows[token_id] = replace(t, used_at=now)
    return True

  async def invalidate_for_user(self, *, user_id: int, now: datetime, conn: Any = None) -> int:
    count = 0
    for tid, t in list(self._rows.items()):
      if t.user_id == user_id and t.used_at is None:
        self._rows[tid] = replace(t, used_at=now)
        count += 1
    return count

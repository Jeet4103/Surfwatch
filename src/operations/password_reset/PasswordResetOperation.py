import hashlib
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from src.core.errors import BadRequest
from src.repositories.models.models import AuthPasswordResetToken
from src.repositories.password_reset.PasswordResetRepositoryBase import PasswordResetRepository


class InvalidResetToken(BadRequest):
  code = "INVALID_RESET_TOKEN"
  message = "Invalid or expired reset token"


def _utcnow() -> datetime:
  return datetime.now(timezone.utc)


def hash_token(token: str) -> str:
  return hashlib.sha256(token.encode()).hexdigest()


class PasswordResetOperation:
  def __init__( self, repository: PasswordResetRepository, *, token_ttl: timedelta, clock: Callable[[], datetime] = _utcnow, ) -> None:
    if token_ttl <= timedelta(0):
      raise ValueError("token_ttl must be positive")
    self._repo = repository
    self._ttl = token_ttl
    self._clock = clock

  async def issue(self, user_id: int, *, conn: Any = None) -> str:
    """Invalidate the user's older tokens, create a new one, return the plaintext."""
    now = self._clock()
    await self._repo.invalidate_for_user(user_id=user_id, now=now, conn=conn)
    token = secrets.token_urlsafe(32)
    await self._repo.create( user_id=user_id, token_hash=hash_token(token), now=now, expires_at=now + self._ttl, conn=conn, )
    return token

  async def claim(self, presented: str, *, conn: Any = None) -> AuthPasswordResetToken | None:
    """Lock the token row and return it if usable. Unknown, used and expired all give None."""
    row = await self._repo.get_by_hash_for_update(token_hash=hash_token(presented), conn=conn)
    if row is None or row.used_at is not None or row.expires_at <= self._clock():
      return None
    return row

  async def consume(self, token: AuthPasswordResetToken, *, conn: Any = None) -> None:
    if not await self._repo.mark_used(token_id=token.id, now=self._clock(), conn=conn):
      # unreachable while claim() holds the row lock; fail loudly and roll back
      raise RuntimeError("reset token was consumed concurrently")

  async def invalidate_for_user(self, user_id: int, *, conn: Any = None) -> int:
    return await self._repo.invalidate_for_user(user_id=user_id, now=self._clock(), conn=conn)


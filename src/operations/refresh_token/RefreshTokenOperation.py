import hashlib
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from src.repositories.refresh_token import RefreshTokenRepository
from src.operations.models.models import AuthRefreshToken, ClaimStatus, Claim, InvalidRefreshToken

def _utcnow() -> datetime:
  return datetime.now(timezone.utc)

def hash_token(token: str) -> str:
  return hashlib.sha256(token.encode()).hexdigest()


class RefreshTokenOperation:
  def __init__(
    self,
    repository: RefreshTokenRepository,
    *,
    token_ttl: timedelta,
    clock: Callable[[], datetime] = _utcnow,
  ) -> None:
    if token_ttl <= timedelta(0):
      raise ValueError("token_ttl must be positive")
    self._repository = repository
    self._ttl = token_ttl
    self._clock = clock

  async def issue(
    self,
    *,
    session_id: int,
    parent_token_id: int | None = None,
    conn: Any = None,
  ) -> str:
    """Create a refresh token and return the plaintext. Only its hash is stored."""
    token = secrets.token_urlsafe(32)
    now = self._clock()
    await self._repository.create(
      session_id=session_id,
      token_hash=hash_token(token),
      parent_token_id=parent_token_id,
      now=now,
      expires_at=now + self._ttl,
      conn=conn,
    )
    return token
  
  async def claim(self, presented: str, *, conn:Any = None) -> Claim:
    """Claim a refresh token."""
    row = await self._repository.get_by_hash_for_update(
      token_hash=hash_token(presented),conn=conn
    )
    if row is None or row.revoked_at is not None:
      return Claim(status=ClaimStatus.INVALID)
    if row.used_at is not None:
      return Claim(ClaimStatus.REUSED, row)
    if row.expires_at <= self._clock():
      return Claim(ClaimStatus.INVALID)
    return Claim(ClaimStatus.OK, row)
  
  async def rotate(self, token: AuthRefreshToken, *, conn: Any = None) -> str:
    """Consume `token`, create its child, return the child's plaintext."""
    plaintext = secrets.token_urlsafe(32)
    now = self._clock()
    child = await self._repository.create(
      session_id=token.session_id,
      token_hash=hash_token(plaintext),
      parent_token_id=token.id,
      now=now,
      expires_at=now + self._ttl,
      conn=conn,
    )
    if not await self._repository.mark_used(
      token_id=token.id, replaced_by_id=child.id, now=now, conn=conn
    ):
      # unreachable while claim() holds the row lock; fail loudly and roll back
      raise RuntimeError("refresh token was consumed concurrently")
    return plaintext
  
  async def revoke_for_session(self, session_id: int, *, conn: Any = None) -> int:
    return await self._repository.revoke_all_for_session(session_id=session_id, now=self._clock(), conn=conn)
  

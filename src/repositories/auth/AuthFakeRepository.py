from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from src.repositories.models.models import AuthUser
from src.repositories.auth import EmailAlreadyExistsError, UserRepository


class UserFakeRepository(UserRepository):
  def __init__(self) -> None:
    self._rows: dict[int, AuthUser] = {}
    self._next_id = 1

  async def create(
    self, *, email: str, password_hash: str, conn: Any = None
  ) -> AuthUser:
    if any(u.email.lower() == email.lower() for u in self._rows.values()):
      raise EmailAlreadyExistsError
    now = datetime.now(timezone.utc)
    user = AuthUser(
      id=self._next_id,
      email=email,
      password_hash=password_hash,
      is_active=True,
      is_verified=False,
      token_version=0,
      created_at=now,
      updated_at=now,
    )
    self._rows[user.id] = user
    self._next_id += 1
    return user
  
  async def get_by_email(self, *, email: str, conn: Any = None) -> AuthUser | None:
    return next((u for u in self._rows.values() if u.email.lower() == email.lower()), None)
  
  async def get_by_id(self, *, user_id: int, conn: Any = None) -> AuthUser | None:
    return self._rows.get(user_id)
  
  async def update_password(self, *, user_id: int, expected_hash: str, new_hash: str, conn: Any = None) -> AuthUser | None:
    user = self._rows.get(user_id)
    if user is None or user.password_hash != expected_hash:
      return None
    updated = replace(
      user,
      password_hash=new_hash,
      token_version=user.token_version + 1,
      updated_at=datetime.now(timezone.utc),
    )
    self._rows[user_id] = updated
    return updated
  
  async def reset_password(self, *, user_id: int, new_hash: str, conn: Any = None) -> AuthUser | None:
    u = self._rows.get(user_id)
    if u is None or not u.is_active:
      return None
    updated = replace(u, password_hash=new_hash,token_version=u.token_version + 1,updated_at=datetime.now(timezone.utc))
    self._rows[user_id] = updated
    return updated
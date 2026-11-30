from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from src.repositories.models.models import AuthPasswordResetToken


class PasswordResetRepository(ABC):
  @abstractmethod
  async def create(self, *, user_id: int, token_hash: str, now: datetime, expires_at: datetime, conn: Any = None) -> AuthPasswordResetToken: ...

  @abstractmethod
  async def get_by_hash_for_update(self, *, token_hash: str, conn: Any = None) -> AuthPasswordResetToken | None: ...

  @abstractmethod
  async def mark_used(self, *, token_id: int, now: datetime, conn: Any = None) -> bool:
    """Set used_at if still unused. False if it already was."""

  @abstractmethod
  async def invalidate_for_user(self, *, user_id: int, now: datetime, conn: Any = None) -> int:
    """Mark all of the user's unused tokens as used. Returns how many."""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from src.repositories.models.models import AuthRefreshToken

class RefreshTokenRepository(ABC):
  @abstractmethod
  async def create(self,
                   *,
                   session_id: int,
                   token_hash: str,
                   parent_token_id: int | None,
                   now: datetime,
                   expires_at: datetime,
                   conn: Any = None,) -> AuthRefreshToken:
      pass
  
  @abstractmethod
  async def get_by_hash_for_update(self, *, token_hash: str, conn: Any = None) -> AuthRefreshToken | None:
    pass
  
  @abstractmethod
  async def mark_used(self, *, token_id: int, replaced_by_id: int, now: datetime, conn: Any = None) -> bool:
    pass
    """Set used_at/replaced_by_id if still unused and unrevoked. False if it wasn't."""
  
  @abstractmethod
  async def revoke_all_for_session(self, *, session_id: int, now: datetime, conn: Any = None) -> int:
    pass
    """Revoke the session's live (unused, unrevoked) tokens. Returns how many."""
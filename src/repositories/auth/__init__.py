from abc import ABC, abstractmethod
from typing import Any

from src.repositories.models.models import AuthUser

class EmailAlreadyExistsError(Exception):
  pass

class UserRepository(ABC):
  @abstractmethod
  async def create(self, *, email: str, password_hash: str, conn: Any = None) -> AuthUser:
    pass
  
  @abstractmethod
  async def get_by_email(self, *, email: str, conn: Any = None) -> AuthUser | None:
    pass
  
  @abstractmethod
  async def get_by_id(self, *, user_id: int, conn: Any = None) -> AuthUser | None:
    pass
  
  @abstractmethod
  async def update_password(self, *, user_id: int, expected_hash: str, new_hash: str, conn: Any = None) -> AuthUser | None:
    pass
  """"Set the new hash and bump token_version, only if the stored hash is still
    `expected_hash`. None means the user is gone or the hash changed underneath us."""
    
  @abstractmethod
  async def reset_password(
    self, *, user_id: int, new_hash: str, conn: Any = None
  ) -> AuthUser | None:
    """Set the hash and bump token_version for an active user."""
    ...

from datetime import datetime
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from src.core.errors import Unauthorized
from src.repositories.models.models import AuthRefreshToken

class InvalidRefreshToken(Unauthorized):
  code = "INVALID_REFRESH_TOKEN"
  message = "Invalid or expired refresh token"

class ClaimStatus(StrEnum):
  OK = "ok"
  INVALID = "invalid"
  REUSED = "reused"

@dataclass(frozen=True)
class Claim:
  status: ClaimStatus
  token: AuthRefreshToken | None = None

class Session(BaseModel):
  model_config = ConfigDict(frozen=True, from_attributes=True)

  id: int
  user_id: int
  device_name: str | None
  ip_address: str | None
  user_agent: str | None
  created_at: datetime
  last_active_at: datetime
  expires_at: datetime
  is_current: bool = False
  
class User(BaseModel):
  model_config = ConfigDict(frozen=True, from_attributes=True)

  id: int
  email: str
  is_active: bool
  is_verified: bool
  token_version: int
  created_at: datetime
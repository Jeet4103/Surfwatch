from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Any

from src.core.errors import NotFound
from src.core.security.jwt import JWTService
from src.operations.auth.AuthOperation import UserOperation
from src.operations.models.models import Session, User, InvalidRefreshToken
from src.operations.refresh_token.RefreshTokenOperation import (
  ClaimStatus,
  RefreshTokenOperation,
)
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.models.models import AuthRefreshToken, RevokeReason


@dataclass(frozen=True)
class LoginResult:
  access_token: str
  refresh_token: str
  expires_in: int
  user: User


class AuthAction:
  def __init__(
    self,
    users: UserOperation,
    sessions: SessionOperation,
    refresh_tokens: RefreshTokenOperation,
    jwt: JWTService,
    transaction: Callable[[], AbstractAsyncContextManager[Any]],
  ) -> None:
    self._users = users
    self._sessions = sessions
    self._refresh_tokens = refresh_tokens
    self._jwt = jwt
    self._transaction = transaction

  async def register(self, email: str, password: str) -> User:
    return await self._users.register(email, password)

  async def login(
    self,
    email: str,
    password: str,
    *,
    device_name: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
  ) -> LoginResult:
    user = await self._users.authenticate(email, password)

    async with self._transaction() as conn:
      session = await self._sessions.create(
        user.id,
        device_name=device_name,
        ip_address=ip_address,
        user_agent=user_agent,
        conn=conn,
      )
      refresh_token = await self._refresh_tokens.issue(session_id=session.id, conn=conn)

    access_token = self._jwt.create_access_token(
      user_id=user.id, session_id=session.id, token_version=user.token_version
    )
    return LoginResult(
      access_token=access_token,
      refresh_token=refresh_token,
      expires_in=self._jwt.access_ttl_seconds,
      user=user,
    )

  async def refresh(self, refresh_token: str) -> LoginResult:
    async with self._transaction() as conn:
      claim = await self._refresh_tokens.claim(refresh_token, conn=conn)
      if claim.status is ClaimStatus.INVALID or claim.token is None:
        raise InvalidRefreshToken()

      if claim.status is ClaimStatus.OK:
        return await self._rotate(claim.token, conn)

      # REUSED: a spent token came back, so assume it leaked and kill the session.
      # Do NOT raise in here: that would roll the revocation back.
      await self._revoke_after_reuse(claim.token, conn)
    raise InvalidRefreshToken()  # reached only after the revocation committed

  async def _rotate(self, token: AuthRefreshToken, conn: Any) -> LoginResult:
    session = await self._sessions.get_active(token.session_id, conn=conn)
    if session is None:
      raise InvalidRefreshToken()
    user = await self._users.get_by_id(session.user_id, conn=conn)
    if user is None or not user.is_active:
      raise InvalidRefreshToken()

    new_refresh = await self._refresh_tokens.rotate(token, conn=conn)
    await self._sessions.touch(session.id, conn=conn)
    access = self._jwt.create_access_token(
      user_id=user.id, session_id=session.id, token_version=user.token_version
    )
    return LoginResult(
      access_token=access,
      refresh_token=new_refresh,
      expires_in=self._jwt.access_ttl_seconds,
      user=user,
    )

  async def _revoke_after_reuse(self, token: AuthRefreshToken, conn: Any) -> None:
    session = await self._sessions.get_active(token.session_id, conn=conn)
    if session is not None:  # already dead means nothing to do
      await self._sessions.revoke(
        session.id, session.user_id, RevokeReason.REUSE_DETECTED, conn=conn
      )

  async def logout(self, *, user_id: int, session_id: int) -> None:
    await self._sessions.revoke(session_id, user_id, RevokeReason.LOGOUT)

  async def logout_all(self, *, user_id: int, keep_session_id: int | None = None) -> int:
    return await self._sessions.revoke_all(
      user_id, RevokeReason.LOGOUT_ALL, except_session_id=keep_session_id
    )

  async def list_sessions(
    self, *, user_id: int, current_session_id: int | None = None
  ) -> list[Session]:
    return await self._sessions.list_active(user_id, current_session_id=current_session_id)

  async def revoke_session(self, *, user_id: int, session_id: int) -> None:
    if not await self._sessions.revoke(session_id, user_id, RevokeReason.USER_REVOKED):
      raise NotFound("Session not found")
    
  async def change_password(self, *, user_id: int, session_id: int, current_password: str, new_password: str) -> LoginResult:
    async with self._transaction() as conn:
      
      user = await self._users.change_password(
        user_id, current_password, new_password, conn=conn
      )
      # every other device is logged out
      await self._sessions.revoke_all(
        user_id, RevokeReason.PASSWORD_CHANGED, except_session_id=session_id, conn=conn
      )
      #this device keeps its session, but gets a fresh refresh token
      await self._refresh_tokens.revoke_for_session(session_id, conn=conn)
      refresh_token = await self._refresh_tokens.issue(session_id=session_id, conn=conn)
      
    access_token = self._jwt.create_access_token(
      user_id=user_id, session_id=session_id, token_version=user.token_version
    )
    return LoginResult(
      access_token=access_token,
      refresh_token=refresh_token,
      expires_in=self._jwt.access_ttl_seconds,
      user=user,
    )
      

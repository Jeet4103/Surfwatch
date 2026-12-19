import logging
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

from src.core.email import EmailSender
from src.core.auth_limits import FORGOT_EMAIL
from src.core.rate_limit import RateLimiter
from src.operations.auth.AuthOperation import UserOperation
from src.operations.auth.AuthOperation import normalize_email
from src.operations.password_reset.PasswordResetOperation import (
  InvalidResetToken,
  PasswordResetOperation,
)
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.models.models import RevokeReason

logger = logging.getLogger(__name__)


class PasswordResetAction:
  def __init__( self, users: UserOperation, sessions: SessionOperation, resets: PasswordResetOperation, email: EmailSender, transaction: Callable[[], AbstractAsyncContextManager[Any]], limiter: RateLimiter | None = None, ) -> None:
    self._users = users
    self._sessions = sessions
    self._resets = resets
    self._email = email
    self._transaction = transaction
    self._limiter = limiter

  async def forgot_password(self, email: str) -> None:
    """Never raises and never reveals whether the account exists.

    Meant to run as a background task so the HTTP response is identical either way.
    """
    try:
      if self._limiter is not None and not await self._limiter.allow(
        FORGOT_EMAIL, normalize_email(email)
      ):
        return
      user = await self._users.find_by_email(email)
      if user is None or not user.is_active:
        return
      async with self._transaction() as conn:
        token = await self._resets.issue(user.id, conn=conn)
      await self._email.send_password_reset(to=user.email, token=token)
    except Exception:
      logger.exception("password reset request failed")

  async def reset_password(self, token: str, new_password: str) -> None:
    async with self._transaction() as conn:
      claimed = await self._resets.claim(token, conn=conn)
      if claimed is None:
        raise InvalidResetToken()

      # a weak password raises here, which rolls back: the token stays usable
      user = await self._users.reset_password(claimed.user_id, new_password, conn=conn)
      if user is None:
        raise InvalidResetToken()

      await self._resets.consume(claimed, conn=conn)
      await self._resets.invalidate_for_user(user.id, conn=conn)  # any other pending links
      await self._sessions.revoke_all(user.id, RevokeReason.PASSWORD_CHANGED, conn=conn)

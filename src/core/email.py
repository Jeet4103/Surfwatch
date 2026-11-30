import logging
from typing import Protocol

logger = logging.getLogger(__name__)

class EmailSender(Protocol):
  async def send_password_reset(self, *, to: str, token: str) -> None: ...
  

class LoggingEmailSender:
  """Dev stand-in. Replace with a real provider (SES, SendGrid, SMTP) before production."""
  
  def __init__(self, *, reset_url: str, log_token: bool) -> None:
    self._reset_url = reset_url
    self._log_token = log_token
  
  async def send_password_reset(self, *, to: str, token: str) -> None:
    if self._log_token:
      logger.info("password reset for %s: %s?token=%s", to, self._reset_url, token)
    else:
      # never write live reset tokens to logs outside development
      logger.warning("no email provider configured: reset email to %s not sent", to)


class InMemoryEmailSender:
  """For tests: records (to, token) pairs."""

  def __init__(self) -> None:
    self.sent: list[tuple[str, str]] = []

  async def send_password_reset(self, *, to: str, token: str) -> None:
    self.sent.append((to, token))
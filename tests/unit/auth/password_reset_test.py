from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.security import HTTPAuthorizationCredentials

from src.actions.auth.AuthAction import AuthAction
from src.actions.auth.PasswordResetAction import PasswordResetAction
from src.core.email import InMemoryEmailSender
from src.core.errors import ValidationFailed
from src.core.security.jwt import JWTService
from src.core.security.password import PasswordService
from src.dependencies.auth import NotAuthenticated, get_identity
from src.operations.auth.AuthOperation import InvalidCredentials, UserOperation
from src.operations.password_reset.PasswordResetOperation import (
  InvalidResetToken,
  PasswordResetOperation,
  hash_token,
)
from src.operations.refresh_token.RefreshTokenOperation import (
  InvalidRefreshToken,
  RefreshTokenOperation,
)
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.auth.AuthFakeRepository import UserFakeRepository
from src.repositories.password_reset.PasswordResetFakeRepository import FakePasswordResetRepository
from src.repositories.refresh_token.RefreshTokenFakeRepository import FakeRefreshTokenRepository
from src.repositories.session.SessionFakeRepository import FakeSessionRepository
from src.repositories.transaction import NoTransaction

from src.core.auth_limits import FORGOT_EMAIL
from src.core.rate_limit import InMemoryRateLimitStore, RateLimiter

PASSWORD = "correct horse battery"
NEW = "a brand new password"
EMAIL = "me@example.com"


class Clock:
  def __init__(self) -> None:
    self.now = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)

  def __call__(self) -> datetime:
    return self.now

  def advance(self, **kwargs) -> None:
    self.now += timedelta(**kwargs)


class ExplodingSender:
  async def send_password_reset(self, *, to: str, token: str) -> None:
    raise RuntimeError("smtp down")


@dataclass
class Env:
  auth: AuthAction
  reset: PasswordResetAction
  jwt: JWTService
  users: UserOperation
  sessions: SessionOperation
  user_repo: UserFakeRepository
  reset_repo: FakePasswordResetRepository
  mailer: InMemoryEmailSender
  clock: Clock


@pytest.fixture
def env() -> Env:
  key = Ed25519PrivateKey.generate()
  private = key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
  )
  public = key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
  )
  jwt = JWTService(
    private_key_pem=private, signing_kid="k1", public_keys_pem={"k1": public},
    issuer="surfwatch", audience="surfwatch-api", leeway_seconds=0,
  )
  clock = Clock()
  user_repo = UserFakeRepository()
  reset_repo = FakePasswordResetRepository()
  mailer = InMemoryEmailSender()
  users = UserOperation(user_repo, PasswordService(time_cost=1, memory_cost_kib=8, parallelism=1))
  sessions = SessionOperation(FakeSessionRepository(), session_ttl=timedelta(days=7))
  refresh = RefreshTokenOperation(FakeRefreshTokenRepository(), token_ttl=timedelta(days=7))
  resets = PasswordResetOperation(reset_repo, token_ttl=timedelta(minutes=30), clock=clock)
  return Env(
    auth=AuthAction(users, sessions, refresh, jwt, NoTransaction()),
    reset=PasswordResetAction(users, sessions, resets, mailer, NoTransaction()),
    jwt=jwt, users=users, sessions=sessions, user_repo=user_repo,
    reset_repo=reset_repo, mailer=mailer, clock=clock,
  )


async def _registered(env: Env):
  await env.auth.register(EMAIL, PASSWORD)


async def _request_token(env: Env) -> str:
  await env.reset.forgot_password(EMAIL)
  return env.mailer.sent[-1][1]


# --- forgot-password ---

async def test_forgot_sends_token_and_stores_only_its_hash(env):
  await _registered(env)
  await env.reset.forgot_password(EMAIL)
  assert len(env.mailer.sent) == 1
  to, token = env.mailer.sent[0]
  assert to == EMAIL
  stored = [t.token_hash for t in env.reset_repo._rows.values()]
  assert stored == [hash_token(token)]
  assert token not in stored


async def test_forgot_unknown_email_sends_nothing_and_does_not_raise(env):
  await env.reset.forgot_password("nobody@example.com")
  assert env.mailer.sent == []
  assert env.reset_repo._rows == {}


async def test_forgot_is_case_and_whitespace_insensitive(env):
  await _registered(env)
  await env.reset.forgot_password("  ME@Example.COM ")
  assert len(env.mailer.sent) == 1


async def test_forgot_inactive_user_sends_nothing(env):
  await _registered(env)
  user = await env.users.find_by_email(EMAIL)
  env.user_repo._rows[user.id] = replace(env.user_repo._rows[user.id], is_active=False)
  await env.reset.forgot_password(EMAIL)
  assert env.mailer.sent == []


async def test_new_request_invalidates_older_token(env):
  await _registered(env)
  old = await _request_token(env)
  new = await _request_token(env)
  assert old != new
  with pytest.raises(InvalidResetToken):
    await env.reset.reset_password(old, NEW)
  await env.reset.reset_password(new, NEW)


async def test_forgot_swallows_email_failures(env):
  await _registered(env)
  env.reset._email = ExplodingSender()
  await env.reset.forgot_password(EMAIL)  # must not raise


# --- reset-password ---

async def test_reset_changes_password(env):
  await _registered(env)
  token = await _request_token(env)
  await env.reset.reset_password(token, NEW)
  await env.auth.login(EMAIL, NEW)
  with pytest.raises(InvalidCredentials):
    await env.auth.login(EMAIL, PASSWORD)


async def test_reset_revokes_every_session_and_refresh_token(env):
  await _registered(env)
  a = await env.auth.login(EMAIL, PASSWORD)
  b = await env.auth.login(EMAIL, PASSWORD)
  claims = [env.jwt.decode_access_token(x.access_token) for x in (a, b)]
  token = await _request_token(env)
  await env.reset.reset_password(token, NEW)

  for c in claims:
    assert await env.sessions.get_active(c.session_id) is None
    stored = await env.sessions._repo.get_by_id(c.session_id)
    assert stored.revoke_reason == "password_changed"
  with pytest.raises(InvalidRefreshToken):
    await env.auth.refresh(a.refresh_token)


async def test_reset_bumps_version_so_old_access_tokens_die(env):
  await _registered(env)
  login = await env.auth.login(EMAIL, PASSWORD)
  token = await _request_token(env)
  await env.reset.reset_password(token, NEW)
  with pytest.raises(NotAuthenticated):
    await get_identity(
      HTTPAuthorizationCredentials(scheme="Bearer", credentials=login.access_token),
      env.jwt, env.users, env.sessions,
    )
  user = await env.users.find_by_email(EMAIL)
  assert user.token_version == 1


async def test_token_is_single_use(env):
  await _registered(env)
  token = await _request_token(env)
  await env.reset.reset_password(token, NEW)
  with pytest.raises(InvalidResetToken):
    await env.reset.reset_password(token, "yet another password")
  await env.auth.login(EMAIL, NEW)  # second attempt changed nothing


async def test_expired_token_rejected(env):
  await _registered(env)
  token = await _request_token(env)
  env.clock.advance(minutes=31)
  with pytest.raises(InvalidResetToken):
    await env.reset.reset_password(token, NEW)
  await env.auth.login(EMAIL, PASSWORD)


async def test_unknown_token_rejected(env):
  with pytest.raises(InvalidResetToken):
    await env.reset.reset_password("not-a-real-token", NEW)


async def test_weak_password_rejected_and_token_still_usable(env):
  await _registered(env)
  token = await _request_token(env)
  with pytest.raises(ValidationFailed):
    await env.reset.reset_password(token, "short")
  await env.reset.reset_password(token, NEW)  # same link still works


async def test_inactive_user_cannot_reset(env):
  await _registered(env)
  token = await _request_token(env)
  user = await env.users.find_by_email(EMAIL)
  env.user_repo._rows[user.id] = replace(env.user_repo._rows[user.id], is_active=False)
  with pytest.raises(InvalidResetToken):
    await env.reset.reset_password(token, NEW)


async def test_other_users_untouched(env):
  await _registered(env)
  await env.auth.register("other@example.com", PASSWORD)
  theirs = await env.auth.login("other@example.com", PASSWORD)
  their_session = env.jwt.decode_access_token(theirs.access_token).session_id
  token = await _request_token(env)
  await env.reset.reset_password(token, NEW)
  assert await env.sessions.get_active(their_session) is not None


async def test_forgot_is_throttled_per_email_and_never_raises(env):
  await _registered(env)
  env.reset._limiter = RateLimiter(InMemoryRateLimitStore(env.clock), purge_probability=0)
  for variant in [EMAIL, "ME@example.com", " me@Example.COM "] * 3:
    await env.reset.forgot_password(variant)
  assert len(env.mailer.sent) == FORGOT_EMAIL.limit  # case variants share one bucket

  env.clock.advance(seconds=FORGOT_EMAIL.window_seconds)
  await env.reset.forgot_password(EMAIL)
  assert len(env.mailer.sent) == FORGOT_EMAIL.limit + 1
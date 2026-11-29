from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.actions.auth.AuthAction import AuthAction
from src.core.security.jwt import JWTService
from src.core.security.password import PasswordService
from src.operations.auth.AuthOperation import UserOperation
from src.operations.refresh_token.RefreshTokenOperation import (
  InvalidRefreshToken,
  RefreshTokenOperation,
)
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.auth.AuthFakeRepository import UserFakeRepository
from src.repositories.refresh_token.RefreshTokenFakeRepository import FakeRefreshTokenRepository
from src.repositories.session.SessionFakeRepository import FakeSessionRepository
from src.repositories.transaction import NoTransaction

PASSWORD = "correct horse battery"
EMAIL = "me@example.com"


class Clock:
  def __init__(self) -> None:
    self.now = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)

  def __call__(self) -> datetime:
    return self.now

  def advance(self, **kwargs) -> None:
    self.now += timedelta(**kwargs)


@pytest.fixture
def env():
  key = Ed25519PrivateKey.generate()
  private = key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
  )
  public = key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
  )
  jwt = JWTService(
    private_key_pem=private, signing_kid="k1", public_keys_pem={"k1": public},
    issuer="surfwatch", audience="surfwatch-api",
  )
  clock = Clock()
  user_repo = UserFakeRepository()
  token_repo = FakeRefreshTokenRepository()
  sessions = SessionOperation(FakeSessionRepository(), session_ttl=timedelta(days=7), clock=clock)
  action = AuthAction(
    UserOperation(user_repo, PasswordService(time_cost=1, memory_cost_kib=8, parallelism=1)),
    sessions,
    # token TTL shorter than the session TTL so token expiry can be tested alone
    RefreshTokenOperation(token_repo, token_ttl=timedelta(days=1), clock=clock),
    jwt,
    NoTransaction(),
  )
  return action, jwt, sessions, user_repo, token_repo, clock


async def _login(action):
  await action.register(EMAIL, PASSWORD)
  return await action.login(EMAIL, PASSWORD)


async def test_refresh_rotates_token_and_keeps_session(env):
  action, jwt, _, _, token_repo, _ = env
  first = await _login(action)
  second = await action.refresh(first.refresh_token)

  assert second.refresh_token != first.refresh_token
  old, new = token_repo._rows[1], token_repo._rows[2]
  assert old.used_at is not None
  assert old.replaced_by_id == new.id
  assert new.parent_token_id == old.id
  assert (
    jwt.decode_access_token(second.access_token).session_id
    == jwt.decode_access_token(first.access_token).session_id
  )


async def test_new_refresh_token_works_again(env):
  action, *_ = env
  first = await _login(action)
  second = await action.refresh(first.refresh_token)
  third = await action.refresh(second.refresh_token)
  assert third.refresh_token not in (first.refresh_token, second.refresh_token)


async def test_unknown_token_rejected(env):
  action, *_ = env
  with pytest.raises(InvalidRefreshToken):
    await action.refresh("not-a-real-token")


async def test_reuse_revokes_whole_session(env):
  action, jwt, sessions, *_ = env
  first = await _login(action)
  session_id = jwt.decode_access_token(first.access_token).session_id
  second = await action.refresh(first.refresh_token)

  with pytest.raises(InvalidRefreshToken):
    await action.refresh(first.refresh_token)  # replay of the spent token

  assert await sessions.get_active(session_id) is None
  stored = await sessions._repo.get_by_id(session_id)
  assert stored.revoke_reason == "reuse_detected"
  # the legitimate newest token is dead too
  with pytest.raises(InvalidRefreshToken):
    await action.refresh(second.refresh_token)


async def test_concurrent_refresh_only_one_wins(env):
  import asyncio

  action, *_ = env
  first = await _login(action)
  results = await asyncio.gather(
    action.refresh(first.refresh_token),
    action.refresh(first.refresh_token),
    return_exceptions=True,
  )
  assert sum(not isinstance(r, Exception) for r in results) == 1
  assert sum(isinstance(r, InvalidRefreshToken) for r in results) == 1


async def test_expired_token_rejected(env):
  action, _, sessions, _, _, clock = env
  first = await _login(action)
  clock.advance(days=2)  # token (1d) expired, session (7d) still alive
  with pytest.raises(InvalidRefreshToken):
    await action.refresh(first.refresh_token)


async def test_refresh_after_logout_rejected(env):
  action, jwt, *_ = env
  first = await _login(action)
  claims = jwt.decode_access_token(first.access_token)
  await action.logout(user_id=claims.user_id, session_id=claims.session_id)
  with pytest.raises(InvalidRefreshToken):
    await action.refresh(first.refresh_token)


async def test_inactive_user_rejected(env):
  action, jwt, _, user_repo, *_ = env
  first = await _login(action)
  uid = jwt.decode_access_token(first.access_token).user_id
  user_repo._rows[uid] = replace(user_repo._rows[uid], is_active=False)
  with pytest.raises(InvalidRefreshToken):
    await action.refresh(first.refresh_token)


async def test_new_access_token_carries_current_token_version(env):
  action, jwt, _, user_repo, *_ = env
  first = await _login(action)
  uid = jwt.decode_access_token(first.access_token).user_id
  user_repo._rows[uid] = replace(user_repo._rows[uid], token_version=5)
  second = await action.refresh(first.refresh_token)
  assert jwt.decode_access_token(second.access_token).token_version == 5
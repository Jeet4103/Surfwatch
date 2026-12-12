from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.security import HTTPAuthorizationCredentials

from src.actions.auth.AuthAction import AuthAction
from src.core.errors import ValidationFailed
from src.core.security.jwt import JWTService
from src.core.security.password import PasswordService
from src.dependencies.auth import NotAuthenticated, get_identity
from src.operations.auth.AuthOperation import InvalidCredentials, UserOperation
from src.operations.refresh_token.RefreshTokenOperation import RefreshTokenOperation, hash_token
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.auth.AuthFakeRepository import UserFakeRepository
from src.repositories.refresh_token.RefreshTokenFakeRepository import FakeRefreshTokenRepository
from src.repositories.session.SessionFakeRepository import FakeSessionRepository
from src.repositories.transaction import NoTransaction

PASSWORD = "correct horse battery"
NEW_PASSWORD = "a brand new password"
EMAIL = "me@example.com"
WEEK = timedelta(days=7)


@pytest.fixture
def env():
  key = Ed25519PrivateKey.generate()
  private = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
  )
  public = key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
  )
  jwt = JWTService(
    private_key_pem=private,
    signing_kid="k1",
    public_keys_pem={"k1": public},
    issuer="surfwatch",
    audience="surfwatch-api",
  )
  user_repo = UserFakeRepository()
  session_repo = FakeSessionRepository()
  refresh_repo = FakeRefreshTokenRepository()
  users = UserOperation(
    user_repo,
    PasswordService(time_cost=1, memory_cost_kib=8, parallelism=1),
  )
  sessions = SessionOperation(session_repo, session_ttl=WEEK)
  refresh_tokens = RefreshTokenOperation(refresh_repo, token_ttl=WEEK)
  action = AuthAction(users, sessions, refresh_tokens, jwt, NoTransaction())
  return action, jwt, users, sessions, user_repo, session_repo, refresh_repo


async def test_change_password_returns_current_version_token_and_revokes_other_sessions(env):
  action, jwt, users, sessions, user_repo, session_repo, refresh_repo = env
  await action.register(EMAIL, PASSWORD)
  current_login = await action.login(EMAIL, PASSWORD)
  other_login = await action.login(EMAIL, PASSWORD)
  current_claims = jwt.decode_access_token(current_login.access_token)
  other_claims = jwt.decode_access_token(other_login.access_token)

  result = await action.change_password(
    user_id=current_claims.user_id,
    session_id=current_claims.session_id,
    current_password=PASSWORD,
    new_password=NEW_PASSWORD,
  )

  stored_user = user_repo._rows[current_claims.user_id]
  returned_claims = jwt.decode_access_token(result.access_token)
  assert stored_user.token_version == current_claims.token_version + 1
  assert returned_claims.token_version == stored_user.token_version
  assert stored_user.password_hash.startswith("$argon2id$")
  await action.login(EMAIL, NEW_PASSWORD)
  with pytest.raises(InvalidCredentials):
    await action.login(EMAIL, PASSWORD)

  # The new token authenticates against the same active session and updated user row.
  identity = await get_identity(
    HTTPAuthorizationCredentials(scheme="Bearer", credentials=result.access_token),
    jwt,
    users,
    sessions,
  )
  assert identity.user.id == current_claims.user_id
  assert identity.session_id == current_claims.session_id
  with pytest.raises(NotAuthenticated):
    await get_identity(
      HTTPAuthorizationCredentials(scheme="Bearer", credentials=current_login.access_token),
      jwt,
      users,
      sessions,
    )

  assert await sessions.get_active(other_claims.session_id) is None
  assert session_repo._rows[other_claims.session_id].revoke_reason == "password_changed"
  live_tokens = [
    token
    for token in refresh_repo._rows.values()
    if token.session_id == current_claims.session_id
    and token.revoked_at is None
    and token.used_at is None
  ]
  assert len(live_tokens) == 1
  old_token = next(
    token
    for token in refresh_repo._rows.values()
    if token.token_hash == hash_token(current_login.refresh_token)
  )
  assert old_token.revoked_at is not None


async def test_failed_change_leaves_password_sessions_and_tokens_unchanged(env):
  action, jwt, _, sessions, user_repo, session_repo, refresh_repo = env
  await action.register(EMAIL, PASSWORD)
  current_login = await action.login(EMAIL, PASSWORD)
  other_login = await action.login(EMAIL, PASSWORD)
  current_claims = jwt.decode_access_token(current_login.access_token)
  other_claims = jwt.decode_access_token(other_login.access_token)
  original_hash = user_repo._rows[current_claims.user_id].password_hash
  original_token_count = len(refresh_repo._rows)

  with pytest.raises(ValidationFailed):
    await action.change_password(
      user_id=current_claims.user_id,
      session_id=current_claims.session_id,
      current_password=PASSWORD,
      new_password="short",
    )

  assert user_repo._rows[current_claims.user_id].password_hash == original_hash
  assert await sessions.get_active(current_claims.session_id) is not None
  assert await sessions.get_active(other_claims.session_id) is not None
  assert session_repo._rows[other_claims.session_id].revoke_reason is None
  assert len(refresh_repo._rows) == original_token_count

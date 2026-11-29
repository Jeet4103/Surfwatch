from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.actions.auth.AuthAction import AuthAction
from src.core.security.jwt import JWTService
from src.core.security.password import PasswordService
from src.operations.auth.AuthOperation import UserOperation
from src.operations.refresh_token.RefreshTokenOperation import RefreshTokenOperation
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.auth.AuthRepository import PostgresUserRepository
from src.repositories.refresh_token.RefreshTokenRepository import PostgresRefreshTokenRepository
from src.repositories.session.SessionRepository import PostgresSessionRepository
from src.repositories.transaction import PostgresTransaction
from tests.pg import delete_users, open_test_pool

SUFFIX = "@changepw-integration.test"
PASSWORD = "correct horse battery"
NEW = "a brand new password"
EMAIL = f"me{SUFFIX}"
WEEK = timedelta(days=7)


@pytest.fixture
async def env():
  pool = await open_test_pool()  # skips when TEST_DATABASE_URL is not set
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
  passwords = PasswordService(time_cost=1, memory_cost_kib=8, parallelism=1)
  action = AuthAction(
    UserOperation(PostgresUserRepository(pool), passwords),
    SessionOperation(PostgresSessionRepository(pool), session_ttl=WEEK),
    RefreshTokenOperation(PostgresRefreshTokenRepository(pool), token_ttl=WEEK),
    jwt,
    PostgresTransaction(pool),
  )
  try:
    yield action, jwt, passwords, pool
  finally:
    await delete_users(pool, SUFFIX)
    await pool.close()


async def test_change_password_end_to_end(env):
  action, jwt, passwords, pool = env
  await action.register(EMAIL, PASSWORD)
  mine = await action.login(EMAIL, PASSWORD)
  other = await action.login(EMAIL, PASSWORD)
  claims = jwt.decode_access_token(mine.access_token)
  other_claims = jwt.decode_access_token(other.access_token)

  result = await action.change_password(
    user_id=claims.user_id, session_id=claims.session_id,
    current_password=PASSWORD, new_password=NEW,
  )

  row = await pool.fetchrow(
    "SELECT password_hash, token_version FROM users WHERE id = $1", claims.user_id
  )
  assert row["password_hash"].startswith("$argon2id$")
  assert passwords.verify(row["password_hash"], NEW) is True
  assert row["token_version"] == claims.token_version + 1
  assert jwt.decode_access_token(result.access_token).token_version == row["token_version"]

  alive = await pool.fetch(
    "SELECT id FROM auth_sessions WHERE user_id = $1 AND revoked_at IS NULL", claims.user_id
  )
  assert [r["id"] for r in alive] == [claims.session_id]
  reason = await pool.fetchval(
    "SELECT revoke_reason FROM auth_sessions WHERE id = $1", other_claims.session_id
  )
  assert reason == "password_changed"

  live_tokens = await pool.fetchval(
    "SELECT COUNT(*) FROM refresh_tokens "
    "WHERE session_id = $1 AND revoked_at IS NULL AND used_at IS NULL",
    claims.session_id,
  )
  assert live_tokens == 1  # only the freshly issued one


async def test_failed_change_rolls_back_everything(env):
  action, jwt, _, pool = env
  await action.register(EMAIL, PASSWORD)
  mine = await action.login(EMAIL, PASSWORD)
  await action.login(EMAIL, PASSWORD)
  claims = jwt.decode_access_token(mine.access_token)

  with pytest.raises(Exception):  # noqa: B017, PT011  (weak new password)
    await action.change_password(
      user_id=claims.user_id, session_id=claims.session_id,
      current_password=PASSWORD, new_password="short",
    )

  alive = await pool.fetchval(
    "SELECT COUNT(*) FROM auth_sessions WHERE user_id = $1 AND revoked_at IS NULL",
    claims.user_id,
  )
  assert alive == 2  # nothing was revoked
  await action.login(EMAIL, PASSWORD)  # old password still valid
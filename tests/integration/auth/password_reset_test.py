import asyncio
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.actions.auth.AuthAction import AuthAction
from src.actions.auth.PasswordResetAction import PasswordResetAction
from src.core.email import InMemoryEmailSender
from src.core.errors import ValidationFailed
from src.core.security.jwt import JWTService
from src.core.security.password import PasswordService
from src.operations.auth.AuthOperation import UserOperation
from src.operations.password_reset.PasswordResetOperation import (
  InvalidResetToken,
  PasswordResetOperation,
)
from src.operations.refresh_token.RefreshTokenOperation import RefreshTokenOperation
from src.operations.session.SessionOperation import SessionOperation
from src.repositories.auth.AuthRepository import PostgresUserRepository
from src.repositories.password_reset.PasswordResetRepository import PostgresPasswordResetRepository
from src.repositories.refresh_token.RefreshTokenRepository import PostgresRefreshTokenRepository
from src.repositories.session.SessionRepository import PostgresSessionRepository
from src.repositories.transaction import PostgresTransaction
from tests.pg import delete_users, open_test_pool

SUFFIX = "@reset-integration.test"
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
  users = UserOperation(PostgresUserRepository(pool), passwords)
  sessions = SessionOperation(PostgresSessionRepository(pool), session_ttl=WEEK)
  refresh = RefreshTokenOperation(PostgresRefreshTokenRepository(pool), token_ttl=WEEK)
  resets = PasswordResetOperation(
    PostgresPasswordResetRepository(pool), token_ttl=timedelta(minutes=30)
  )
  mailer = InMemoryEmailSender()
  tx = PostgresTransaction(pool)
  auth = AuthAction(users, sessions, refresh, jwt, tx)
  reset = PasswordResetAction(users, sessions, resets, mailer, tx)
  try:
    yield auth, reset, mailer, passwords, pool
  finally:
    await delete_users(pool, SUFFIX)  # cascades to password_reset_tokens
    await pool.close()


async def test_reset_end_to_end(env):
  auth, reset, mailer, passwords, pool = env
  await auth.register(EMAIL, PASSWORD)
  await auth.login(EMAIL, PASSWORD)
  await auth.login(EMAIL, PASSWORD)

  await reset.forgot_password(EMAIL)
  _, token = mailer.sent[0]
  stored = await pool.fetchval("SELECT token_hash FROM password_reset_tokens")
  assert stored != token and len(stored) == 64  # sha256 hex, never the plaintext

  await reset.reset_password(token, NEW)

  row = await pool.fetchrow(
    "SELECT id, password_hash, token_version FROM users WHERE email = $1", EMAIL
  )
  assert passwords.verify(row["password_hash"], NEW) is True
  assert row["token_version"] == 1
  alive = await pool.fetchval(
    "SELECT COUNT(*) FROM auth_sessions WHERE user_id = $1 AND revoked_at IS NULL", row["id"]
  )
  assert alive == 0
  used = await pool.fetchval("SELECT used_at FROM password_reset_tokens")
  assert used is not None
  await auth.login(EMAIL, NEW)


async def test_concurrent_reset_exactly_one_wins(env):
  auth, reset, mailer, _, pool = env
  await auth.register(EMAIL, PASSWORD)
  await reset.forgot_password(EMAIL)
  _, token = mailer.sent[0]

  results = await asyncio.gather(
    reset.reset_password(token, "first new password"),
    reset.reset_password(token, "second new password"),
    return_exceptions=True,
  )
  assert sum(r is None for r in results) == 1
  assert sum(isinstance(r, InvalidResetToken) for r in results) == 1
  version = await pool.fetchval("SELECT token_version FROM users WHERE email = $1", EMAIL)
  assert version == 1  # bumped once, not twice


async def test_weak_password_rolls_back_and_token_survives(env):
  auth, reset, mailer, _, pool = env
  await auth.register(EMAIL, PASSWORD)
  await auth.login(EMAIL, PASSWORD)
  await reset.forgot_password(EMAIL)
  _, token = mailer.sent[0]

  with pytest.raises(ValidationFailed):
    await reset.reset_password(token, "short")

  assert await pool.fetchval("SELECT used_at FROM password_reset_tokens") is None
  alive = await pool.fetchval(
    "SELECT COUNT(*) FROM auth_sessions WHERE revoked_at IS NULL"
  )
  assert alive == 1  # nothing was revoked
  await reset.reset_password(token, NEW)  # the same link still works


async def test_new_request_invalidates_old_token_in_db(env):
  auth, reset, mailer, _, pool = env
  await auth.register(EMAIL, PASSWORD)
  await reset.forgot_password(EMAIL)
  await reset.forgot_password(EMAIL)
  old, new = mailer.sent[0][1], mailer.sent[1][1]
  with pytest.raises(InvalidResetToken):
    await reset.reset_password(old, NEW)
  await reset.reset_password(new, NEW)
import asyncio
import uuid

import pytest

from src.core.rate_limit import PostgresRateLimitStore
from tests.pg import open_test_pool


@pytest.fixture
async def pool():
  pool = await open_test_pool()  # skips when TEST_DATABASE_URL is not set
  try:
    yield pool
  finally:
    await pool.execute("DELETE FROM rate_limits WHERE key LIKE 'test:%'")
    await pool.close()


async def test_concurrent_hits_are_counted_exactly(pool):
  store, key = PostgresRateLimitStore(pool), f"test:{uuid.uuid4().hex}"
  hits = await asyncio.gather(*(store.hit(key, 3600) for _ in range(20)))
  assert sorted(h.count for h in hits) == list(range(1, 21))
  assert all(1 <= h.retry_after <= 3600 for h in hits)


async def test_purge_removes_only_expired_rows(pool):
  store, key = PostgresRateLimitStore(pool), f"test:{uuid.uuid4().hex}"
  await pool.execute(
    "INSERT INTO rate_limits (key, window_start, expires_at, count) "
    "VALUES ($1, now() - interval '2 hours', now() - interval '1 hour', 1)", key,
  )
  await store.hit(key, 3600)  # a live row for the same key
  await store.purge()
  assert await pool.fetchval("SELECT COUNT(*) FROM rate_limits WHERE key = $1", key) == 1
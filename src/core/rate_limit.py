import hashlib
import logging
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from math import ceil
from typing import Protocol

import asyncpg

from src.core.errors import RateLimited

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Rule:
  name: str
  limit: int
  window_seconds: int


@dataclass(frozen=True, slots=True)
class Hit:
  count: int
  retry_after: int  # seconds until this window resets


class RateLimitStore(Protocol):
  async def hit(self, key: str, window_seconds: int) -> Hit: ...
  async def purge(self) -> None: ...


class PostgresRateLimitStore:
  def __init__(self, pool: asyncpg.Pool) -> None:
    self._pool = pool

  async def hit(self, key: str, window_seconds: int) -> Hit:
    row = await self._pool.fetchrow(
      """
      WITH w AS (
        SELECT to_timestamp(floor(extract(epoch FROM now()) / $2::float8) * $2::float8) AS start
      )
      INSERT INTO rate_limits (key, window_start, expires_at, count)
      SELECT $1, w.start, w.start + make_interval(secs => $2::float8), 1 FROM w
      ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1
      RETURNING count,
                ceil(extract(epoch FROM (rate_limits.expires_at - now())))::int AS retry_after
      """,
      key, float(window_seconds),
    )
    return Hit(count=row["count"], retry_after=max(row["retry_after"], 1))

  async def purge(self) -> None:
    await self._pool.execute("DELETE FROM rate_limits WHERE expires_at < now()")


def _utcnow() -> datetime:
  return datetime.now(timezone.utc)


class InMemoryRateLimitStore:
  """For tests."""

  def __init__(self, clock: Callable[[], datetime] = _utcnow) -> None:
    self._clock = clock
    self._rows: dict[tuple[str, int], tuple[int, float]] = {}  # (key, window) -> (count, reset)

  async def hit(self, key: str, window_seconds: int) -> Hit:
    now = self._clock().timestamp()
    window = int(now // window_seconds)
    reset = float((window + 1) * window_seconds)
    count = self._rows.get((key, window), (0, reset))[0] + 1
    self._rows[(key, window)] = (count, reset)
    return Hit(count=count, retry_after=max(ceil(reset - now), 1))

  async def purge(self) -> None:
    now = self._clock().timestamp()
    self._rows = {k: v for k, v in self._rows.items() if v[1] > now}


class RateLimiter:
  def __init__(
    self,
    store: RateLimitStore,
    *,
    enabled: bool = True,
    purge_probability: float = 0.01,
  ) -> None:
    self._store = store
    self._enabled = enabled
    self._purge_probability = purge_probability

  @staticmethod
  def _key(rule: Rule, parts: tuple[str, ...]) -> str:
    # hashed so emails and IPs are never stored in the table
    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
    return f"{rule.name}:{digest}"

  async def retry_after(self, rule: Rule, *parts: str) -> int | None:
    """Count one attempt. None if allowed, else seconds until the window resets."""
    if not self._enabled:
      return None
    try:
      hit = await self._store.hit(self._key(rule, parts), rule.window_seconds)
    except Exception:
      # fail open: a limiter outage must not lock everyone out of login
      logger.exception("rate limiter unavailable, allowing request")
      return None
    if random.random() < self._purge_probability:  # noqa: S311
      try:
        await self._store.purge()
      except Exception:
        logger.exception("rate limit purge failed")
    return None if hit.count <= rule.limit else hit.retry_after

  async def allow(self, rule: Rule, *parts: str) -> bool:
    return await self.retry_after(rule, *parts) is None

  async def enforce(self, rule: Rule, *parts: str) -> None:
    wait = await self.retry_after(rule, *parts)
    if wait is not None:
      raise RateLimited(retry_after=wait)
from datetime import datetime, timedelta, timezone

import pytest

from src.core.client_ip import ip_bucket, parse_networks, resolve_client_ip
from src.core.errors import RateLimited
from src.core.rate_limit import InMemoryRateLimitStore, RateLimiter, Rule

RULE = Rule("t", limit=3, window_seconds=60)
TRUSTED = parse_networks(["10.0.0.0/8"])


class Clock:
  def __init__(self) -> None:
    self.now = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)

  def __call__(self) -> datetime:
    return self.now

  def advance(self, **kw) -> None:
    self.now += timedelta(**kw)


@pytest.fixture
def clock() -> Clock:
  return Clock()


@pytest.fixture
def limiter(clock) -> RateLimiter:
  return RateLimiter(InMemoryRateLimitStore(clock), purge_probability=0)


async def test_blocks_after_limit_with_retry_after(limiter):
  for _ in range(3):
    assert await limiter.retry_after(RULE, "a") is None
  wait = await limiter.retry_after(RULE, "a")
  assert wait is not None and 1 <= wait <= 60


async def test_window_rollover_and_independent_keys(limiter, clock):
  for _ in range(4):
    await limiter.retry_after(RULE, "a")
  assert await limiter.allow(RULE, "b")
  clock.advance(seconds=61)
  assert await limiter.allow(RULE, "a")


async def test_enforce_raises_429_with_header(limiter):
  for _ in range(3):
    await limiter.enforce(RULE, "a")
  with pytest.raises(RateLimited) as exc:
    await limiter.enforce(RULE, "a")
  assert exc.value.status_code == 429
  assert int(exc.value.headers["Retry-After"]) >= 1


async def test_disabled_limiter_allows_everything(clock):
  off = RateLimiter(InMemoryRateLimitStore(clock), enabled=False)
  for _ in range(10):
    assert await off.allow(RULE, "a")


async def test_store_failure_fails_open():
  class Broken:
    async def hit(self, key, window_seconds):
      raise RuntimeError("db down")

    async def purge(self):
      pass

  assert await RateLimiter(Broken()).allow(RULE, "a")


# --- client IP ---

def test_untrusted_peer_cannot_spoof_forwarded_header():
  assert resolve_client_ip("203.0.113.9", "1.2.3.4", TRUSTED) == "203.0.113.9"


def test_trusted_proxy_uses_rightmost_untrusted_hop():
  # the client prepended "6.6.6.6"; our proxy appended the real address
  assert resolve_client_ip("10.0.0.1", "6.6.6.6, 198.51.100.7, 10.0.0.2", TRUSTED) == "198.51.100.7"


def test_malformed_header_and_missing_peer():
  assert resolve_client_ip("10.0.0.1", "garbage", TRUSTED) == "10.0.0.1"
  assert resolve_client_ip("10.0.0.1", None, TRUSTED) == "10.0.0.1"
  assert resolve_client_ip(None, "1.2.3.4", TRUSTED) == "unknown"


def test_ipv6_clients_share_a_64_bucket():
  assert ip_bucket("2001:db8:1:2:aaaa::1") == ip_bucket("2001:db8:1:2:bbbb::9") == "2001:db8:1:2::/64"
  assert ip_bucket("203.0.113.9") == "203.0.113.9"
from functools import lru_cache
from typing import Annotated

import asyncpg
from fastapi import Depends, Request

from src.core.client_ip import parse_networks, resolve_client_ip
from src.core.config import get_settings
from src.core.rate_limit import PostgresRateLimitStore, RateLimiter
from src.dependencies.database import get_pool


@lru_cache
def _trusted_networks():
  return parse_networks(get_settings().trusted_proxies)


def get_client_ip(request: Request) -> str:
  peer = request.client.host if request.client else None
  forwarded = ",".join(request.headers.getlist("x-forwarded-for"))  # header may repeat
  return resolve_client_ip(peer, forwarded, _trusted_networks())


def get_rate_limiter(pool: Annotated[asyncpg.Pool, Depends(get_pool)]) -> RateLimiter:
  return RateLimiter(PostgresRateLimitStore(pool), enabled=get_settings().rate_limit_enabled)


ClientIP = Annotated[str, Depends(get_client_ip)]
RateLimiters = Annotated[RateLimiter, Depends(get_rate_limiter)]
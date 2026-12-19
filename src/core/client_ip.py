import ipaddress
from collections.abc import Iterable


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

def parse_networks(values: Iterable[str]) -> tuple[Network, ...]:
  return tuple(ipaddress.ip_network(v, strict=False) for v in values)


def _parse(raw: str | None) -> IPAddress | None:
  if raw is None:
    return None
  try:
    addr = ipaddress.ip_address(raw.strip())
  except ValueError:
    return None
  if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
    return addr.ipv4_mapped
  return addr

def resolve_client_ip(peer: str | None, forwarded_for: str | None,trusted: tuple[Network, ...]) -> str:
  peer_ip = _parse(peer)
  if peer_ip is None:
    return "unknown"
  if not any(peer_ip in n for n in trusted):
    return str(peer_ip) # not a known proxy: the heder is attacker controlled
  
  hops = [h for h in (forwarded_for or "").split(",") if h.strip()]
  for raw in reversed(hops):
    hop = _parse(raw)
    if hop is None:
      return str(peer_ip) # malformed header: don't guess
    if not any(hop in net for net in trusted):
      return str(hop)
  return str(peer_ip)

def ip_bucket(ip: str) -> str:
  """Throttle key. IPv6 clients get a whole /64, so one host can't dodge limits by rotating addresses."""
  addr = _parse(ip)
  if isinstance(addr,ipaddress.IPv6Address):
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))
  return str(addr) if addr is not None else ip

"""The address of a client behind reverse proxies. The limiters of pairing and of event streams are keyed by
address: behind a proxy the socket's address is the proxy's, so every client would share one allowance. The
`X-Forwarded-For` header is believed only from the proxies the operator names, and only as far as they vouch
for it (the rightmost address no trusted proxy owns): a client's own header never chooses its key."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

__all__ = ["TrustedProxies"]

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse(text: str) -> _Address | None:
    text = text.strip()
    if text.startswith("[") and "]" in text:  # [2001:db8::1]:443
        text = text[1 : text.index("]")]
    elif text.count(":") == 1:  # 192.0.2.1:443
        text = text.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped if mapped is not None else address


class TrustedProxies:
    """The networks (`"10.0.0.0/8"`, `"192.0.2.7"`, `"::1"`) of the proxies in front of the server."""

    def __init__(self, networks: Iterable[str] = ()) -> None:
        self.networks: tuple[_Network, ...] = tuple(ipaddress.ip_network(n, strict=False) for n in networks)

    def __bool__(self) -> bool:
        return bool(self.networks)

    def _trusts(self, address: _Address) -> bool:
        return any(address.version == n.version and address in n for n in self.networks)

    def client(self, remote: str, forwarded_for: str | None) -> str:
        """The client's address: `remote` itself unless it is a trusted proxy; then the rightmost address of
        `forwarded_for` that is not a trusted proxy's (`remote` again when there is none, or one is unreadable)."""
        peer = _parse(remote)
        if not self.networks or forwarded_for is None or peer is None or not self._trusts(peer):
            return remote
        for part in reversed(forwarded_for.split(",")):
            address = _parse(part)
            if address is None:
                return remote  # a hop that is not an address: nothing past it can be believed
            if not self._trusts(address):
                return str(address)
        return remote

"""SSRF guard for every server-side fetch (findings C1 / leak 6; invariant 8).

The gateway resolves caller-supplied image URLs server-side. Without a guard an
outsider can point it at loopback, RFC-1918, link-local (169.254/16 cloud
metadata), or otherwise-reserved addresses and use the gateway as a proxy /
internal-port oracle.

`validate_url` rejects non-http(s) schemes and any host that resolves to a
non-public address (checked for BOTH IPv4 and IPv6). `fetch_public` performs the
GET with redirects disabled and re-validates every hop, and caps the response
size so a large internal object can't exhaust memory.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import httpx

ALLOWED_SCHEMES = frozenset({"http", "https"})
MAX_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 15.0


class SSRFError(Exception):
    """Raised when a URL/host is not allowed to be fetched."""


def _addr_is_public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    # v4-mapped v6 (::ffff:127.0.0.1) must be judged on the embedded v4 addr
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return not (
        a.is_private
        or a.is_loopback
        or a.is_link_local
        or a.is_reserved
        or a.is_multicast
        or a.is_unspecified
    )


def _assert_host_public(host: str) -> None:
    # IP literal? judge directly. Hostname? every resolved A/AAAA must be public.
    try:
        ipaddress.ip_address(host)
        candidates = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as e:
            raise SSRFError(f"cannot resolve host {host!r}: {e}") from e
        candidates = sorted({info[4][0] for info in infos})
        if not candidates:
            raise SSRFError(f"host {host!r} resolved to no addresses") from None
    for ip in candidates:
        if not _addr_is_public(ip):
            raise SSRFError(f"blocked non-public address {ip} for host {host!r}")


def validate_url(url: str) -> None:
    p = urlparse(url)
    if p.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFError(f"scheme {p.scheme!r} not allowed (http/https only)")
    if not p.hostname:
        raise SSRFError("url has no host")
    _assert_host_public(p.hostname)


async def fetch_public(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_BYTES,
) -> httpx.Response:
    """GET `url` with SSRF protection: validate, then follow redirects manually
    (re-validating each hop), streaming with a hard size cap."""
    current = url
    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=False, headers=headers or {}
    ) as client:
        for _ in range(MAX_REDIRECTS + 1):
            validate_url(current)  # re-validate every hop (defeats redirect-to-internal)
            async with client.stream("GET", current) as r:
                if r.is_redirect:
                    loc = r.headers.get("location")
                    if not loc:
                        r.raise_for_status()
                    current = str(httpx.URL(current).join(loc))
                    continue
                r.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                async for chunk in r.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise SSRFError(f"response exceeds {max_bytes} byte cap")
                    chunks.append(chunk)
                r._content = b"".join(chunks)  # noqa: SLF001 — make .content available
                return r
    raise SSRFError(f"too many redirects (> {MAX_REDIRECTS})")

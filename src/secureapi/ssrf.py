"""Fetching a URL the user sent (A01 Broken Access Control, which includes SSRF in 2025).

A server that downloads any URL can be used to reach what the user cannot:
cloud metadata (169.254.169.254), internal services, localhost admin ports.
The checks, in order:

1. https only, no credentials in the URL, default port only;
2. host must be in an allowlist;
3. resolve DNS once, and every address must be public (no private, loopback,
   link-local, multicast or reserved ranges);
4. connect to the address that was checked (pinned), with SNI and Host set to the
   original name, so a DNS change between check and use (rebinding) does not matter;
5. no redirects, short timeouts, a maximum size and an expected content type.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx

MAX_BYTES = 2 * 1024 * 1024
ALLOWED_TYPES = ("image/png", "image/jpeg", "image/webp")


class BlockedURL(ValueError):
    pass


def default_resolver(host: str) -> list[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def check_url(url: str, allowed_hosts: list[str], resolver: Callable[[str], list[str]] = default_resolver
              ) -> tuple[str, str, str]:
    """Returns (host, pinned address, path) or raises BlockedURL."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise BlockedURL("only https is allowed")
    if parts.username or parts.password:
        raise BlockedURL("credentials in the URL are not allowed")
    if parts.port not in (None, 443):
        raise BlockedURL("only the default https port is allowed")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise BlockedURL("host is not in the allowlist")
    addresses = resolver(host)
    if not addresses or not all(is_public(a) for a in addresses):
        raise BlockedURL("host resolves to a non-public address")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, addresses[0], path


def fetch_image(url: str, allowed_hosts: list[str], resolver: Callable[[str], list[str]] = default_resolver,
                transport: httpx.BaseTransport | None = None) -> tuple[str, int]:
    host, address, path = check_url(url, allowed_hosts, resolver)
    target = f"[{address}]" if ":" in address else address
    with httpx.Client(transport=transport, follow_redirects=False,
                      timeout=httpx.Timeout(3.0, connect=2.0)) as client:
        with client.stream("GET", f"https://{target}{path}", headers={"Host": host},
                           extensions={"sni_hostname": host}) as resp:
            if resp.is_redirect:
                raise BlockedURL("redirects are not followed")
            if resp.status_code != 200:
                raise BlockedURL(f"upstream returned {resp.status_code}")
            content_type = resp.headers.get("content-type", "").split(";")[0].strip()
            if content_type not in ALLOWED_TYPES:
                raise BlockedURL("not an image")
            size = 0
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise BlockedURL("image is too large")
    return content_type, size

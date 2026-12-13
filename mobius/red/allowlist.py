"""Hard-coded target allowlist (M04-01). The most important safety control in Red.

The allowed networks are a constant in this file. No setting, environment
variable, API call or prompt can add to them. Configuration can only make the
scope SMALLER (a campaign is limited to the asset URLs it was given).

The check happens on the resolved IP address, before any socket is opened,
and the connection is then made to that exact IP. That closes three bypasses:
  * a hostname that looks local but resolves elsewhere
  * DNS rebinding (resolve once to pass the check, again to connect)
  * redirects (every hop is checked again by the transport)
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

# Loopback, plus the one Docker bridge subnet that docker-compose.yml creates for the lab.
ALLOWED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("172.28.0.0/24"),
)
ALLOWED_SCHEMES = ("http", "https")


class TargetNotAllowed(Exception):
    """Raised before any network activity when a target is outside the lab."""


def ip_allowed(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in ALLOWED_NETWORKS)


def resolve_allowed(url: str) -> tuple[str, int, str]:
    """Returns (ip, port, host) if every address the host resolves to is inside the lab."""
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES:
        raise TargetNotAllowed(f"scheme {parts.scheme!r} is not allowed")
    host = parts.hostname
    if not host:
        raise TargetNotAllowed("URL has no host")
    if parts.username or parts.password:
        raise TargetNotAllowed("credentials in the URL are not allowed")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetNotAllowed(f"{host} does not resolve: {exc}") from exc
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise TargetNotAllowed(f"{host} has no address")
    outside = [ip for ip in ips if not ip_allowed(ip)]
    if outside:
        raise TargetNotAllowed(f"{host} resolves to {', '.join(outside)}, which is outside the lab allowlist")
    return ips[0], port, host


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{parts.scheme}://{parts.hostname}:{port}"


def describe() -> dict:
    return {"allowed_networks": [str(n) for n in ALLOWED_NETWORKS], "allowed_schemes": list(ALLOWED_SCHEMES),
            "can_be_widened_by_config": False,
            "enforced": "on the resolved IP, before the socket connects, on every request and every redirect hop"}

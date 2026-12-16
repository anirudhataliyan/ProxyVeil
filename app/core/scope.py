from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

from app.core.exceptions import ConfigurationError


def validate_loopback_url(value: str) -> str:
    return validate_target_url(value)


def validate_target_url(value: str, allowed_hosts: tuple[str, ...] = ()) -> str:
    normalized, _ = resolve_target_url(value, allowed_hosts)
    return normalized


def resolve_target_url(
    value: str,
    allowed_hosts: tuple[str, ...] = (),
) -> tuple[str, tuple[str, ...]]:
    try:
        parsed = urlsplit(value.strip())
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError("Target URL is malformed") from exc

    if parsed.scheme not in {"http", "https"} or not host:
        raise ConfigurationError("Target must be an HTTP(S) URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConfigurationError("Target URL cannot contain credentials, query, or fragment")
    normalized_host = host.lower().rstrip(".")
    is_loopback = normalized_host == "localhost"
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address]
    if is_loopback:
        try:
            addresses = _resolve(host, port, parsed.scheme)
        except ConfigurationError as exc:
            raise ConfigurationError("Could not resolve localhost to a loopback address") from exc
        if not all(address.is_loopback for address in addresses):
            raise ConfigurationError("localhost must resolve only to loopback IP addresses")
    else:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and address.is_loopback:
            is_loopback = True
            addresses = [address]
        elif not is_loopback:
            allowed = {item.lower().rstrip(".") for item in allowed_hosts}
            if normalized_host not in allowed:
                raise ConfigurationError(
                    "External targets are disabled unless the exact host is listed in "
                    "PROXYVEIL_ALLOWED_TARGET_HOSTS. If configured in .env, start Uvicorn "
                    "with --env-file .env and restart the app."
                )
            if parsed.scheme != "https":
                raise ConfigurationError("Allowlisted external targets must use HTTPS")
            try:
                addresses = _resolve(host, port, parsed.scheme)
            except ConfigurationError as exc:
                raise ConfigurationError("Could not resolve the allowlisted target host") from exc
            if not all(address.is_global for address in addresses):
                raise ConfigurationError("Allowlisted host must resolve only to public IP addresses")

    if normalized_host == "localhost" and not is_loopback:
        raise ConfigurationError("localhost must resolve only to loopback IP addresses")

    canonical_host = normalized_host
    try:
        ipaddress.ip_address(canonical_host)
    except ValueError:
        pass
    if ":" in canonical_host:
        netloc = f"[{canonical_host}]"
    else:
        netloc = canonical_host
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path.rstrip("/")
    normalized_url = urlunsplit((parsed.scheme, netloc, path, "", ""))
    return normalized_url, tuple(sorted({str(address) for address in addresses}))


def _resolve(host: str, port: int | None, scheme: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        records = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80))
        addresses = list(
            {
                ipaddress.ip_address(record[4][0].split("%", maxsplit=1)[0])
                for record in records
            }
        )
    except (OSError, ValueError) as exc:
        raise ConfigurationError("Target host could not be resolved to valid IP addresses") from exc
    if not addresses:
        raise ConfigurationError("Target host did not resolve to any IP addresses")
    return addresses

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Mapping

import httpx

from app.core.config import get_settings
from app.core.exceptions import HTTPRequestError
from app.core.pinned_transport import PinnedAsyncHTTPTransport, PinnedHTTPTransport

logger = logging.getLogger("proxyveil.engine")

_SECRET_PATTERN = re.compile(
    r"(?i)(authorization|proxy-authorization|cookie|set-cookie|api[_-]?key|token|password|secret|access[_-]?token)",
)


def redact(value: Any) -> Any:
    """Recursively redact credentials and secrets before persistence or logging."""
    if isinstance(value, Mapping):
        return {
            str(key): ("[REDACTED]" if _SECRET_PATTERN.search(str(key)) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


def _elapsed_seconds(response: httpx.Response) -> float:
    try:
        return response.elapsed.total_seconds()
    except RuntimeError:
        return 0.0


@dataclass(frozen=True, slots=True)
class HTTPResponse:
    status_code: int
    headers: dict[str, str]
    body: Any
    elapsed_seconds: float


class HTTPRequestEngine:
    """Small, safe httpx wrapper for all future ProxyVeil modules."""

    def __init__(self, timeout: float | None = None) -> None:
        settings = get_settings()
        self.timeout = timeout if timeout is not None else settings.request_timeout

    async def request_async(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        content: bytes | str | None = None,
        follow_redirects: bool = False,
        pinned_addresses: tuple[str, ...] | None = None,
    ) -> HTTPResponse:
        try:
            transport = PinnedAsyncHTTPTransport(pinned_addresses) if pinned_addresses is not None else None
            async with httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=follow_redirects,
                trust_env=False,
                transport=transport,
            ) as client:
                response = await client.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json,
                    content=content,
                )
        except httpx.HTTPError as exc:
            logger.warning("HTTP request failed: %s %s", method.upper(), url)
            raise HTTPRequestError(f"HTTP request failed for {method.upper()} {url}") from exc

        body: Any
        try:
            body = response.json()
        except ValueError:
            body = response.text

        return HTTPResponse(
            status_code=response.status_code,
            headers=redact(dict(response.headers)),
            body=redact(body),
            elapsed_seconds=_elapsed_seconds(response),
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        content: bytes | str | None = None,
        follow_redirects: bool = False,
        pinned_addresses: tuple[str, ...] | None = None,
    ) -> HTTPResponse:
        try:
            transport = PinnedHTTPTransport(pinned_addresses) if pinned_addresses is not None else None
            with httpx.Client(
                timeout=self.timeout,
                follow_redirects=follow_redirects,
                trust_env=False,
                transport=transport,
            ) as client:
                response = client.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json,
                    content=content,
                )
        except httpx.HTTPError as exc:
            logger.warning("HTTP request failed: %s %s", method.upper(), url)
            raise HTTPRequestError(f"HTTP request failed for {method.upper()} {url}") from exc

        try:
            body = response.json()
        except ValueError:
            body = response.text

        return HTTPResponse(
            status_code=response.status_code,
            headers=redact(dict(response.headers)),
            body=redact(body),
            elapsed_seconds=_elapsed_seconds(response),
        )

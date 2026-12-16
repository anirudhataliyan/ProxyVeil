from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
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
    cookie_flags: list[dict[str, bool | str | None]] = field(default_factory=list)


class HTTPRequestEngine:
    """Small, safe httpx wrapper for all future ProxyVeil modules."""

    def __init__(
        self,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
    ) -> None:
        settings = get_settings()
        self.timeout = timeout if timeout is not None else settings.request_timeout
        self.max_response_bytes = (
            max_response_bytes
            if max_response_bytes is not None
            else settings.max_response_body_bytes
        )
        if self.max_response_bytes < 1:
            raise ValueError("max_response_bytes must be positive")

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
                async with client.stream(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json,
                    content=content,
                ) as response:
                    body_bytes = await self._read_async_body(response)
                    status_code = response.status_code
                    response_headers = dict(response.headers)
                    set_cookie_headers = response.headers.get_list("set-cookie")
                    request = response.request
        except httpx.HTTPError as exc:
            logger.warning("HTTP request failed: %s %s", method.upper(), url)
            raise HTTPRequestError(f"HTTP request failed for {method.upper()} {url}") from exc

        body = self._decode_body(body_bytes, response_headers, request)

        return HTTPResponse(
            status_code=status_code,
            headers=redact(response_headers),
            body=redact(body),
            elapsed_seconds=_elapsed_seconds(response),
            cookie_flags=_cookie_security_flags(set_cookie_headers),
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
                with client.stream(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json,
                    content=content,
                ) as response:
                    body_bytes = self._read_body(response)
                    status_code = response.status_code
                    response_headers = dict(response.headers)
                    set_cookie_headers = response.headers.get_list("set-cookie")
                    request = response.request
        except httpx.HTTPError as exc:
            logger.warning("HTTP request failed: %s %s", method.upper(), url)
            raise HTTPRequestError(f"HTTP request failed for {method.upper()} {url}") from exc

        body = self._decode_body(body_bytes, response_headers, request)

        return HTTPResponse(
            status_code=status_code,
            headers=redact(response_headers),
            body=redact(body),
            elapsed_seconds=_elapsed_seconds(response),
            cookie_flags=_cookie_security_flags(set_cookie_headers),
        )

    def _read_body(self, response: httpx.Response) -> bytes:
        body = bytearray()
        for chunk in response.iter_bytes():
            if len(body) + len(chunk) > self.max_response_bytes:
                raise HTTPRequestError("HTTP response exceeded the configured size limit")
            body.extend(chunk)
        return bytes(body)

    async def _read_async_body(self, response: httpx.Response) -> bytes:
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > self.max_response_bytes:
                raise HTTPRequestError("HTTP response exceeded the configured size limit")
            body.extend(chunk)
        return bytes(body)

    @staticmethod
    def _decode_body(
        body_bytes: bytes,
        headers: Mapping[str, str],
        request: httpx.Request,
    ) -> Any:
        decoded_headers = {
            name: value
            for name, value in headers.items()
            if name.lower() not in {"content-encoding", "content-length", "transfer-encoding"}
        }
        response = httpx.Response(200, headers=decoded_headers, content=body_bytes, request=request)
        try:
            return response.json()
        except ValueError:
            return response.text


def _cookie_security_flags(
    cookie_values: list[str],
) -> list[dict[str, bool | str | None]]:
    results: list[dict[str, bool | str | None]] = []
    for cookie in cookie_values:
        attributes = {
            part.strip().split("=", maxsplit=1)[0].lower(): (
                part.strip().split("=", maxsplit=1)[1]
                if "=" in part
                else None
            )
            for part in cookie.split(";")[1:]
            if part.strip()
        }
        same_site = attributes.get("samesite")
        results.append(
            {
                "secure": "secure" in attributes,
                "http_only": "httponly" in attributes,
                "same_site": str(same_site).lower() if same_site is not None else None,
            }
        )
    return results

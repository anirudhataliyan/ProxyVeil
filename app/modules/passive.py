from __future__ import annotations

import re
from typing import Any

from app.core.engine import HTTPResponse
from app.models.finding import Finding, FindingSeverity


class PassiveInspectionPlugin:
    name = "passive-response-checks"

    def analyze(self, url: str, response: HTTPResponse) -> list[Finding]:
        return inspect_response(url, response)


SECURITY_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
)
SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|secret|access[_-]?token|refresh[_-]?token|api[_-]?key|private[_-]?key)"
)


def inspect_response(target_url: str, response: HTTPResponse) -> list[Finding]:
    findings: list[Finding] = []
    present_headers = {name.lower() for name in response.headers}
    missing = [header for header in SECURITY_HEADERS if header not in present_headers]
    if missing:
        findings.append(
            Finding(
                title="Missing browser security headers",
                endpoint=target_url,
                method="GET",
                description=f"The response did not include: {', '.join(missing)}.",
                severity=FindingSeverity.LOW,
                confidence="High",
                evidence={
                    "request": {"method": "GET", "url": target_url},
                    "response": {
                        "status_code": response.status_code,
                        "missing_headers": missing,
                    },
                },
                remediation="Set the appropriate security headers for the API and its clients.",
            )
        )

    sensitive_paths = _sensitive_key_paths(response.body)
    if sensitive_paths:
        findings.append(
            Finding(
                title="Potential sensitive field in response",
                endpoint=target_url,
                method="GET",
                description="The response contains fields whose names resemble credentials or secrets.",
                severity=FindingSeverity.MEDIUM,
                confidence="Low",
                evidence={
                    "request": {"method": "GET", "url": target_url},
                    "response": {
                        "status_code": response.status_code,
                        "field_paths": sensitive_paths[:20],
                    },
                },
                remediation="Confirm these fields are intended for this caller and never return secret values.",
            )
        )
    return findings


def _sensitive_key_paths(value: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if SENSITIVE_KEY.search(str(key)):
                paths.append(path)
            else:
                paths.extend(_sensitive_key_paths(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value[:100]):
            paths.extend(_sensitive_key_paths(item, f"{prefix}[{index}]"))
    return paths


def observe_rate_limit(headers: dict[str, str]) -> dict[str, str | None]:
    lowered = {name.lower(): value for name, value in headers.items()}
    return {
        "limit": lowered.get("x-ratelimit-limit") or lowered.get("ratelimit-limit"),
        "remaining": lowered.get("x-ratelimit-remaining") or lowered.get("ratelimit-remaining"),
        "reset": lowered.get("x-ratelimit-reset") or lowered.get("ratelimit-reset"),
        "retry_after": lowered.get("retry-after"),
    }

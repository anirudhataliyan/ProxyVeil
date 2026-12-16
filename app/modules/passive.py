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
    r"(?i)(password|passwd|secret|access[_-]?token|refresh[_-]?token|api[_-]?key|"
    r"private[_-]?key|credit[_-]?card|ssn|social[_-]?security|date[_-]?of[_-]?birth|"
    r"email|phone|mobile|address)"
)


def inspect_response(
    target_url: str,
    response: HTTPResponse,
    *,
    check_headers: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    present_headers = {name.lower() for name in response.headers}
    missing = [header for header in SECURITY_HEADERS if header not in present_headers]
    if "https://" not in target_url.lower():
        missing = [header for header in missing if header != "strict-transport-security"]
    if check_headers and missing:
        findings.append(
            Finding(
                title="Missing browser security headers",
                endpoint=target_url,
                method="GET",
                cwe_id="CWE-693",
                impact="Weak browser-side protections may increase the impact of other client-side issues.",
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
                parameter=sensitive_paths[0],
                cwe_id="CWE-200",
                impact="Sensitive response properties may disclose data if they are not intended for this caller.",
                description="The response contains sensitive-looking field names; field values are not included as evidence.",
                severity=FindingSeverity.LOW,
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
    cors_origin = response.headers.get("access-control-allow-origin", "").strip()
    cors_credentials = response.headers.get(
        "access-control-allow-credentials", ""
    ).strip().lower()
    if cors_origin == "*" and cors_credentials == "true":
        findings.append(
            Finding(
                title="Inconsistent permissive CORS configuration",
                endpoint=target_url,
                method="GET",
                cwe_id="CWE-942",
                impact="A wildcard origin combined with credential allowance indicates a risky CORS policy; browser enforcement and actual data exposure require manual verification.",
                description="The response advertises wildcard origins and credential allowance together.",
                severity=FindingSeverity.LOW,
                confidence="Low",
                evidence={
                    "request": {"method": "GET", "url": target_url},
                    "response": {
                        "status_code": response.status_code,
                        "allow_origin": cors_origin,
                        "allow_credentials": cors_credentials,
                    },
                },
                remediation="Use an explicit allowlist of trusted origins and enable credentials only where required.",
            )
        )
    for flags in response.cookie_flags:
        missing_flags = [
            name
            for name in ("secure", "http_only", "same_site")
            if not flags.get(name)
        ]
        if missing_flags:
            cwe_id = (
                "CWE-614"
                if "secure" in missing_flags
                else "CWE-1004"
                if "http_only" in missing_flags
                else "CWE-1275"
            )
            findings.append(
                Finding(
                    title="Cookie security attributes need review",
                    endpoint=target_url,
                    method="GET",
                    cwe_id=cwe_id,
                    impact="Cookie attributes may leave session material more exposed to transport, script, or cross-site request risks.",
                    description=f"A response cookie omitted: {', '.join(missing_flags)}. Cookie values are not retained.",
                    severity=FindingSeverity.LOW,
                    confidence="Medium",
                    evidence={
                        "request": {"method": "GET", "url": target_url},
                        "response": {
                            "status_code": response.status_code,
                            "cookie_flags": flags,
                        },
                    },
                    remediation="Set Secure, HttpOnly, and an appropriate SameSite policy on session cookies.",
                )
            )
    return findings


def inspect_form(form: dict[str, Any]) -> Finding | None:
    if form.get("method", "GET").upper() == "GET":
        return None
    names = {str(name).lower() for name in form.get("field_names", [])}
    if any("csrf" in name or "xsrf" in name for name in names):
        return None
    return Finding(
        title="CSRF protection not apparent in form fields",
        endpoint=str(form.get("action", "")),
        method=str(form.get("method", "POST")).upper(),
        cwe_id="CWE-352",
        impact="If this state-changing form relies on ambient browser credentials, missing anti-CSRF defenses may permit cross-site actions.",
        description="A non-GET form was discovered without a field name that clearly indicates an anti-CSRF token. This is only a review prompt.",
        severity=FindingSeverity.LOW,
        confidence="Low",
        evidence={
            "request": {},
            "response": {
                "page": form.get("page", ""),
                "field_names": sorted(names),
            },
        },
        remediation="Verify server-side CSRF defenses; use framework protections and appropriate SameSite cookies.",
    )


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

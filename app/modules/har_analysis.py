from __future__ import annotations

import base64
import binascii
import json
import re
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from app.models.finding import Finding, FindingSeverity

_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,})$", re.IGNORECASE)
_JWT_SEGMENT = re.compile(r"^[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_SENSITIVE_FIELD = re.compile(
    r"(?i)(password|passwd|secret|access[_-]?token|refresh[_-]?token|api[_-]?key|"
    r"private[_-]?key|credit[_-]?card|ssn|social[_-]?security|date[_-]?of[_-]?birth|"
    r"email|phone|mobile|address)"
)
_PRIVILEGED_FIELD = re.compile(
    r"(?i)^(?:role|roles|isadmin|is_admin|admin|permissions|privileges|"
    r"accesslevel|access_level|verified|isverified|is_verified)$"
)
_URL_FIELD = re.compile(r"(?i)^(?:url|uri|callback|redirect|webhook|host|endpoint)$")
_PAGINATION_FIELD = re.compile(r"(?i)^(?:limit|pagesize|page_size|perpage|per_page|size)$")
_VERBOSE_ERROR = re.compile(
    r"(?i)(traceback|stack trace|sql syntax|sqlstate|exception in| at [\w.$]+\([^)]*:\d+\))"
)


class HARAnalysisError(ValueError):
    """Raised when an uploaded HAR file cannot be safely analyzed."""


def analyze_har(
    har_document: bytes,
    *,
    target_url: str,
) -> tuple[list[dict[str, Any]], list[Finding], dict[str, Any]]:
    try:
        har = json.loads(har_document)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise HARAnalysisError("The uploaded HAR must be valid JSON") from exc
    if not isinstance(har, dict) or not isinstance(har.get("log"), dict):
        raise HARAnalysisError("The uploaded document is not a valid HAR archive")
    entries = har["log"].get("entries")
    if not isinstance(entries, list):
        raise HARAnalysisError("The HAR archive does not contain a log.entries list")
    if len(entries) > 5000:
        raise HARAnalysisError("The HAR archive contains too many entries (maximum 5000)")

    target = urlsplit(target_url)
    target_port = target.port or (443 if target.scheme == "https" else 80)
    matching = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        response = entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            continue
        try:
            parsed_url = urlsplit(str(request.get("url", "")))
            entry_port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
        except ValueError:
            continue
        if (
            parsed_url.scheme not in {"http", "https"}
            or parsed_url.hostname is None
            or parsed_url.hostname.lower() != (target.hostname or "").lower()
            or entry_port != target_port
        ):
            continue
        method = str(request.get("method", "GET")).upper()
        if not re.fullmatch(r"[A-Z]{1,12}", method):
            continue
        path = _normalize_path(parsed_url.path or "/")
        status = response.get("status")
        if not isinstance(status, int):
            continue
        matching.append((entry, request, response, method, path, status))

    if not matching:
        raise HARAnalysisError("No HTTP entries matched the registered target host and port")

    endpoint_observations: dict[tuple[str, str], dict[str, Any]] = {}
    findings: dict[tuple[str, str, str], Finding] = {}
    rate_limit_events = 0
    status_counts: Counter[int] = Counter()
    request_times: list[float] = []
    for entry, request, response, method, path, status in matching:
        status_counts[status] += 1
        key = (method, path)
        request_headers = _header_names(request.get("headers"))
        response_headers = _header_map(response.get("headers"))
        query_names = _query_names(request.get("queryString"))
        content = request.get("postData")
        request_body = _decode_body(content)
        auth_observed = bool({"authorization", "cookie"} & request_headers)
        endpoint = endpoint_observations.setdefault(
            key,
            {
                "method": method,
                "path": path,
                "operation_id": None,
                "summary": "Observed from captured HTTP traffic",
                "tags": ["Observed traffic"],
                "query_parameters": [{"name": name, "required": False, "type": "unknown"} for name in query_names],
                "header_parameters": [],
                "body_required": request_body is not None,
                "auth_required": auth_observed,
                "source": "traffic",
            },
        )
        endpoint["body_required"] = endpoint["body_required"] or request_body is not None
        endpoint["auth_required"] = endpoint["auth_required"] or auth_observed

        response_body = _decode_body(response.get("content"))
        for field_path in _field_paths(response_body, _SENSITIVE_FIELD)[:20]:
            _add_finding(
                findings,
                title="Sensitive response property observed",
                method=method,
                path=path,
                description=f"A response field name may contain sensitive data: {field_path}. Values were discarded.",
                severity=FindingSeverity.MEDIUM,
                confidence="Medium",
                status=status,
                remediation="Confirm the caller is authorized to receive this property and avoid returning secrets or unnecessary personal data.",
                evidence={"field_paths": [field_path]},
            )
        response_privileged_fields = sorted(
            name for name in _field_names(response_body) if _PRIVILEGED_FIELD.fullmatch(name)
        )
        if response_privileged_fields:
            _add_finding(
                findings,
                title="Privileged properties exposed in response",
                method=method,
                path=path,
                description="The response includes role or permission-like property names; whether that is excessive depends on the caller and API contract.",
                severity=FindingSeverity.LOW,
                confidence="Low",
                status=status,
                remediation="Review the response schema and return only properties required by this caller.",
                evidence={"property_names": response_privileged_fields},
            )

        response_text = _body_text(response.get("content"))
        if status >= 500 and response_text and _VERBOSE_ERROR.search(response_text):
            _add_finding(
                findings,
                title="Verbose server error observed",
                method=method,
                path=path,
                description="The captured 5xx response appears to contain stack-trace or database error details.",
                severity=FindingSeverity.MEDIUM,
                confidence="Medium",
                status=status,
                remediation="Return a generic error to clients and keep diagnostics in protected server-side logs.",
                evidence={"response_content_type": _content_type(response.get("content"))},
            )

        request_fields = _field_names(request_body)
        privileged_fields = sorted(name for name in request_fields if _PRIVILEGED_FIELD.fullmatch(name))
        if privileged_fields and 200 <= status < 300:
            _add_finding(
                findings,
                title="Privileged properties submitted in a successful request",
                method=method,
                path=path,
                description="The capture includes privileged-looking property names and a successful response; it does not establish whether those properties were accepted or persisted.",
                severity=FindingSeverity.MEDIUM,
                confidence="Low",
                status=status,
                remediation="Verify server-side field allowlists and authorization for each writable property using controlled test data.",
                evidence={"property_names": privileged_fields},
            )

        url_fields = sorted(name for name in request_fields if _URL_FIELD.fullmatch(name))
        if url_fields:
            _add_finding(
                findings,
                title="URL-like input observed",
                method=method,
                path=path,
                description="The captured request includes URL-like fields; the capture does not show whether the server fetches them.",
                severity=FindingSeverity.INFO,
                confidence="Low",
                status=status,
                remediation="If these fields trigger server-side fetches, validate destinations with an allowlist and block private and metadata networks.",
                evidence={"property_names": url_fields},
            )

        if status == 429 or any(name in response_headers for name in ("retry-after", "ratelimit-limit", "x-ratelimit-limit")):
            rate_limit_events += 1
        if status == 429:
            _add_finding(
                findings,
                title="Rate-limit response observed",
                method=method,
                path=path,
                description="A captured request received HTTP 429; this is evidence of a rate-limit response for this request only.",
                severity=FindingSeverity.INFO,
                confidence="High",
                status=status,
                remediation="Confirm rate limits are appropriate and consistent across relevant identities and operation classes.",
                evidence={
                    "rate_limit_headers": {
                        name: response_headers[name]
                        for name in ("retry-after", "ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit", "x-ratelimit-remaining")
                        if name in response_headers
                    }
                },
            )

        started = entry.get("startedDateTime")
        if isinstance(started, str):
            try:
                from datetime import datetime

                request_times.append(datetime.fromisoformat(started.replace("Z", "+00:00")).timestamp())
            except ValueError:
                pass

    traffic_endpoints = list(endpoint_observations.values())
    summary = {
        "requests": 0,
        "observed_requests": len(matching),
        "endpoints": len(traffic_endpoints),
        "status_counts": {str(status): count for status, count in sorted(status_counts.items())},
        "rate_limit_observations": rate_limit_events,
        "capture_duration_seconds": round(max(request_times) - min(request_times), 3) if len(request_times) > 1 else None,
        "mode": "offline-har-analysis",
        "note": "The captured archive was analyzed locally; no target requests were sent and credential or response values were not stored.",
    }
    return traffic_endpoints, list(findings.values()), summary


def _normalize_path(path: str) -> str:
    segments = []
    for segment in path.split("/"):
        if (
            _ID_SEGMENT.fullmatch(segment)
            or _JWT_SEGMENT.fullmatch(segment)
            or "@" in segment
            or len(segment) > 64
        ):
            segments.append("{id}")
        else:
            segments.append(segment)
    return "/".join(segments) or "/"


def _header_names(headers: Any) -> set[str]:
    if not isinstance(headers, list):
        return set()
    return {
        str(item.get("name", "")).lower()
        for item in headers
        if isinstance(item, dict)
    }


def _header_map(headers: Any) -> dict[str, str]:
    if not isinstance(headers, list):
        return {}
    result: dict[str, str] = {}
    for item in headers:
        if isinstance(item, dict):
            name = str(item.get("name", "")).lower()
            if name in {"retry-after", "ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit", "x-ratelimit-remaining"}:
                result[name] = str(item.get("value", ""))[:100]
    return result


def _query_names(query: Any) -> list[str]:
    if not isinstance(query, list):
        return []
    return sorted(
        {
            str(item["name"])[:100]
            for item in query
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
    )


def _decode_body(container: Any) -> Any:
    if not isinstance(container, dict):
        return None
    text = container.get("text")
    if not isinstance(text, str):
        return None
    if container.get("encoding") == "base64":
        try:
            text = base64.b64decode(text, validate=True).decode("utf-8", errors="replace")
        except (ValueError, binascii.Error):
            return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None


def _body_text(container: Any) -> str:
    if not isinstance(container, dict):
        return ""
    text = container.get("text")
    if not isinstance(text, str):
        return ""
    if container.get("encoding") == "base64":
        try:
            return base64.b64decode(text, validate=True).decode("utf-8", errors="replace")[:200_000]
        except (ValueError, binascii.Error):
            return ""
    return text[:200_000]


def _content_type(container: Any) -> str | None:
    if isinstance(container, dict) and isinstance(container.get("mimeType"), str):
        return container["mimeType"][:100]
    return None


def _field_paths(
    value: Any,
    pattern: re.Pattern[str],
    prefix: str = "",
    depth: int = 0,
) -> list[str]:
    if depth >= 20:
        return []
    found: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if pattern.search(str(key)):
                found.append(path[:200])
            else:
                found.extend(_field_paths(child, pattern, path, depth + 1))
    elif isinstance(value, list):
        for child in value[:100]:
            found.extend(_field_paths(child, pattern, prefix, depth + 1))
    return found


def _field_names(value: Any, depth: int = 0) -> set[str]:
    if depth >= 20:
        return set()
    names: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            names.add(str(key))
            names.update(_field_names(child, depth + 1))
    elif isinstance(value, list):
        for child in value[:100]:
            names.update(_field_names(child, depth + 1))
    return names


def _add_finding(
    findings: dict[tuple[str, str, str], Finding],
    *,
    title: str,
    method: str,
    path: str,
    description: str,
    severity: FindingSeverity,
    confidence: str,
    status: int,
    remediation: str,
    evidence: dict[str, Any],
) -> None:
    key = (title, method, path)
    existing = findings.get(key)
    if existing is not None:
        details = existing.evidence.response.setdefault("observations", [])
        if evidence not in details and len(details) < 20:
            details.append(evidence)
        return
    findings[key] = Finding(
        title=title,
        endpoint=path,
        method=method,
        description=description,
        severity=severity,
        confidence=confidence,
        evidence={
            "request": {},
            "response": {
                "status_code": status,
                "source": "uploaded HAR; values and credentials discarded",
                **evidence,
            },
        },
        remediation=remediation,
    )

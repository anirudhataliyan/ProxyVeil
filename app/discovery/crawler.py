from __future__ import annotations

import json
import ipaddress
import re
import time
import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from app.core.engine import HTTPRequestEngine, HTTPResponse
from app.core.exceptions import ConfigurationError, HTTPRequestError
from app.core.scope import resolve_target_url
from app.discovery.openapi import OpenAPIImportError, parse_openapi
from app.models.finding import Finding, FindingSeverity
from app.modules.passive import inspect_form, inspect_response, observe_rate_limit

MAX_PARSED_TEXT = 1_000_000
API_PATH = re.compile(r"""(?P<quote>['"`])(?P<path>/(?:api|graphql|rest|v\d)(?:/[^'"`\s<>]*)?)(?P=quote)""", re.IGNORECASE)
GENERIC_PATH = re.compile(r"""(?P<quote>['"`])(?P<path>/(?:api|graphql|rest)/[^'"`\s<>]+)(?P=quote)""", re.IGNORECASE)
SPA_ROUTE = re.compile(
    r"""(?:path|route)\s*:\s*(?P<quote>['"])(?P<path>/?[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*)(?P=quote)""",
    re.IGNORECASE,
)
SPA_PATH_LITERAL = re.compile(
    r"""(?P<quote>['"`])(?P<path>/(?!/)(?!api/|rest/|graphql/|assets/)(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+/?)(?P=quote)""",
    re.IGNORECASE,
)
SPA_HASH_ROUTE = re.compile(r"""(?P<quote>['"`])#/(?P<path>[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*)(?P=quote)""")
PARAMETER_TEMPLATE = re.compile(r"\$\{[^}]+\}|\{[^}/]+\}")
SECRET_QUERY_KEYS = re.compile(r"(?i)(token|key|secret|password|auth|session)")
VERBOSE_ERROR = re.compile(r"(?i)(traceback|stack trace|sql syntax|sqlstate|exception in)")


@dataclass(slots=True)
class CrawlConfig:
    max_urls: int = 100
    max_depth: int = 3
    max_duration_seconds: int = 120
    allowed_hosts: tuple[str, ...] = ()
    headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 1 <= self.max_urls <= 500:
            raise ConfigurationError("Crawl max_urls must be between 1 and 500")
        if not 0 <= self.max_depth <= 10:
            raise ConfigurationError("Crawl max_depth must be between 0 and 10")
        if not 1 <= self.max_duration_seconds <= 3600:
            raise ConfigurationError("Crawl max_duration_seconds must be between 1 and 3600")
        if any(name.lower() not in {"authorization", "cookie"} for name in self.headers):
            raise ConfigurationError("Crawl supports only Authorization and Cookie headers")


@dataclass(slots=True)
class CrawlResult:
    findings: list[Finding] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.field_names: set[str] = set()
        self.field_count = 0
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value or "" for name, value in attrs}
        if tag in {"a", "area"} and values.get("href"):
            self.links.append(values["href"])
        if tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        if tag == "form":
            self._form = {
                "action": values.get("action", ""),
                "method": values.get("method", "get").upper(),
                "fields": [],
            }
        if tag in {"input", "select", "textarea", "button"}:
            self.field_count += 1
            name = values.get("name", "")
            if name:
                self.field_names.add(name)
            if self._form is not None:
                self._form["fields"].append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def crawl_application(
    target_url: str,
    *,
    config: CrawlConfig | None = None,
    engine: HTTPRequestEngine | None = None,
) -> CrawlResult:
    config = config or CrawlConfig()
    engine = engine or HTTPRequestEngine()
    normalized_base, pinned = resolve_target_url(target_url, config.allowed_hosts)
    _require_loopback(normalized_base, pinned)
    base = urlsplit(normalized_base)
    origin = (base.scheme, base.hostname, base.port or (443 if base.scheme == "https" else 80))
    root = _normalize_url(normalized_base + "/")
    queue: deque[tuple[str, int, str]] = deque([(root, 0, "page")])
    queued = {root}
    visited: set[str] = set()
    pages: set[str] = set()
    successful_urls: set[str] = set()
    url_statuses: dict[str, int] = {}
    url_inventory: set[str] = {root}
    endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    findings: dict[tuple[str, str, str], Finding] = {}
    errors: list[dict[str, str]] = []
    forms: list[dict[str, Any]] = []
    parameter_names: set[tuple[str, str]] = set()
    query_parameter_names: dict[str, set[str]] = {}
    js_files: set[str] = set()
    spa_routes: set[str] = set()
    spec_candidates: set[str] = set()
    api_tests = 0
    requests_sent = 0
    request_failures = 0
    timed_out_requests = 0
    started = time.monotonic()
    truncated = False
    depth_limited_urls: set[str] = set()
    fields_examined = 0
    auth_endpoints = 0
    checks_executed: set[str] = set()
    rate_limit_metadata: dict[str, dict[str, str | None]] = {}

    def enqueue(candidate: str, depth: int, kind: str) -> None:
        nonlocal truncated
        resolved = urljoin(root if not visited else current_url, candidate)
        parsed = urlsplit(resolved)
        path_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        url = _normalize_url(path_url)
        if not _same_origin(url, origin):
            return
        if not _in_target_scope(url, base.path):
            return
        for name, _ in parse_qsl(parsed.query, keep_blank_values=True):
            if not SECRET_QUERY_KEYS.search(name):
                parameter_names.add((_safe_url(url), name))
                query_parameter_names.setdefault(url, set()).add(name)
        url_inventory.add(url)
        if depth > config.max_depth and kind not in {"discovery", "spec"}:
            depth_limited_urls.add(url)
            truncated = True
            return
        if url not in queued and len(queued) < config.max_urls:
            queue.append((url, depth, kind))
            queued.add(url)
        elif url not in queued:
            truncated = True

    sitemap_url = _normalize_url(urljoin(root, "sitemap.xml"))
    robots_url = _normalize_url(urljoin(root, "robots.txt"))
    openapi_candidates = (
        "openapi.json",
        "openapi.yaml",
        "swagger.json",
        "api-docs",
        "api-docs/openapi.json",
        "api-docs/swagger.json",
        "swagger/v1/swagger.json",
    )
    spec_candidates.update(_normalize_url(urljoin(root, item)) for item in openapi_candidates)
    for candidate in (robots_url, sitemap_url, *sorted(spec_candidates)):
        if len(queue) < config.max_urls:
            queue.append((candidate, 0, "discovery"))
            queued.add(candidate)
            url_inventory.add(candidate)

    current_url = root
    while (
        queue
        and requests_sent < config.max_urls
        and time.monotonic() - started < config.max_duration_seconds
    ):
        current_url, depth, kind = queue.popleft()
        if current_url in visited:
            continue
        visited.add(current_url)
        try:
            request_base, request_pins = resolve_target_url(
                current_url,
                config.allowed_hosts,
            )
            _require_loopback(request_base, request_pins)
            requests_sent += 1
            response = engine.request(
                "GET",
                request_base,
                headers=config.headers,
                follow_redirects=False,
                pinned_addresses=request_pins or pinned,
            )
            successful_urls.add(current_url)
            url_statuses[current_url] = response.status_code
        except HTTPRequestError as exc:
            request_failures += 1
            if isinstance(exc.__cause__, httpx.TimeoutException):
                timed_out_requests += 1
            errors.append({"url": _safe_url(current_url), "reason": str(exc)[:240]})
            continue
        except (ConfigurationError, ValueError) as exc:
            errors.append({"url": _safe_url(current_url), "reason": str(exc)[:240]})
            continue

        body_text = _response_text(response.body)
        content_type = response.headers.get("content-type", "").lower()
        is_html_response = "text/html" in content_type or _looks_like_html(body_text)
        checks_executed.update(
            {
                "sensitive response property names",
                "CORS response policy",
                "cookie security attributes",
                "verbose server-error signature",
                "rate-limit header observation",
            }
        )
        rate_limit_metadata[_safe_url(current_url)] = observe_rate_limit(response.headers)
        _add_passive_findings(
            findings,
            current_url,
            response,
            check_headers=kind == "page" and is_html_response,
        )
        if kind == "page" and is_html_response:
            checks_executed.add("browser security headers")
        if response.status_code >= 500 and body_text and VERBOSE_ERROR.search(body_text):
            finding = Finding(
                title="Verbose server error observed",
                endpoint=_safe_url(current_url),
                method="GET",
                cwe_id="CWE-209",
                impact="Internal implementation details may aid an attacker in identifying components or crafting further attacks.",
                description="The response appears to include exception or stack-trace details.",
                severity=FindingSeverity.MEDIUM,
                confidence="Medium",
                evidence={
                    "request": {"method": "GET", "url": _safe_url(current_url)},
                    "response": {"status_code": response.status_code, "content_type": content_type},
                },
                remediation="Return generic errors to clients and keep diagnostics in protected server logs.",
            )
            findings[(finding.title, finding.method, finding.endpoint)] = finding

        if kind == "page" and is_html_response:
            pages.add(current_url)
            parser = _PageParser()
            parser.feed(body_text[:MAX_PARSED_TEXT])
            fields_examined += parser.field_count
            for name in parser.field_names:
                parameter_names.add((_safe_url(current_url), name))
            for form in parser.forms:
                action = _normalize_url(urljoin(current_url, form["action"] or current_url))
                safe_form = {
                    "page": _safe_url(current_url),
                    "action": _safe_url(action),
                    "method": form["method"],
                    "field_names": sorted({name for name in form["fields"] if name}),
                    "field_count": len(form["fields"]),
                }
                forms.append(safe_form)
                for name in safe_form["field_names"]:
                    parameter_names.add((action, name))
                csrf_finding = inspect_form(safe_form)
                if csrf_finding:
                    findings[(csrf_finding.title, csrf_finding.method, csrf_finding.endpoint)] = csrf_finding
                checks_executed.add("passive CSRF token-field indicator")
            for link in parser.links:
                if link.startswith(("mailto:", "tel:", "javascript:", "data:")):
                    continue
                _enqueue_url(link, current_url, depth + 1, "page", enqueue)
            for script in parser.scripts:
                script_url = _normalize_url(urljoin(current_url, script))
                if _same_origin(script_url, origin):
                    js_files.add(script_url)
                    _enqueue_url(script, current_url, depth + 1, "javascript", enqueue)
            if depth < config.max_depth:
                for candidate in _find_api_paths(body_text):
                    _enqueue_url(candidate, current_url, depth + 1, "api", enqueue)
            for candidate in _find_spa_paths(body_text, include_url_literals=False):
                spa_url = _normalize_url(urljoin(normalized_base + "/", candidate))
                if _same_origin(spa_url, origin):
                    spa_routes.add(_safe_url(spa_url))
                    _enqueue_url(candidate, current_url, depth + 1, "page", enqueue)

        elif kind == "javascript" or "javascript" in content_type or current_url.endswith(".js"):
            for candidate in _find_api_paths(body_text):
                _enqueue_url(candidate, current_url, depth + 1, "api", enqueue)
            for candidate in _find_spa_paths(body_text):
                spa_url = _normalize_url(urljoin(normalized_base + "/", candidate))
                if _same_origin(spa_url, origin):
                    spa_routes.add(_safe_url(spa_url))
                    _enqueue_url(candidate, current_url, depth + 1, "page", enqueue)

        elif current_url.endswith("/robots.txt") or current_url.endswith("robots.txt"):
            for line in body_text.splitlines():
                directive, separator, value = line.partition(":")
                if separator and directive.strip().lower() in {"sitemap", "allow"}:
                    if directive.strip().lower() == "sitemap":
                        _enqueue_url(value.strip(), current_url, depth, "sitemap", enqueue)
                    elif value.strip().startswith("/") and "*" not in value:
                        _enqueue_url(value.strip(), current_url, depth + 1, "page", enqueue)

        elif (
            response.status_code < 400
            and (current_url.endswith("sitemap.xml") or "xml" in content_type)
            and (
                "xml" in content_type
                or body_text.lstrip().startswith(("<?xml", "<urlset", "<sitemapindex"))
            )
        ):
            try:
                document = ET.fromstring(body_text[:MAX_PARSED_TEXT])
                for element in document.iter():
                    if element.tag.rsplit("}", 1)[-1] == "loc" and element.text:
                        _enqueue_url(element.text.strip(), current_url, depth + 1, "page", enqueue)
            except ET.ParseError as exc:
                errors.append({"url": _safe_url(current_url), "reason": f"Sitemap parse failed: {exc}"[:240]})

        if kind == "api":
            api_tests += 1
            path = _path_template(urlsplit(current_url).path)
            for parameter in PARAMETER_TEMPLATE.findall(path):
                parameter_names.add((path, parameter.strip("{}")))
            if response.status_code in {401, 403} or "www-authenticate" in response.headers:
                auth_endpoints += 1
            query_names = sorted(query_parameter_names.get(_normalize_url(current_url), set()))
            key = ("GET", path)
            endpoints.setdefault(
                key,
                {
                    "method": "GET",
                    "path": path,
                    "operation_id": None,
                    "summary": "Discovered by bounded same-origin crawl",
                    "tags": ["Crawled"],
                    "query_parameters": [
                        {"name": name, "required": False, "type": "unknown"} for name in query_names
                    ],
                    "header_parameters": [],
                    "body_required": False,
                    "auth_required": response.status_code in {401, 403}
                    or "www-authenticate" in response.headers,
                    "source": "crawl",
                },
            )

        if (
            current_url in spec_candidates
            and response.status_code < 400
            and (
                "json" in content_type
                or "yaml" in content_type
                or body_text.lstrip().startswith("{")
                or re.match(r"(?im)^\s*openapi\s*:", body_text[:256])
            )
        ):
            try:
                spec_endpoints = parse_openapi(body_text.encode())
                for item in spec_endpoints:
                    key = (item["method"], item["path"])
                    endpoints.setdefault(
                        key,
                        {
                            **item,
                            "source": "crawl",
                        },
                    )
                    if item["method"] == "GET" and not PARAMETER_TEMPLATE.search(item["path"]):
                        _enqueue_url(item["path"], current_url, depth + 1, "api", enqueue)
            except OpenAPIImportError as exc:
                errors.append({"url": _safe_url(current_url), "reason": f"OpenAPI parse failed: {exc}"[:240]})

    elapsed_raw = time.monotonic() - started
    elapsed = round(elapsed_raw, 3)
    if queue:
        truncated = True
    time_limit_reached = bool(queue) and elapsed_raw >= config.max_duration_seconds
    ordered_endpoints = sorted(endpoints.values(), key=lambda item: (item["path"], item["method"]))
    skipped_checks = [
        "SQLi, XSS, path traversal, open redirect, and SSRF verification (active payloads disabled)",
        "BOLA/IDOR, broken function authorization, and mass assignment (requires controlled role/object comparisons)",
        "Login workflows, session expiry, and multi-account comparison (not configured)",
        "POST/PUT/PATCH/DELETE and form submission (state-changing)",
        "File upload and CSRF execution checks (require state-changing requests)",
        "CORS preflight and origin-reflection checks (no OPTIONS request or Origin header sent)",
        "Rate-limit enforcement verification (only passive rate-limit headers are recorded)",
    ]
    applicable_checks = {
        "sensitive response property names",
        "CORS response policy",
        "cookie security attributes",
        "verbose server-error signature",
        "rate-limit header observation",
    }
    if pages:
        applicable_checks.add("browser security headers")
    if forms:
        applicable_checks.add("passive CSRF token-field indicator")
    check_completion = round(
        100 * len(checks_executed & applicable_checks) / max(1, len(applicable_checks)),
        1,
    )
    summary = {
        "mode": "bounded-passive-crawl",
        "requests": requests_sent,
        "endpoints": len(endpoints),
        "pages_discovered": len(pages),
        "unique_urls": len(url_inventory),
        "discovered_urls": sorted(url_inventory)[:1000],
        "unvisited_urls": sorted(url_inventory - successful_urls)[:1000],
        "urls_truncated": len(url_inventory) > 1000,
        "url_statuses": [
            {"url": _safe_url(url), "status_code": status_code}
            for url, status_code in sorted(url_statuses.items())[:1000]
        ],
        "inaccessible_routes": [
            {"url": _safe_url(url), "status_code": status_code}
            for url, status_code in sorted(url_statuses.items())
            if status_code >= 400
        ][:500],
        "urls_visited": len(visited),
        "urls_successfully_requested": len(successful_urls),
        "request_failures": request_failures,
        "timed_out_requests": timed_out_requests,
        "retries": 0,
        "concurrency": 1,
        "api_endpoints_discovered": len(ordered_endpoints),
        "endpoint_inventory": [
            {
                "method": endpoint["method"],
                "path": endpoint["path"],
                "source": endpoint.get("source"),
                "auth_required": endpoint.get("auth_required", False),
                "query_parameters": endpoint.get("query_parameters", []),
            }
            for endpoint in ordered_endpoints[:1000]
        ],
        "endpoints_truncated": len(ordered_endpoints) > 1000,
        "api_gets_tested": api_tests,
        "parameters_discovered": len(parameter_names),
        "parameters": [
            {"location": location, "name": name}
            for location, name in sorted(parameter_names)[:1000]
        ],
        "parameters_truncated": len(parameter_names) > 1000,
        "forms_discovered": len(forms),
        "forms": forms[:500],
        "forms_truncated": len(forms) > 500,
        "form_fields_examined": fields_examined,
        "spa_routes_discovered": len(spa_routes),
        "spa_routes": sorted(spa_routes)[:500],
        "authenticated_endpoints_tested": api_tests if config.headers else 0,
        "unauthenticated_endpoints_tested": api_tests if not config.headers else 0,
        "auth_required_endpoints_observed": auth_endpoints,
        "auth_mode": "configured-header" if config.headers else "unauthenticated",
        "javascript_files": len(js_files),
        "openapi_candidates": len(spec_candidates),
        "checks_executed": sorted(checks_executed),
        "checks_skipped": skipped_checks,
        "crawl_errors": errors,
        "truncated": truncated,
        "depth_limited_urls": len(depth_limited_urls),
        "max_urls": config.max_urls,
        "max_depth": config.max_depth,
        "max_duration_seconds": config.max_duration_seconds,
        "time_limit_reached": time_limit_reached,
        "duration_seconds": elapsed,
        "coverage_percent": round(100 * len(successful_urls) / max(1, len(url_inventory)), 1),
        "assessment_checks_coverage_percent": check_completion,
        "scan_complete": not (truncated or errors or skipped_checks),
        "coverage_note": "URL coverage is successful requests divided by discovered URLs. Overall scan remains incomplete whenever checks are skipped or routes fail.",
        "rate_limit_observations": rate_limit_metadata,
    }
    return CrawlResult(list(findings.values()), ordered_endpoints, summary)


def _enqueue_url(candidate: str, current: str, depth: int, kind: str, enqueue) -> None:
    enqueue(urljoin(current, candidate), depth, kind)


def _same_origin(url: str, origin: tuple[str, str | None, int]) -> bool:
    parsed = urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme, parsed.hostname, port) == origin


def _in_target_scope(url: str, base_path: str) -> bool:
    path = urlsplit(url).path
    scope = base_path.rstrip("/")
    return not scope or scope == "/" or path == scope or path.startswith(scope + "/")


def _normalize_url(url: str) -> str:
    parsed = urlsplit(url)
    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _safe_url(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _looks_like_html(text: str) -> bool:
    return bool(re.search(r"(?is)<!doctype html|<html[\s>]|<a[\s>]", text[:4096]))


def _response_text(body: Any) -> str:
    if isinstance(body, str):
        return body[:MAX_PARSED_TEXT]
    if isinstance(body, (dict, list)):
        try:
            return json.dumps(body)[:MAX_PARSED_TEXT]
        except (TypeError, ValueError):
            return ""
    return ""


def _find_api_paths(text: str) -> set[str]:
    candidates = {match.group("path") for match in API_PATH.finditer(text[:MAX_PARSED_TEXT])}
    candidates.update(match.group("path") for match in GENERIC_PATH.finditer(text[:MAX_PARSED_TEXT]))
    return {
        path
        for path in candidates
        if len(path) <= 500
        and not path.startswith("//")
        and not any(marker in path for marker in ("${", "<", ">"))
    }


def _find_spa_paths(text: str, *, include_url_literals: bool = True) -> set[str]:
    candidates = {
        match.group("path")
        for match in SPA_ROUTE.finditer(text[:MAX_PARSED_TEXT])
    }
    if include_url_literals:
        candidates.update(
            match.group("path")
            for pattern in (SPA_PATH_LITERAL, SPA_HASH_ROUTE)
            for match in pattern.finditer(text[:MAX_PARSED_TEXT])
        )
    return {
        path.lstrip("/#")
        for path in candidates
        if len(path) <= 300
        and not path.startswith(("api/", "rest/", "graphql/", "assets/"))
        and not re.search(r"\.(?:js|css|json|png|jpe?g|svg|ico)$", path, re.IGNORECASE)
    }


def _require_loopback(
    url: str,
    addresses: tuple[str, ...],
) -> None:
    try:
        is_loopback = bool(addresses) and all(
            ipaddress.ip_address(address).is_loopback for address in addresses
        )
    except ValueError as exc:
        raise ConfigurationError("Crawl target did not resolve to valid IP addresses") from exc
    if not is_loopback:
        raise ConfigurationError(f"Local-only crawl refused non-loopback target: {_safe_url(url)}")


def _path_template(path: str) -> str:
    path = PARAMETER_TEMPLATE.sub("{id}", path)
    segments = path.split("/")
    return "/".join("{id}" if re.fullmatch(r"\d{2,}", segment) else segment for segment in segments)


def _add_passive_findings(
    findings: dict[tuple[str, str, str], Finding],
    url: str,
    response: HTTPResponse,
    *,
    check_headers: bool,
) -> None:
    for finding in inspect_response(url, response, check_headers=check_headers):
        if not check_headers and finding.title == "Missing browser security headers":
            continue
        finding.endpoint = _safe_url(url)
        key = (finding.title, finding.method, finding.endpoint)
        findings.setdefault(key, finding)
    if response.status_code == 429:
        finding = Finding(
            title="Rate-limit response observed",
            endpoint=_safe_url(url),
            method="GET",
            description="A single crawl request received HTTP 429; this is one observation, not a rate-limit evaluation.",
            severity=FindingSeverity.INFO,
            confidence="High",
            evidence={
                "request": {"method": "GET", "url": _safe_url(url)},
                "response": {"status_code": 429, "rate_limit_headers": observe_rate_limit(response.headers)},
            },
            remediation="Review the configured request rate and server rate-limit policy.",
        )
        findings.setdefault((finding.title, finding.method, finding.endpoint), finding)

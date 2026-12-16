from __future__ import annotations

import re
from typing import Any

from app.models.finding import Finding, FindingSeverity

_OBJECT_ID = re.compile(r"\{[^}]*(?:id|uuid|key)[^}]*\}", re.IGNORECASE)
_AUTH_ROUTE = re.compile(r"(?:^|/)(?:auth|login|logout|session|token|password|reset)(?:/|$)", re.IGNORECASE)
_ADMIN_ROUTE = re.compile(r"(?:^|/)(?:admin|administrator|management|internal)(?:/|$)", re.IGNORECASE)
_RISKY_OPERATION = re.compile(r"(?:^|/)(?:debug|test|internal|legacy|v\d+)(?:/|$)", re.IGNORECASE)
_URL_PARAMETER = re.compile(r"^(?:url|uri|callback|redirect|webhook|host|endpoint)$", re.IGNORECASE)
_PAGINATION_PARAMETER = re.compile(r"^(?:limit|pageSize|perPage|per_page|size)$", re.IGNORECASE)

_WRITES = {"POST", "PUT", "PATCH"}


def review_inventory(endpoints: list[Any]) -> list[Finding]:
    """Create review prompts from an API description; never sends network requests."""
    findings: list[Finding] = []
    for endpoint in endpoints:
        path = endpoint.path
        method = endpoint.method.upper()
        findings.extend(_review_endpoint(endpoint, path, method))
    return findings


def _review_endpoint(endpoint: Any, path: str, method: str) -> list[Finding]:
    review_items: list[tuple[str, str, str]] = []
    if _OBJECT_ID.search(path):
        review_items.append(
            (
                "API1: Object-level authorization review",
                "The route contains an object identifier. Confirm the API authorizes access to each referenced object for the current principal.",
                "Use two controlled test accounts and objects to manually verify ownership checks; do not infer a flaw from the route shape alone.",
            )
        )
    if _AUTH_ROUTE.search(path):
        review_items.append(
            (
                "API2: Authentication-flow review",
                "The route name suggests an authentication, session, token, or password workflow.",
                "Review token lifetime, rotation, invalidation, reset-token handling, and response behavior using the API's documented, authorized flow.",
            )
        )
    if method in _WRITES and endpoint.body_required:
        review_items.append(
            (
                "API3: Writable-property authorization review",
                "This operation accepts a request body. The imported inventory does not establish property-level authorization.",
                "Review writable fields against the caller's role and verify sensitive properties cannot be changed or returned without authorization.",
            )
        )
    parameter_names = {
        str(parameter.get("name", ""))
        for parameter in [*(endpoint.query_parameters or []), *(endpoint.header_parameters or [])]
    }
    if any(_PAGINATION_PARAMETER.fullmatch(name) for name in parameter_names):
        review_items.append(
            (
                "API4: Resource-consumption limits review",
                "A pagination-size parameter is present, but its maximum is not recorded in the endpoint inventory.",
                "Confirm server-side page-size caps, request budgets, and concurrency controls. This review sends no load.",
            )
        )
    if _ADMIN_ROUTE.search(path):
        review_items.append(
            (
                "API5: Function-level authorization review",
                "The route name suggests a privileged or administrative function.",
                "Verify the documented role policy and manually confirm only authorized roles can invoke this operation.",
            )
        )
    if _RISKY_OPERATION.search(path):
        review_items.append(
            (
                "API8/9: Configuration and inventory review",
                "The route name suggests a debug, test, internal, legacy, or versioned operation.",
                "Confirm this route is intended for the current deployment, documented, access-controlled, and not an obsolete API surface.",
            )
        )
    if any(_URL_PARAMETER.fullmatch(name) for name in parameter_names):
        review_items.append(
            (
                "API7: URL-input handling review",
                "A URL-like parameter is present in the API description.",
                "Review allowlists, destination validation, and safe URL handling. No URL payloads or internal destinations were requested.",
            )
        )
    if not endpoint.auth_required and not _AUTH_ROUTE.search(path):
        review_items.append(
            (
                "API2/5: Declared-public operation review",
                "The API description does not declare authentication for this operation.",
                "Confirm the operation is intentionally public and that its data and behavior are appropriate for anonymous callers.",
            )
        )

    return [
        Finding(
            title=title,
            endpoint=path,
            method=method,
            description=description,
            severity=FindingSeverity.INFO,
            confidence="Low",
            evidence={
                "request": {},
                "response": {
                    "source": endpoint.source,
                    "operation_id": endpoint.operation_id,
                    "analysis": "static OpenAPI inventory review; no target request made",
                },
            },
            remediation=remediation,
        )
        for title, description, remediation in review_items
    ]

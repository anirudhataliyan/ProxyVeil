from __future__ import annotations

from typing import Any


COMMON_ENDPOINTS: tuple[dict[str, Any], ...] = (
    {
        "method": "GET",
        "path": "/health",
        "operation_id": "getHealth",
        "summary": "Health check",
        "tags": ["System"],
        "auth_required": False,
    },
    {
        "method": "GET",
        "path": "/health/ready",
        "operation_id": "getReadiness",
        "summary": "Readiness check",
        "tags": ["System"],
        "auth_required": False,
    },
    {
        "method": "GET",
        "path": "/openapi.json",
        "operation_id": "getOpenApiDocument",
        "summary": "OpenAPI document",
        "tags": ["Documentation"],
        "auth_required": False,
    },
    {
        "method": "GET",
        "path": "/docs",
        "operation_id": "getApiDocs",
        "summary": "Interactive API documentation",
        "tags": ["Documentation"],
        "auth_required": False,
    },
    {
        "method": "POST",
        "path": "/api/v1/auth/login",
        "operation_id": "login",
        "summary": "Create an authentication session",
        "tags": ["Authentication"],
        "body_required": True,
        "auth_required": False,
    },
    {
        "method": "POST",
        "path": "/api/v1/auth/register",
        "operation_id": "register",
        "summary": "Register an account",
        "tags": ["Authentication"],
        "body_required": True,
        "auth_required": False,
    },
    {
        "method": "GET",
        "path": "/api/v1/users",
        "operation_id": "listUsers",
        "summary": "List users",
        "tags": ["Users"],
        "auth_required": True,
    },
    {
        "method": "GET",
        "path": "/api/v1/users/{userId}",
        "operation_id": "getUser",
        "summary": "Get a user by ID",
        "tags": ["Users"],
        "auth_required": True,
    },
    {
        "method": "POST",
        "path": "/api/v1/users",
        "operation_id": "createUser",
        "summary": "Create a user",
        "tags": ["Users"],
        "body_required": True,
        "auth_required": True,
    },
    {
        "method": "GET",
        "path": "/api/v1/profile",
        "operation_id": "getProfile",
        "summary": "Get the current user's profile",
        "tags": ["Profile"],
        "auth_required": True,
    },
)


def suggestion_endpoints() -> list[dict[str, Any]]:
    defaults: list[dict[str, Any]] = []
    for endpoint in COMMON_ENDPOINTS:
        defaults.append(
            {
                **endpoint,
                "query_parameters": [],
                "header_parameters": [],
                "body_required": endpoint.get("body_required", False),
                "source": "suggested",
            }
        )
    return defaults

from __future__ import annotations

from typing import Any

import yaml

from app.core.exceptions import ProxyVeilError

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}


class OpenAPIImportError(ProxyVeilError):
    """Raised when an uploaded OpenAPI document cannot be inventoried."""


def parse_openapi(document: bytes) -> list[dict[str, Any]]:
    try:
        spec = yaml.safe_load(document)
    except yaml.YAMLError as exc:
        raise OpenAPIImportError("The uploaded document is not valid JSON or YAML") from exc

    if not isinstance(spec, dict) or not str(spec.get("openapi", "")).startswith("3."):
        raise OpenAPIImportError("Only OpenAPI 3.x documents are supported")
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise OpenAPIImportError("The OpenAPI document does not contain a paths object")

    global_security = spec.get("security", [])
    endpoints: list[dict[str, Any]] = []
    for path, path_item in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(path_item, dict):
            continue
        path_parameters = path_item.get("parameters", [])
        for method, operation in path_item.items():
            method_lower = str(method).lower()
            if method_lower not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            parameters = [
                item for item in [*path_parameters, *operation.get("parameters", [])]
                if isinstance(item, dict)
            ]
            query_parameters = [
                _parameter_summary(item)
                for item in parameters
                if item.get("in") == "query"
            ]
            header_parameters = [
                _parameter_summary(item)
                for item in parameters
                if item.get("in") == "header"
            ]
            security = operation.get("security", global_security)
            endpoints.append(
                {
                    "method": method_lower.upper(),
                    "path": path,
                    "operation_id": operation.get("operationId"),
                    "summary": str(operation.get("summary", ""))[:500],
                    "tags": [str(tag) for tag in operation.get("tags", []) if isinstance(tag, str)],
                    "query_parameters": query_parameters,
                    "header_parameters": header_parameters,
                    "body_required": bool(operation.get("requestBody", {}).get("required", False))
                    if isinstance(operation.get("requestBody"), dict)
                    else False,
                    "auth_required": bool(security),
                }
            )
    return endpoints


def _parameter_summary(parameter: dict[str, Any]) -> dict[str, Any]:
    schema = parameter.get("schema")
    return {
        "name": str(parameter.get("name", "")),
        "required": bool(parameter.get("required", False)),
        "type": schema.get("type", "unknown") if isinstance(schema, dict) else "unknown",
    }

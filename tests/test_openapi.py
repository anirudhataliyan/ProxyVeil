import pytest

from app.discovery.openapi import OpenAPIImportError, parse_openapi


def test_parse_openapi_inventory_and_security():
    spec = b"""
openapi: 3.0.3
info:
  title: Example API
  version: 1.0.0
security:
  - bearerAuth: []
paths:
  /users/{id}:
    parameters:
      - name: id
        in: path
        required: true
        schema:
          type: string
    get:
      operationId: getUser
      summary: Read a user
      parameters:
        - name: verbose
          in: query
          schema:
            type: boolean
      responses:
        "200":
          description: OK
    patch:
      security: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
      responses:
        "204":
          description: Updated
"""

    endpoints = parse_openapi(spec)

    assert len(endpoints) == 2
    assert endpoints[0]["method"] == "GET"
    assert endpoints[0]["auth_required"] is True
    assert endpoints[0]["query_parameters"] == [
        {"name": "verbose", "required": False, "type": "boolean"}
    ]
    assert endpoints[1]["method"] == "PATCH"
    assert endpoints[1]["auth_required"] is False
    assert endpoints[1]["body_required"] is True


@pytest.mark.parametrize(
    "spec",
    [
        b"not: [valid",
        b'{"swagger":"2.0","paths":{}}',
        b'{"openapi":"3.0.3","paths":[]}',
    ],
)
def test_reject_invalid_or_unsupported_spec(spec):
    with pytest.raises(OpenAPIImportError):
        parse_openapi(spec)

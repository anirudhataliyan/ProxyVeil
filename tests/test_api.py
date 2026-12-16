import json
from pathlib import Path

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base
from app.database.session import get_db
from app.main import app


@pytest.fixture
def client():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(test_engine)
    test_sessions = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        with test_sessions() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    test_engine.dispose()


def test_dashboard_is_served(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "ProxyVeil" in response.text
    assert "/static/dashboard.css" in response.text


def test_target_scope_is_restricted_to_loopback(client):
    rejected = client.post(
        "/api/targets",
        json={"name": "External", "base_url": "https://example.com"},
    )
    accepted = client.post(
        "/api/targets",
        json={"name": "Local", "base_url": "http://127.0.0.1:3000"},
    )

    assert rejected.status_code == 422
    assert accepted.status_code == 201
    assert accepted.json()["base_url"] == "http://127.0.0.1:3000"


def test_target_api_accepts_configured_external_https_host(client, monkeypatch):
    from app.web import routes
    import socket

    record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
    monkeypatch.setattr("app.core.scope.socket.getaddrinfo", lambda *_args: [record])
    monkeypatch.setattr(
        routes,
        "get_settings",
        lambda: SimpleNamespace(allowed_target_hosts=("api.example.com",)),
    )

    response = client.post(
        "/api/targets",
        json={"name": "Authorized external API", "base_url": "https://api.example.com/v1"},
    )

    assert response.status_code == 201
    assert response.json()["base_url"] == "https://api.example.com/v1"


def test_openapi_upload_populates_searchable_inventory(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Local API", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]
    spec = b"""
openapi: 3.0.3
info:
  title: Local API
  version: 1.0.0
paths:
  /health:
    get:
      operationId: readHealth
      responses:
        "200":
          description: OK
"""

    imported = client.post(
        f"/api/targets/{target_id}/import",
        files={"spec": ("api.yaml", spec, "application/yaml")},
    )
    inventory = client.get(
        "/api/endpoints",
        params={"target_id": target_id, "search": "health"},
    )

    assert imported.status_code == 200
    assert imported.json() == {"imported": 1}
    imported_health = next(item for item in inventory.json() if item["path"] == "/health")
    assert imported_health["source"] == "openapi"
    assert len(inventory.json()) == 2


def test_new_targets_include_common_unverified_suggestions(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Local API", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]
    inventory = client.get("/api/endpoints", params={"target_id": target_id})
    catalog = client.get("/api/endpoint-suggestions")

    assert target_response.json()["endpoint_count"] == len(catalog.json())
    assert len(inventory.json()) == len(catalog.json())
    assert {item["source"] for item in inventory.json()} == {"suggested"}
    assert any(item["path"] == "/api/v1/users/{userId}" for item in inventory.json())


def test_user_can_add_custom_endpoints_and_duplicate_is_rejected(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Local API", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]
    endpoint = {
        "method": "GET",
        "path": "/api/v2/invoices/{invoiceId}",
        "summary": "Get an invoice",
        "auth_required": True,
    }

    added = client.post(f"/api/targets/{target_id}/endpoints", json=endpoint)
    duplicate = client.post(f"/api/targets/{target_id}/endpoints", json=endpoint)
    invalid = client.post(
        f"/api/targets/{target_id}/endpoints",
        json={**endpoint, "path": "https://example.test/"},
    )

    assert added.status_code == 201
    assert added.json()["source"] == "custom"
    assert added.json()["auth_required"] is True
    assert duplicate.status_code == 409
    assert invalid.status_code == 422


def test_common_endpoint_catalog_can_be_restored_without_duplicates(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Local API", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]

    restored = client.post(f"/api/targets/{target_id}/endpoint-suggestions")
    inventory = client.get("/api/endpoints", params={"target_id": target_id})

    assert restored.status_code == 201
    assert restored.json() == {"added": 0}
    assert len(inventory.json()) == target_response.json()["endpoint_count"]


def test_static_inventory_review_generates_findings_without_target_requests(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Unreachable local API", "base_url": "http://127.0.0.1:9"},
    )
    target_id = target_response.json()["id"]
    spec = b"""
openapi: 3.0.3
info:
  title: Review fixture
  version: 1.0.0
paths:
  /api/v1/users/{userId}:
    get:
      operationId: readUser
      security:
        - bearerAuth: []
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
      responses:
        "200":
          description: OK
  /api/v1/admin/users:
    post:
      operationId: createAdminUser
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
      responses:
        "201":
          description: Created
"""
    imported = client.post(
        f"/api/targets/{target_id}/import",
        files={"spec": ("review.yaml", spec, "application/yaml")},
    )
    reviewed = client.post(f"/api/targets/{target_id}/review-inventory")

    assert imported.status_code == 200
    assert reviewed.status_code == 201
    result = reviewed.json()
    assert result["scan"]["summary"]["requests"] == 0
    assert result["scan"]["summary"]["mode"] == "openapi-static-review"
    titles = {item["title"] for item in result["findings"]}
    assert "API1: Object-level authorization review" in titles
    assert "API4: Resource-consumption limits review" in titles
    assert "API3: Writable-property authorization review" in titles
    assert "API5: Function-level authorization review" in titles
    assert all(item["confidence"] == "Low" for item in result["findings"])
    assert all(item["evidence"]["request"] == {} for item in result["findings"])
    assert client.get(result["reports"]["json"]).status_code == 200


def test_static_inventory_review_rejects_suggestion_only_inventory(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Local API", "base_url": "http://127.0.0.1:3000"},
    )
    reviewed = client.post(
        f"/api/targets/{target_response.json()['id']}/review-inventory"
    )

    assert reviewed.status_code == 422
    assert "Import an OpenAPI" in reviewed.json()["detail"]


def test_crawl_route_persists_inventory_coverage_and_reports(client, monkeypatch):
    from app.discovery import crawler
    from app.discovery.crawler import CrawlResult
    from app.models.finding import Finding, FindingSeverity

    def fake_crawl(_target_url, *, config):
        assert config.max_urls == 100
        return CrawlResult(
            findings=[
                Finding(
                    title="Potential sensitive response property",
                    endpoint="http://127.0.0.1:3000/api/health",
                    method="GET",
                    parameter="profile.secret",
                    cwe_id="CWE-200",
                    impact="Potential disclosure requiring verification.",
                    severity=FindingSeverity.LOW,
                )
            ],
            endpoints=[
                {
                    "method": "GET",
                    "path": "/api/health",
                    "operation_id": None,
                    "summary": "Discovered health route",
                    "tags": ["Crawled"],
                    "query_parameters": [],
                    "header_parameters": [],
                    "body_required": False,
                    "auth_required": False,
                    "source": "crawl",
                }
            ],
            summary={
                "mode": "bounded-passive-crawl",
                "requests": 3,
                "endpoints": 1,
                "pages_discovered": 1,
                "unique_urls": 3,
                "urls_visited": 3,
                "urls_successfully_requested": 3,
                "request_failures": 0,
                "api_endpoints_discovered": 1,
                "api_gets_tested": 1,
                "parameters_discovered": 0,
                "forms_discovered": 0,
                "form_fields_examined": 0,
                "spa_routes_discovered": 0,
                "authenticated_endpoints_tested": 0,
                "unauthenticated_endpoints_tested": 0,
                "auth_required_endpoints_observed": 0,
                "auth_mode": "unauthenticated",
                "javascript_files": 0,
                "openapi_candidates": 0,
                "checks_executed": [],
                "checks_skipped": [],
                "crawl_errors": [],
                "truncated": False,
                "depth_limited_urls": 0,
                "max_urls": 100,
                "max_depth": 3,
                "duration_seconds": 0.1,
                "coverage_percent": 100.0,
                "assessment_checks_coverage_percent": 0.0,
                "scan_complete": False,
                "coverage_note": "Test fixture.",
                "rate_limit_observations": 0,
            },
        )

    monkeypatch.setattr(crawler, "crawl_application", fake_crawl)
    target_response = client.post(
        "/api/targets",
        json={"name": "Crawl target", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]

    result = client.post(f"/api/targets/{target_id}/crawl")

    assert result.status_code == 201, result.text
    body = result.json()
    assert body["scan"]["summary"]["mode"] == "bounded-passive-crawl"
    assert body["scan"]["status"] == "incomplete"
    assert body["scan"]["summary"]["coverage_percent"] == 100.0
    assert body["findings"][0]["cwe_id"] == "CWE-200"
    assert body["findings"][0]["parameter"] == "profile.secret"
    persisted = client.get("/api/findings").json()
    assert persisted[0]["impact"] == "Potential disclosure requiring verification."
    inventory = client.get("/api/endpoints", params={"target_id": target_id}).json()
    crawled = next(item for item in inventory if item["path"] == "/api/health")
    assert crawled["source"] == "crawl"
    assert client.get(body["reports"]["json"]).status_code == 200
    html_report = client.get(body["reports"]["html"])
    assert "Crawl coverage" in html_report.text
    assert "URLs successful / discovered" in html_report.text
    assert "Assessment complete" in html_report.text


def test_har_analysis_is_offline_and_persists_redacted_report(client):
    target_response = client.post(
        "/api/targets",
        json={"name": "Captured API", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]
    archive = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "startedDateTime": "2026-12-16T10:00:00.000Z",
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/api/users/42?token=query-secret",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer header-secret"}
                        ],
                        "queryString": [{"name": "token", "value": "query-secret"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "mimeType": "application/json",
                            "text": '{"email":"person@example.test","access_token":"body-secret"}',
                        },
                    },
                }
            ],
        }
    }

    analyzed = client.post(
        f"/api/targets/{target_id}/analyze-har",
        files={"capture": ("capture.har", json.dumps(archive), "application/json")},
    )

    assert analyzed.status_code == 201
    result = analyzed.json()
    assert result["scan"]["summary"]["requests"] == 0
    assert result["scan"]["summary"]["observed_requests"] == 1
    assert result["scan"]["summary"]["mode"] == "offline-har-analysis"
    assert "Sensitive response property observed" in {
        finding["title"] for finding in result["findings"]
    }
    inventory = client.get("/api/endpoints", params={"target_id": target_id}).json()
    assert any(item["path"] == "/api/users/{id}" and item["source"] == "traffic" for item in inventory)
    report_response = client.get(result["reports"]["json"])
    assert report_response.status_code == 200
    for secret in ("query-secret", "header-secret", "body-secret", "person@example.test"):
        assert secret not in report_response.text


@pytest.mark.parametrize(
    ("filename", "expected_operations"),
    [
        ("authentiq.json", 14),
        ("qakka.json", 10),
        ("nasa-apod.json", 1),
    ],
)
def test_apisguru_fixtures_import_through_api(client, filename, expected_operations):
    fixture_path = Path(__file__).parent / "fixtures" / "apisguru" / filename
    target_response = client.post(
        "/api/targets",
        json={"name": f"Fixture {filename}", "base_url": "http://127.0.0.1:3000"},
    )
    target_id = target_response.json()["id"]

    with fixture_path.open("rb") as document:
        imported = client.post(
            f"/api/targets/{target_id}/import",
            files={"spec": (filename, document, "application/json")},
        )
    inventory = client.get("/api/endpoints", params={"target_id": target_id})
    endpoints = inventory.json()

    assert imported.status_code == 200
    assert imported.json() == {"imported": expected_operations}
    assert len(endpoints) == expected_operations + 10
    assert sum(endpoint["source"] == "openapi" for endpoint in endpoints) == expected_operations
    assert not any(endpoint["source"] == "traffic" for endpoint in endpoints)

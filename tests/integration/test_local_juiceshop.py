import json
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app

pytestmark = pytest.mark.skipif(
    os.getenv("PROXYVEIL_JUICESHOP_INTEGRATION") != "1",
    reason="set PROXYVEIL_JUICESHOP_INTEGRATION=1 to run against local Juice Shop",
)


def test_local_juiceshop_bounded_crawl_writes_coverage_report():
    with TestClient(app) as client:
        response = client.post(
            "/api/targets",
            json={"name": "Local OWASP Juice Shop", "base_url": "http://127.0.0.1:3000"},
        )
        assert response.status_code == 201, response.text
        target = response.json()

        result = client.post(f"/api/targets/{target['id']}/inspect")

        assert result.status_code == 201, result.text
        body = result.json()
        assert body["scan"]["summary"]["requests"] == 1
        assert body["scan"]["summary"]["mode"] == "passive-read-only"
        assert body["scan"]["summary"]["http_status"] == 200

        json_response = client.get(body["reports"]["json"])
        html_response = client.get(body["reports"]["html"])
        assert json_response.status_code == 200
        assert html_response.status_code == 200
        report = json_response.json()
        assert report["target"]["name"] == "Local OWASP Juice Shop"
        assert report["summary"]["requests"] == 1
        assert "must-not-be-saved" not in json.dumps(report)
        assert "assessment report" in html_response.text.lower()

        crawl_response = client.post(
            f"/api/targets/{target['id']}/crawl",
            params={"max_urls": 50, "max_depth": 3},
        )
        assert crawl_response.status_code == 201, crawl_response.text
        crawl = crawl_response.json()
        coverage = crawl["scan"]["summary"]
        assert crawl["scan"]["status"] == "incomplete"
        assert coverage["mode"] == "bounded-passive-crawl"
        assert coverage["requests"] <= 50
        assert coverage["pages_discovered"] >= 1
        assert coverage["javascript_files"] >= 1
        assert coverage["spa_routes_discovered"] >= 1
        assert coverage["api_endpoints_discovered"] >= 1
        assert coverage["parameters_discovered"] >= 1
        assert coverage["urls_successfully_requested"] <= coverage["requests"]
        assert coverage["request_failures"] <= len(coverage["crawl_errors"])
        assert 0 <= coverage["coverage_percent"] <= 100
        assert 0 <= coverage["assessment_checks_coverage_percent"] <= 100
        assert coverage["scan_complete"] is False
        assert coverage["auth_mode"] == "unauthenticated"
        assert coverage["checks_executed"]
        assert "POST/PUT/PATCH/DELETE" in " ".join(coverage["checks_skipped"])
        crawl_report = client.get(crawl["reports"]["json"])
        assert crawl_report.status_code == 200
        assert crawl_report.json()["summary"]["coverage_percent"] == coverage["coverage_percent"]

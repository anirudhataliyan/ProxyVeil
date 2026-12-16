import json
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app

pytestmark = pytest.mark.skipif(
    os.getenv("PROXYVEIL_JUICESHOP_INTEGRATION") != "1",
    reason="set PROXYVEIL_JUICESHOP_INTEGRATION=1 to run against local Juice Shop",
)


def test_local_juiceshop_read_only_inspection_writes_reports():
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

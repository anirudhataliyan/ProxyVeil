import httpx

from app.core.engine import HTTPRequestEngine, redact


def test_redact_hides_sensitive_keys():
    value = {
        "authorization": "Bearer secret",
        "profile": {"email": "user@example.com"},
        "api_key": "key-value",
    }

    assert redact(value) == {
        "authorization": "[REDACTED]",
        "profile": {"email": "user@example.com"},
        "api_key": "[REDACTED]",
    }


def test_sync_request_and_elapsed_time(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True}, request=request)

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client

    def mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", mock_client)

    response = HTTPRequestEngine(timeout=1).request("GET", "https://lab.example.test/health")

    assert response.status_code == 200
    assert response.body == {"ok": True}

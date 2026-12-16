import httpx
import pytest

from app.core.engine import HTTPRequestEngine, redact
from app.core.exceptions import HTTPRequestError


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


def test_sync_request_rejects_responses_over_configured_limit(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 64, request=request)

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client

    def mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", mock_client)

    with pytest.raises(HTTPRequestError, match="configured size limit"):
        HTTPRequestEngine(timeout=1, max_response_bytes=16).request(
            "GET",
            "https://lab.example.test/large",
        )


def test_cookie_values_are_redacted_but_security_flags_are_available(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "session=do-not-store; Path=/; HttpOnly"},
            content=b"ok",
            request=request,
        )

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client

    def mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", mock_client)
    response = HTTPRequestEngine(timeout=1).request("GET", "https://lab.example.test/")

    assert response.headers["set-cookie"] == "[REDACTED]"
    assert response.cookie_flags == [
        {"secure": False, "http_only": True, "same_site": None}
    ]
    assert "do-not-store" not in str(response)

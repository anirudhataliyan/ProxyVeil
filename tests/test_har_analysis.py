import json

import pytest

from app.modules.har_analysis import HARAnalysisError, analyze_har


def _entry(
    method,
    url,
    status,
    *,
    request_headers=None,
    response_headers=None,
    request_body=None,
    response_body=None,
    date="2026-12-16T10:00:00.000Z",
):
    request = {
        "method": method,
        "url": url,
        "headers": [{"name": key, "value": value} for key, value in (request_headers or {}).items()],
        "queryString": [],
    }
    if request_body is not None:
        request["postData"] = {"mimeType": "application/json", "text": json.dumps(request_body)}
    response = {
        "status": status,
        "headers": [{"name": key, "value": value} for key, value in (response_headers or {}).items()],
        "content": {
            "mimeType": "application/json",
            "text": json.dumps(response_body) if response_body is not None else "",
        },
    }
    return {"startedDateTime": date, "request": request, "response": response}


def _har(*entries):
    return json.dumps({"log": {"version": "1.2", "entries": list(entries)}}).encode()


def test_analyzes_matching_har_offline_and_never_persists_values():
    archive = _har(
        _entry(
            "GET",
            "http://127.0.0.1:3000/api/users/42?token=query-secret",
            200,
            request_headers={"Authorization": "Bearer request-secret"},
            response_body={
                "email": "private@example.test",
                "profile": {"password": "do-not-store"},
                "role": "admin",
                "access_token": "response-secret",
            },
        ),
        _entry(
            "POST",
            "http://127.0.0.1:3000/api/users",
            200,
            request_body={
                "email": "private@example.test",
                "password": "request-secret",
                "role": "admin",
                "isAdmin": True,
            },
        ),
        _entry(
            "GET",
            "http://example.test/api/ignored",
            200,
            response_body={"password": "foreign-secret"},
        ),
    )

    endpoints, findings, summary = analyze_har(
        archive,
        target_url="http://127.0.0.1:3000",
    )

    serialized = json.dumps([finding.model_dump(mode="json") for finding in findings])
    assert summary["requests"] == 0
    assert summary["observed_requests"] == 2
    assert summary["endpoints"] == 2
    assert {endpoint["source"] for endpoint in endpoints} == {"traffic"}
    assert any(endpoint["path"] == "/api/users/{id}" for endpoint in endpoints)
    assert "Sensitive response property observed" in {finding.title for finding in findings}
    assert "Privileged properties exposed in response" in {finding.title for finding in findings}
    assert "Privileged properties submitted in a successful request" in {
        finding.title for finding in findings
    }
    for secret in (
        "request-secret",
        "response-secret",
        "query-secret",
        "do-not-store",
        "private@example.test",
        "foreign-secret",
    ):
        assert secret not in serialized
    assert "token=" not in serialized


def test_observed_rate_limit_and_verbose_errors_are_evidence_not_active_tests():
    archive = _har(
        _entry(
            "GET",
            "http://127.0.0.1:3000/api/items",
            429,
            response_headers={"Retry-After": "30", "X-RateLimit-Limit": "60"},
        ),
        _entry(
            "GET",
            "http://127.0.0.1:3000/api/report",
            500,
            response_body={"error": "Internal exception in module traceback"},
        ),
    )

    _, findings, summary = analyze_har(archive, target_url="http://127.0.0.1:3000")

    assert summary["requests"] == 0
    assert summary["observed_requests"] == 2
    assert summary["rate_limit_observations"] == 1
    assert "Rate-limit response observed" in {finding.title for finding in findings}
    assert "Verbose server error observed" in {finding.title for finding in findings}


def test_har_route_values_are_normalized_and_oversized_archives_are_rejected():
    archive = _har(
        _entry(
            "GET",
            "http://127.0.0.1:3000/api/users/private@example.test",
            200,
        )
    )
    endpoints, _, _ = analyze_har(archive, target_url="http://127.0.0.1:3000")

    assert endpoints[0]["path"] == "/api/users/{id}"
    oversized = json.dumps(
        {"log": {"entries": [{}] * 5001}}
    ).encode()
    with pytest.raises(HARAnalysisError, match="too many entries"):
        analyze_har(oversized, target_url="http://127.0.0.1:3000")


@pytest.mark.parametrize(
    "document",
    [
        b"no json",
        b'{"log":{"entries":[]}}',
        b'{"log":{"entries":[{"request":{"url":"http://example.test/","method":"GET"},"response":{"status":200}}]}}',
    ],
)
def test_rejects_malformed_or_nonmatching_har(document):
    with pytest.raises(HARAnalysisError):
        analyze_har(document, target_url="http://127.0.0.1:3000")

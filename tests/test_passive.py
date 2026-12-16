from app.core.engine import HTTPResponse
from app.modules.passive import inspect_form, inspect_response, observe_rate_limit
from app.plugins.registry import PluginRegistry
from app.modules.passive import PassiveInspectionPlugin


def test_passive_checks_report_missing_headers_without_saving_body():
    response = HTTPResponse(
        status_code=200,
        headers={"content-type": "application/json"},
        body={"access_token": "must-not-be-saved"},
        elapsed_seconds=0.1,
    )

    findings = inspect_response("http://127.0.0.1:3000/", response)

    assert any(item.title == "Missing browser security headers" for item in findings)
    sensitive = next(item for item in findings if "sensitive field" in item.title.lower())
    assert sensitive.evidence.response["field_paths"] == ["access_token"]
    assert "must-not-be-saved" not in str(sensitive.model_dump())


def test_rate_limit_headers_are_observations_only():
    assert observe_rate_limit(
        {"X-RateLimit-Limit": "60", "Retry-After": "30"}
    ) == {
        "limit": "60",
        "remaining": None,
        "reset": None,
        "retry_after": "30",
    }


def test_passive_checks_report_cors_and_cookie_flags_without_cookie_values():
    response = HTTPResponse(
        status_code=200,
        headers={
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
            "set-cookie": "[REDACTED]",
        },
        body={"ok": True},
        elapsed_seconds=0.1,
        cookie_flags=[
            {"secure": False, "http_only": False, "same_site": None}
        ],
    )

    findings = inspect_response("http://127.0.0.1:3000/api/me", response, check_headers=False)
    cors = next(item for item in findings if "CORS" in item.title)
    cookie = next(item for item in findings if "Cookie" in item.title)

    assert cors.cwe_id == "CWE-942"
    assert cookie.cwe_id == "CWE-614"
    assert "cookie" not in str(cookie.evidence).lower() or "cookie_flags" in str(cookie.evidence)
    assert "[REDACTED]" not in str(cookie.evidence)


def test_csrf_check_is_only_a_low_confidence_form_indicator():
    finding = inspect_form(
        {
            "page": "/settings",
            "action": "/settings/email",
            "method": "POST",
            "field_names": ["email"],
        }
    )

    assert finding is not None
    assert finding.status.value == "Needs Validation"
    assert finding.cwe_id == "CWE-352"
    assert inspect_form(
        {
            "action": "/settings/email",
            "method": "POST",
            "field_names": ["email", "csrf_token"],
        }
    ) is None


def test_plugins_are_explicit_and_duplicate_names_fail():
    registry = PluginRegistry()
    plugin = PassiveInspectionPlugin()
    registry.register(plugin)

    assert registry.names == (plugin.name,)
    try:
        registry.register(plugin)
    except ValueError as exc:
        assert "already registered" in str(exc)
    else:
        raise AssertionError("duplicate plugin registration should fail")

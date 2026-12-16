import socket

import pytest

from app.core.config import get_settings
from app.core.exceptions import ConfigurationError
from app.core.scope import resolve_target_url, validate_loopback_url, validate_target_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://127.0.0.1:3000/", "http://127.0.0.1:3000"),
        ("http://[::1]:8000/api/", "http://[::1]:8000/api"),
        ("http://localhost:3000", "http://localhost:3000"),
    ],
)
def test_accept_loopback_urls(url, expected):
    assert validate_loopback_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://192.168.1.10",
        "file:///etc/passwd",
        "http://user:pass@127.0.0.1",
        "http://127.0.0.1/?redirect=example.com",
    ],
)
def test_reject_non_loopback_or_ambiguous_urls(url):
    with pytest.raises(ConfigurationError):
        validate_loopback_url(url)


def _mock_dns(monkeypatch, *addresses):
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))
        for address in addresses
    ]
    monkeypatch.setattr("app.core.scope.socket.getaddrinfo", lambda *_args: records)


def test_allowlisted_external_https_hostname_is_accepted(monkeypatch):
    _mock_dns(monkeypatch, "93.184.216.34")

    normalized = validate_target_url(
        "https://api.example.com/v1/",
        allowed_hosts=("api.example.com",),
    )

    assert normalized == "https://api.example.com/v1"


def test_external_url_validation_returns_the_checked_addresses(monkeypatch):
    _mock_dns(monkeypatch, "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")

    normalized, addresses = resolve_target_url(
        "https://api.example.com",
        allowed_hosts=("api.example.com",),
    )

    assert normalized == "https://api.example.com"
    assert set(addresses) == {"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}


def test_allowed_hosts_are_loaded_from_environment(monkeypatch):
    monkeypatch.setenv(
        "PROXYVEIL_ALLOWED_TARGET_HOSTS",
        " api.example.com, STAGING.example.com ,",
    )
    get_settings.cache_clear()
    try:
        settings = get_settings()
    finally:
        get_settings.cache_clear()

    assert settings.allowed_target_hosts == ("api.example.com", "staging.example.com")


def test_external_host_requires_exact_allowlist_and_https(monkeypatch):
    _mock_dns(monkeypatch, "93.184.216.34")

    with pytest.raises(ConfigurationError, match="exact host"):
        validate_target_url("https://sub.api.example.com", allowed_hosts=("api.example.com",))
    with pytest.raises(ConfigurationError, match="HTTPS"):
        validate_target_url("http://api.example.com", allowed_hosts=("api.example.com",))


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::1"],
)
def test_allowlisted_external_hostname_rejects_non_public_dns(monkeypatch, address):
    _mock_dns(monkeypatch, "93.184.216.34", address)

    with pytest.raises(ConfigurationError, match="public IP"):
        validate_target_url(
            "https://api.example.com",
            allowed_hosts=("api.example.com",),
        )

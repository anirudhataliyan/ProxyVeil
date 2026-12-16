from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
import httpx

from app.core.exceptions import ConfigurationError
from app.core.exceptions import HTTPRequestError
from app.discovery.crawler import CrawlConfig, crawl_application


class _LabHandler(BaseHTTPRequestHandler):
    requests: list[str] = []
    authorization_headers: list[str] = []

    def do_GET(self):
        type(self).requests.append(self.path)
        type(self).authorization_headers.append(self.headers.get("Authorization", ""))
        if self.path == "/":
            body = b"""<!doctype html><html><body>
                <a href="/catalog?search=private-value&token=secret">Catalog</a>
                <a href="https://outside.invalid/not-in-scope">External</a>
                <form action="/submit" method="post"><input name="email"></form>
                <script src="/static/main.js"></script>
            </body></html>"""
            content_type = "text/html"
        elif self.path == "/static/main.js":
            body = b"""fetch('/rest/products/search?q=term');
                fetch('/rest/products');
                const routes = [{path: 'login'}, {path: 'basket'}];"""
            content_type = "application/javascript"
        elif self.path in {"/catalog", "/help", "/from-sitemap"}:
            body = b"<!doctype html><html><body><a href='/help'>Help</a></body></html>"
            content_type = "text/html"
        elif self.path == "/robots.txt":
            body = b"User-agent: *\nAllow: /help\nSitemap: /sitemap.xml\n"
            content_type = "text/plain"
        elif self.path == "/sitemap.xml":
            body = b"<urlset><url><loc>/from-sitemap</loc></url></urlset>"
            content_type = "application/xml"
        elif self.path == "/openapi.json":
            body = b"""{
              "openapi":"3.0.0",
              "info":{"title":"fixture","version":"1"},
              "paths":{
                "/api/health":{"get":{"responses":{"200":{"description":"ok"}}}},
                "/api/write":{"post":{"responses":{"200":{"description":"ok"}}}},
                "/api/users/{id}":{"get":{"responses":{"200":{"description":"ok"}}}}
              }
            }"""
            content_type = "application/json"
        else:
            body = b'{"ok":true}'
            content_type = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


@pytest.fixture
def local_lab():
    _LabHandler.requests = []
    _LabHandler.authorization_headers = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_crawl_discovers_pages_scripts_api_and_specs_without_mutations(local_lab):
    result = crawl_application(local_lab, config=CrawlConfig(max_urls=30, max_depth=3))

    paths = {endpoint["path"]: endpoint["method"] for endpoint in result.endpoints}
    assert result.summary["pages_discovered"] >= 2
    assert result.summary["javascript_files"] == 1
    assert result.summary["forms_discovered"] == 1
    assert result.summary["parameters_discovered"] >= 2
    assert result.summary["api_gets_tested"] >= 3
    assert result.summary["spa_routes_discovered"] >= 2
    assert result.summary["form_fields_examined"] == 1
    assert paths["/api/write"] == "POST"
    assert paths["/api/users/{id}"] == "GET"
    search_endpoint = next(
        endpoint for endpoint in result.endpoints if endpoint["path"] == "/rest/products/search"
    )
    assert {item["name"] for item in search_endpoint["query_parameters"]} == {"q"}
    assert "private-value" not in str(result.summary["parameters"])
    assert "secret" not in str(result.summary["parameters"])
    assert result.summary["forms"][0]["field_names"] == ["email"]
    assert all(not path.startswith("/submit") for path in _LabHandler.requests)
    assert all("private-value" not in path and "secret" not in path for path in _LabHandler.requests)
    assert all(not path.startswith("https://outside.invalid") for path in _LabHandler.requests)
    assert result.summary["requests"] <= result.summary["max_urls"]
    assert result.summary["coverage_percent"] <= 100
    assert result.summary["scan_complete"] is False
    assert result.summary["checks_skipped"]


def test_crawl_honors_request_and_depth_limits(local_lab):
    result = crawl_application(local_lab, config=CrawlConfig(max_urls=2, max_depth=0))

    assert result.summary["requests"] == 2
    assert result.summary["urls_visited"] == 2
    assert result.summary["depth_limited_urls"] > 0
    assert result.summary["truncated"] is True
    assert result.summary["checks_skipped"]


def test_crawl_supports_configured_auth_header_without_persisting_value(local_lab):
    secret = "Bearer local-test-secret"
    result = crawl_application(
        local_lab,
        config=CrawlConfig(max_urls=30, max_depth=3, headers={"Authorization": secret}),
    )

    assert secret in _LabHandler.authorization_headers
    assert result.summary["auth_mode"] == "configured-header"
    assert result.summary["authenticated_endpoints_tested"] > 0
    assert secret not in str(result.summary)
    assert secret not in str(result.findings)


def test_crawler_rejects_non_loopback_target(monkeypatch):
    import socket

    record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
    monkeypatch.setattr("app.core.scope.socket.getaddrinfo", lambda *_args: [record])

    with pytest.raises(ConfigurationError, match="Local-only crawl refused"):
        crawl_application(
            "https://lab.example.test",
            config=CrawlConfig(allowed_hosts=("lab.example.test",)),
        )


def test_crawler_reports_request_timeouts_as_incomplete(local_lab):
    class TimeoutEngine:
        def request(self, *_args, **_kwargs):
            try:
                raise httpx.ReadTimeout("test timeout")
            except httpx.ReadTimeout as exc:
                raise HTTPRequestError("HTTP request timed out") from exc

    result = crawl_application(
        local_lab,
        config=CrawlConfig(max_urls=1, max_depth=0),
        engine=TimeoutEngine(),
    )

    assert result.summary["requests"] == 1
    assert result.summary["request_failures"] == 1
    assert result.summary["timed_out_requests"] == 1
    assert result.summary["coverage_percent"] == 0
    assert result.summary["scan_complete"] is False

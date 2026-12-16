from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import anyio
import pytest

from app.core.engine import HTTPRequestEngine


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.headers.get("Host", "missing-host").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        pass


@pytest.fixture
def local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_sync_engine_connects_to_pinned_ip_but_preserves_hostname(local_server):
    response = HTTPRequestEngine(timeout=2).request(
        "GET",
        f"http://api.example.test:{local_server}/health",
        pinned_addresses=("127.0.0.1",),
    )

    assert response.status_code == 200
    assert response.body == f"api.example.test:{local_server}"


def test_async_engine_connects_to_pinned_ip_but_preserves_hostname(local_server):
    async def request():
        return await HTTPRequestEngine(timeout=2).request_async(
            "GET",
            f"http://api.example.test:{local_server}/health",
            pinned_addresses=("127.0.0.1",),
        )

    response = anyio.run(request)

    assert response.status_code == 200
    assert response.body == f"api.example.test:{local_server}"

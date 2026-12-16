from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "ProxyVeil"
    environment: str = "development"
    request_timeout: float = 10.0
    max_request_body_bytes: int = 1_048_576
    max_response_body_bytes: int = 2_097_152
    database_url: str = "sqlite:///./proxyveil.db"
    log_level: str = "INFO"
    allowed_target_hosts: tuple[str, ...] = ()
    crawl_max_urls: int = 100
    crawl_max_depth: int = 3
    crawl_max_seconds: int = 120
    scan_authorization: str = ""
    scan_cookie: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings(
        app_name=os.getenv("PROXYVEIL_APP_NAME", "ProxyVeil"),
        environment=os.getenv("PROXYVEIL_ENVIRONMENT", "development"),
        request_timeout=float(os.getenv("PROXYVEIL_REQUEST_TIMEOUT", "10")),
        max_request_body_bytes=int(os.getenv("PROXYVEIL_MAX_REQUEST_BODY_BYTES", "1048576")),
        max_response_body_bytes=max(
            1_024,
            min(int(os.getenv("PROXYVEIL_MAX_RESPONSE_BODY_BYTES", "2097152")), 16_777_216),
        ),
        database_url=os.getenv("PROXYVEIL_DATABASE_URL", "sqlite:///./proxyveil.db"),
        log_level=os.getenv("PROXYVEIL_LOG_LEVEL", "INFO").upper(),
        allowed_target_hosts=tuple(
            host.strip().lower().rstrip(".")
            for host in os.getenv("PROXYVEIL_ALLOWED_TARGET_HOSTS", "").split(",")
            if host.strip()
        ),
        crawl_max_urls=max(1, min(int(os.getenv("PROXYVEIL_CRAWL_MAX_URLS", "100")), 500)),
        crawl_max_depth=max(0, min(int(os.getenv("PROXYVEIL_CRAWL_MAX_DEPTH", "3")), 10)),
        crawl_max_seconds=max(1, min(int(os.getenv("PROXYVEIL_CRAWL_MAX_SECONDS", "120")), 3600)),
        scan_authorization=os.getenv("PROXYVEIL_SCAN_AUTHORIZATION", "").strip(),
        scan_cookie=os.getenv("PROXYVEIL_SCAN_COOKIE", "").strip(),
    )


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]

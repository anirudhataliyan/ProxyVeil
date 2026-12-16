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
    database_url: str = "sqlite:///./proxyveil.db"
    log_level: str = "INFO"
    allowed_target_hosts: tuple[str, ...] = ()


@lru_cache
def get_settings() -> Settings:
    return Settings(
        app_name=os.getenv("PROXYVEIL_APP_NAME", "ProxyVeil"),
        environment=os.getenv("PROXYVEIL_ENVIRONMENT", "development"),
        request_timeout=float(os.getenv("PROXYVEIL_REQUEST_TIMEOUT", "10")),
        max_request_body_bytes=int(os.getenv("PROXYVEIL_MAX_REQUEST_BODY_BYTES", "1048576")),
        database_url=os.getenv("PROXYVEIL_DATABASE_URL", "sqlite:///./proxyveil.db"),
        log_level=os.getenv("PROXYVEIL_LOG_LEVEL", "INFO").upper(),
        allowed_target_hosts=tuple(
            host.strip().lower().rstrip(".")
            for host in os.getenv("PROXYVEIL_ALLOWED_TARGET_HOSTS", "").split(",")
            if host.strip()
        ),
    )


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]

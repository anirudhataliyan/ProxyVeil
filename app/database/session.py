from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def _create_engine():
    url = get_settings().database_url
    if not url.startswith("sqlite:///"):
        raise ValueError("This release supports SQLite database URLs only")
    return create_engine(
        url,
        connect_args={"check_same_thread": False},
    )


engine = _create_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    with SessionLocal() as session:
        yield session


def init_db() -> None:
    from app.database import models  # noqa: F401
    from app.database.models import EndpointRecord, TargetRecord
    from app.discovery.suggestions import suggestion_endpoints

    Base.metadata.create_all(bind=engine)
    finding_columns = {
        column["name"] for column in inspect(engine).get_columns("findings")
    }
    finding_migrations = {
        "parameter": "VARCHAR(255)",
        "cwe_id": "VARCHAR(16)",
        "impact": "TEXT NOT NULL DEFAULT ''",
        "cvss_score": "FLOAT",
    }
    missing_finding_columns = {
        name: definition
        for name, definition in finding_migrations.items()
        if name not in finding_columns
    }
    if missing_finding_columns:
        with engine.begin() as connection:
            for name, definition in missing_finding_columns.items():
                connection.execute(
                    text(f"ALTER TABLE findings ADD COLUMN {name} {definition}")
                )
    columns = {column["name"] for column in inspect(engine).get_columns("endpoints")}
    if "source" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE endpoints ADD COLUMN source VARCHAR(16) NOT NULL DEFAULT 'openapi'")
            )
    with SessionLocal.begin() as session:
        targets = session.query(TargetRecord).all()
        for target in targets:
            existing = {
                (method, path)
                for method, path in session.query(
                    EndpointRecord.method,
                    EndpointRecord.path,
                ).filter_by(target_id=target.id)
            }
            session.add_all(
                EndpointRecord(target_id=target.id, **endpoint)
                for endpoint in suggestion_endpoints()
                if (endpoint["method"], endpoint["path"]) not in existing
            )

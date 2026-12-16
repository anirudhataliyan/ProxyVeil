from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from app.database.session import Base


def utc_now() -> datetime:
    return datetime.now(UTC)


class TargetRecord(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    endpoints: Mapped[list[EndpointRecord]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
    )
    scans: Mapped[list[ScanRecord]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
    )


class EndpointRecord(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        UniqueConstraint("target_id", "method", "path", name="uq_endpoint_target_method_path"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), index=True)
    method: Mapped[str] = mapped_column(String(12), nullable=False)
    path: Mapped[str] = mapped_column(String(2048), nullable=False)
    operation_id: Mapped[str | None] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(String(500), default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    query_parameters: Mapped[list[dict]] = mapped_column(JSON, default=list)
    header_parameters: Mapped[list[dict]] = mapped_column(JSON, default=list)
    body_required: Mapped[bool] = mapped_column(default=False)
    auth_required: Mapped[bool] = mapped_column(default=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="openapi")
    target: Mapped[TargetRecord] = relationship(back_populates="endpoints")


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), index=True)
    status: Mapped[str] = mapped_column(String(24), default="completed")
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    report_json: Mapped[str | None] = mapped_column(String(255))
    report_html: Mapped[str | None] = mapped_column(String(255))
    target: Mapped[TargetRecord] = relationship(back_populates="scans")
    findings: Mapped[list[FindingRecord]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(2048), nullable=False)
    method: Mapped[str] = mapped_column(String(12), nullable=False)
    parameter: Mapped[str | None] = mapped_column(String(255))
    cwe_id: Mapped[str | None] = mapped_column(String(16))
    impact: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float | None] = mapped_column()
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    remediation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    scan: Mapped[ScanRecord] = relationship(back_populates="findings")

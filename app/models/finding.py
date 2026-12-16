from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class FindingSeverity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class FindingStatus(str, Enum):
    NEEDS_VALIDATION = "Needs Validation"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"


class Evidence(BaseModel):
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    endpoint: str
    method: str
    parameter: str | None = None
    cwe_id: str | None = None
    impact: str = ""
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    description: str = ""
    severity: FindingSeverity = FindingSeverity.MEDIUM
    confidence: str = "Medium"
    status: FindingStatus = FindingStatus.NEEDS_VALIDATION
    evidence: Evidence = Field(default_factory=Evidence)
    remediation: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

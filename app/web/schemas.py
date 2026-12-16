from typing import Literal

from pydantic import BaseModel, Field, field_validator


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    base_url: str = Field(min_length=8, max_length=2048)


class EndpointCreate(BaseModel):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
    path: str = Field(min_length=1, max_length=2048)
    summary: str = Field(default="", max_length=500)
    auth_required: bool = False
    body_required: bool = False

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        value = value.strip()
        if not value.startswith("/") or value.startswith("//"):
            raise ValueError("Path must start with a single slash")
        if any(character in value for character in ("?", "#", "\\", "\r", "\n")):
            raise ValueError("Path cannot include a query, fragment, backslash, or newline")
        return value

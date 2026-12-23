"""Validated Pydantic schemas and path types for GODMODE telemetry."""

import math
from typing import Annotated, Any

from fastapi import Path as ApiPath
from pydantic import BaseModel, Field, field_validator

HOST_ID_PATTERN = r"^[a-zA-Z0-9_.-]+$"
FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})

HostIdPath = Annotated[
    str,
    ApiPath(min_length=1, max_length=100, pattern=HOST_ID_PATTERN),
]


def _sanitize_scalar(value: Any, *, max_str: int = 512) -> str | int | float | bool | None:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Numeric values must be finite")
        return value
    if isinstance(value, str):
        if len(value) > max_str:
            raise ValueError(f"String field exceeds {max_str} characters")
        return value
    raise ValueError("Unsupported nested value type in telemetry record")


def _sanitize_record(record: dict[str, Any]) -> dict[str, Any]:
    if len(record) > 20:
        raise ValueError("Telemetry record has too many fields")
    cleaned: dict[str, Any] = {}
    for raw_key, raw_val in record.items():
        key = str(raw_key)
        if not key or len(key) > 64 or key in FORBIDDEN_KEYS:
            raise ValueError("Invalid telemetry field name")
        if isinstance(raw_val, list):
            if len(raw_val) > 20:
                raise ValueError("Nested telemetry list too long")
            cleaned[key] = [_sanitize_scalar(item, max_str=256) for item in raw_val]
        else:
            cleaned[key] = _sanitize_scalar(raw_val, max_str=512)
    return cleaned


class Report(BaseModel):
    """Agent-submitted host snapshot payload."""

    id: str = Field(min_length=1, max_length=100, pattern=HOST_ID_PATTERN)
    hostname: str = Field(min_length=1, max_length=120)
    os: str = Field(min_length=1, max_length=240)
    kernel: str = Field(min_length=1, max_length=180)
    cpu: float = Field(ge=0, le=100)
    memory: float = Field(ge=0, le=100)
    disk: float = Field(ge=0, le=100)
    uptime: float = Field(ge=0, le=1_000_000_000)
    processes: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    services: list[dict[str, Any]] = Field(default_factory=list, max_length=60)
    containers: list[dict[str, Any]] = Field(default_factory=list, max_length=80)
    interfaces: list[dict[str, Any]] = Field(default_factory=list, max_length=40)
    connections: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    disks: list[dict[str, Any]] = Field(default_factory=list, max_length=30)
    load: list[float] = Field(default_factory=list, max_length=3)

    @field_validator("cpu", "memory", "disk", "uptime")
    @classmethod
    def _validate_finite_metric(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Metric must be finite")
        return value

    @field_validator("load")
    @classmethod
    def _validate_load(cls, values: list[float]) -> list[float]:
        for value in values:
            if not math.isfinite(value) or value < 0 or value > 10_000:
                raise ValueError("Load average values must be finite and within [0, 10000]")
        return values

    @field_validator(
        "processes",
        "services",
        "containers",
        "interfaces",
        "connections",
        "disks",
    )
    @classmethod
    def _validate_records(cls, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [_sanitize_record(item) for item in items]

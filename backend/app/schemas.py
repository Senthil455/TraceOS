from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator


class InvestigationCreate(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    mode: Literal["auto", "openclaw", "local"] = "auto"
    time_start: datetime | None = None
    time_end: datetime | None = None
    scope: dict[str, Any] = Field(default_factory=dict)

    @field_validator("question")
    @classmethod
    def clean_question(cls, value: str) -> str:
        return " ".join(value.split())

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, value: dict[str, Any]) -> dict[str, Any]:
        allowed = {"service", "resource", "category", "severity"}
        if set(value.keys()) - allowed:
            raise ValueError(f"scope supports only: {', '.join(sorted(allowed))}")
        clean: dict[str, Any] = {}
        for key, item in value.items():
            if item is None:
                continue
            if not isinstance(item, str) or len(item) > 300:
                raise ValueError(f"scope.{key} must be a string of at most 300 characters")
            clean[key] = item
        return clean


class BaselineCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=2000)


class AnomalyUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved", "false_positive"]


class BoundaryProbe(BaseModel):
    path: str = Field(min_length=1, max_length=1000)
    tool: Literal["get_file_history", "compare_file_versions"] = "get_file_history"


class ReportCreate(BaseModel):
    format: Literal["html", "markdown", "json", "pdf"] = "html"


class ProcessServiceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    process_name: str = Field(min_length=1, max_length=128)
    cmdline_contains: str = Field(default="", max_length=500)
    description: str = Field(default="", max_length=500)
    synthetic_lab: bool = False


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    monitored_directories: list[str] | None = Field(default=None, max_length=50)
    monitored_log_files: list[str] | None = Field(default=None, max_length=100)
    monitored_services: list[str] | None = Field(default=None, max_length=200)
    process_services: list[ProcessServiceConfig] | None = Field(default=None, max_length=50)
    service_file_map: dict[str, list[str]] | None = Field(default=None, max_length=200)
    collection_interval_seconds: int | None = Field(default=None, ge=2, le=3600)
    correlation_window_seconds: int | None = Field(default=None, ge=30, le=86400)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    retention_cleanup_enabled: bool | None = None
    timezone: str | None = None
    capture_excerpts: bool | None = None
    max_hash_file_bytes: int | None = Field(default=None, ge=1024, le=500 * 1024 * 1024)
    max_excerpt_bytes: int | None = Field(default=None, ge=512, le=262144)
    max_files_per_scan: int | None = Field(default=None, ge=1, le=50000)
    anomaly_thresholds: dict[str, Any] | None = None
    openclaw_enabled: bool | None = None
    openclaw_prefer_for_investigations: bool | None = None
    openclaw_agent: str | None = Field(default=None, min_length=1, max_length=64)
    openclaw_timeout_seconds: int | None = Field(default=None, ge=10, le=900)
    openclaw_local: bool | None = None

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("Unknown IANA timezone") from exc
        return value

    @field_validator("monitored_services")
    @classmethod
    def valid_services(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        clean = []
        for item in value:
            name = item.strip()
            if not name or len(name) > 256 or "\x00" in name:
                raise ValueError("Service names must be 1-256 characters")
            clean.append(name)
        return clean

    @field_validator("openclaw_agent")
    @classmethod
    def valid_openclaw_agent(cls, value: str | None) -> str | None:
        if value is None:
            return value
        clean = value.strip()
        if not clean or len(clean) > 64 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for ch in clean):
            raise ValueError("openclaw_agent must contain only letters, digits, dot, underscore or hyphen (1-64 characters)")
        return clean

    @field_validator("anomaly_thresholds")
    @classmethod
    def valid_thresholds(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return value
        allowed = {
            "repeated_service_failures",
            "repeated_log_errors",
            "failure_window_seconds",
            "world_writable_is_high",
            "config_change_severity",
        }
        if set(value.keys()) - allowed:
            raise ValueError("Unknown anomaly threshold key")
        clean: dict[str, Any] = {}
        for key, item in value.items():
            if key in {"repeated_service_failures", "repeated_log_errors"}:
                if not isinstance(item, int) or not (1 <= item <= 1000):
                    raise ValueError(f"{key} must be between 1 and 1000")
                clean[key] = item
            elif key == "failure_window_seconds":
                if not isinstance(item, int) or not (30 <= item <= 86400):
                    raise ValueError("failure_window_seconds must be between 30 and 86400")
                clean[key] = item
            elif key == "world_writable_is_high":
                if not isinstance(item, bool):
                    raise ValueError("world_writable_is_high must be boolean")
                clean[key] = item
            elif key == "config_change_severity":
                if item not in {"informational", "low", "medium", "high", "critical"}:
                    raise ValueError("Invalid config_change_severity")
                clean[key] = item
        return clean


class AIFindingDraft(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=4000)
    severity: Literal["informational", "low", "medium", "high", "critical"] = "informational"
    confidence: Literal["confirmed", "likely", "uncertain"] = "likely"
    event_ids: list[str] = Field(default_factory=list, max_length=50)


class AIExplanationDraft(BaseModel):
    explanation: str = Field(min_length=1, max_length=3000)
    confidence: Literal["low", "moderate", "high"] = "low"
    supporting_event_ids: list[str] = Field(default_factory=list, max_length=50)
    reasoning: str = Field(default="", max_length=4000)


class AIReportDraft(BaseModel):
    summary: str = Field(min_length=1, max_length=5000)
    confirmed_changes: list[AIFindingDraft] = Field(default_factory=list, max_length=50)
    potential_explanations: list[AIExplanationDraft] = Field(default_factory=list, max_length=20)
    confidence_level: Literal["low", "moderate", "high"] = "low"
    confidence_rationale: str = Field(default="", max_length=2000)
    missing_evidence: list[str] = Field(default_factory=list, max_length=25)
    recommended_next_steps: list[str] = Field(default_factory=list, max_length=25)
    unresolved_questions: list[str] = Field(default_factory=list, max_length=25)

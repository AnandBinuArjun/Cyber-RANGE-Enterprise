"""Typed Pydantic v2 request/response models and cursor pagination utilities."""

from __future__ import annotations

import base64
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyberrange_api.errors import ProblemException
from cyberrange_api.models import (
    ActionState,
    ActionType,
    AlertStatus,
    ApprovalDecision,
    AssetStatus,
    CaseStatus,
    RuleBackend,
    RuleStatus,
    Severity,
)

T = TypeVar("T")

MAX_DATE_WINDOW_DAYS = 90


def encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(f"offset:{offset}".encode("utf-8")).decode("ascii")


def decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        decoded = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        if not decoded.startswith("offset:"):
            raise ValueError("Invalid cursor prefix")
        offset = int(decoded.removeprefix("offset:"))
        if offset < 0:
            raise ValueError("Negative cursor offset")
        return offset
    except Exception as exc:
        raise ProblemException(
            status=422,
            title="Invalid Pagination Cursor",
            detail="The provided pagination cursor is malformed.",
        ) from exc


def validate_date_window(from_dt: datetime | None, to_dt: datetime | None) -> None:
    """Enforce bounded UTC date filters per API_CONTRACTS.md."""
    if from_dt and to_dt:
        if to_dt < from_dt:
            raise ProblemException(
                status=422,
                title="Invalid Date Filter",
                detail="'to' timestamp must be greater than or equal to 'from' timestamp.",
            )
        delta = to_dt - from_dt
        if delta.days > MAX_DATE_WINDOW_DAYS:
            raise ProblemException(
                status=422,
                title="Date Window Too Large",
                detail=f"Date filter range cannot exceed {MAX_DATE_WINDOW_DAYS} days.",
            )


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    total_returned: int
    data_mode: Literal["live", "fixture"]


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    data_mode: Literal["live", "fixture"]
    timestamp: datetime


class ReadinessResponse(BaseModel):
    status: Literal["ready", "not_ready"]
    database_reachable: bool
    emergency_stop_global: bool
    timestamp: datetime


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    external_id: str
    hostname: str
    platform: str
    last_seen: datetime
    status: AssetStatus


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    event_id: UUID
    rule_id: UUID | None
    severity: Severity
    status: AlertStatus
    dedup_key: str


class AlertDetailResponse(AlertResponse):
    source_event_id: str
    connector_id: UUID
    asset_id: UUID | None
    occurred_at: datetime
    ingested_at: datetime
    summary: str
    raw_ref: str


class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: Severity
    alert_ids: list[UUID] = Field(default_factory=list, max_length=50)


class CaseUpdateRequest(BaseModel):
    status: CaseStatus | None = None
    owner_id: UUID | None = None
    version: int = Field(ge=1)


class CaseResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    title: str
    severity: Severity
    status: CaseStatus
    owner_id: UUID | None
    version: int
    opened_at: datetime
    closed_at: datetime | None


class TimelineCreateRequest(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


class TimelineEntryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    case_id: UUID
    actor_id: UUID
    occurred_at: datetime
    note: str


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    case_id: UUID
    storage_key: str
    sha256: str
    size_bytes: int
    acquired_at: datetime
    collector_id: UUID


class RuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    rule_key: str
    version: str
    backend: RuleBackend
    definition: dict[str, Any]
    status: RuleStatus


class RuleTestRequest(BaseModel):
    fixture_id: str = Field(min_length=1, max_length=255)


class ConnectorHealthResponse(BaseModel):
    id: UUID
    lab_id: UUID
    type: str
    config_redacted: dict[str, Any]
    checkpoint: str | None
    last_success: datetime | None
    health_status: Literal["healthy", "stale", "never_synced"]


class ActionCreateRequest(BaseModel):
    case_id: UUID
    asset_id: UUID
    type: ActionType
    parameters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("parameters")
    @classmethod
    def reject_arbitrary_commands(cls, params: dict[str, Any]) -> dict[str, Any]:
        forbidden_keys = {"cmd", "command", "shell", "script", "powershell", "bash", "url"}
        overlap = forbidden_keys & {k.lower() for k in params.keys()}
        if overlap:
            raise ValueError(
                f"Arbitrary shell/URL keys {sorted(overlap)} are prohibited in action parameters."
            )
        return params


class ActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    case_id: UUID
    asset_id: UUID
    action_type: ActionType
    parameters: dict[str, Any]
    parameter_hash: str
    state: ActionState
    requested_by: UUID
    expires_at: datetime
    idempotency_key: str


class ActionApproveRequest(BaseModel):
    decision: ApprovalDecision
    parameter_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")


class ApprovalResponse(BaseModel):
    action_id: UUID
    lab_id: UUID
    approver_id: UUID
    decision: ApprovalDecision
    parameter_hash: str
    state: ActionState
    decided_at: datetime


class JobStatusResponse(BaseModel):
    id: UUID
    lab_id: UUID
    state: str
    result_summary: dict[str, Any]


class AuditRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    actor_id: UUID
    operation: str
    resource_id: str
    occurred_at: datetime
    outcome: str
    correlation_id: str


class ControlAssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    lab_id: UUID
    framework: str
    control_key: str
    assessment_status: str
    evidence_id: UUID | None

"""PostgreSQL / SQLAlchemy 2.0 logical schema covering all 19 tables in DATABASE_SCHEMA.md."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class LabRole(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    RESPONDER = "responder"
    APPROVER = "approver"
    ADMIN = "admin"
    AUDITOR = "auditor"


class LabStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"


class AssetStatus(StrEnum):
    ONLINE = "online"
    STALE = "stale"
    OFFLINE = "offline"
    ISOLATED = "isolated"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    IN_CASE = "in_case"
    BENIGN = "benign"
    CLOSED = "closed"


class CaseStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"


class RuleBackend(StrEnum):
    SIGMA = "sigma"
    SPLUNK = "splunk"
    KQL = "kql"
    YARA = "yara"


class RuleStatus(StrEnum):
    DRAFT = "draft"
    TESTING = "testing"
    ACTIVE = "active"
    DEPRECATED = "deprecated"


class ActionType(StrEnum):
    ISOLATE_HOST = "isolate_host"
    DISABLE_SYNTHETIC_USER = "disable_synthetic_user"
    REVOKE_SESSIONS = "revoke_sessions"
    BLOCK_INTERNAL_IP = "block_internal_ip"
    RESTORE_SNAPSHOT = "restore_snapshot"


class ActionState(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    QUEUED = "queued"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    EXPIRED = "expired"


class ApprovalDecision(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class OutboxState(StrEnum):
    PENDING = "pending"
    DISPATCHED = "dispatched"
    COMPLETED = "completed"
    FAILED = "failed"


class Base(DeclarativeBase):
    pass


class Lab(Base):
    """1. labs: name, scope_json, status, created_at."""

    __tablename__ = "labs"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    scope_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        CheckConstraint("status IN ('active', 'suspended', 'archived')", name="ck_labs_status"),
        nullable=False,
        default=LabStatus.ACTIVE.value,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class User(Base):
    """2. users: oidc_subject unique, display_name."""

    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    oidc_subject: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)


class Membership(Base):
    """3. memberships: lab_id, user_id, role; unique lab/user."""

    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("lab_id", "user_id", name="uq_memberships_lab_user"),
        CheckConstraint(
            "role IN ('viewer', 'analyst', 'responder', 'approver', 'admin', 'auditor')",
            name="ck_memberships_role",
        ),
        Index("ix_memberships_lab_role", "lab_id", "role"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False)


class Asset(Base):
    """4. assets: lab_id, external_id, hostname, platform, last_seen, status."""

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_assets_lab_id"),
        UniqueConstraint("lab_id", "external_id", name="uq_assets_lab_external_id"),
        CheckConstraint(
            "status IN ('online', 'stale', 'offline', 'isolated')",
            name="ck_assets_status",
        ),
        Index("ix_assets_lab_status", "lab_id", "status"),
        Index("ix_assets_lab_last_seen", "lab_id", "last_seen"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    external_id: Mapped[str] = mapped_column(String(128), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    platform: Mapped[str] = mapped_column(String(64), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=AssetStatus.ONLINE.value
    )


class Connector(Base):
    """5. connectors: lab_id, type, config_redacted, secret_ref, checkpoint, last_success."""

    __tablename__ = "connectors"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_connectors_lab_id"),
        Index("ix_connectors_lab_type", "lab_id", "type"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    config_redacted: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    secret_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    checkpoint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Event(Base):
    """6. events: lab_id, connector_id, source_event_id, asset_id nullable, occurred_at, ingested_at, summary, raw_ref."""

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_events_lab_id"),
        UniqueConstraint(
            "connector_id", "source_event_id", name="uq_events_connector_source_event"
        ),
        ForeignKeyConstraint(
            ["lab_id", "connector_id"],
            ["connectors.lab_id", "connectors.id"],
            name="fk_events_lab_connector",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["lab_id", "asset_id"],
            ["assets.lab_id", "assets.id"],
            name="fk_events_lab_asset",
            ondelete="SET NULL",
        ),
        Index("ix_events_lab_occurred_at", "lab_id", "occurred_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    connector_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    source_event_id: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    raw_ref: Mapped[str] = mapped_column(String(512), nullable=False)


class Rule(Base):
    """7. rules: lab_id, rule_key, version, backend, definition, status."""

    __tablename__ = "rules"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_rules_lab_id"),
        UniqueConstraint("lab_id", "rule_key", "version", name="uq_rules_lab_key_version"),
        CheckConstraint(
            "backend IN ('sigma', 'splunk', 'kql', 'yara')",
            name="ck_rules_backend",
        ),
        CheckConstraint(
            "status IN ('draft', 'testing', 'active', 'deprecated')",
            name="ck_rules_status",
        ),
        Index("ix_rules_lab_status", "lab_id", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    rule_key: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    backend: Mapped[str] = mapped_column(String(32), nullable=False)
    definition: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=RuleStatus.DRAFT.value)


class Alert(Base):
    """8. alerts: lab_id, event_id, rule_id nullable, severity, status, dedup_key."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_alerts_lab_id"),
        UniqueConstraint("lab_id", "dedup_key", name="uq_alerts_lab_dedup_key"),
        ForeignKeyConstraint(
            ["lab_id", "event_id"],
            ["events.lab_id", "events.id"],
            name="fk_alerts_lab_event",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["lab_id", "rule_id"],
            ["rules.lab_id", "rules.id"],
            name="fk_alerts_lab_rule",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_alerts_severity",
        ),
        CheckConstraint(
            "status IN ('new', 'triaged', 'in_case', 'benign', 'closed')",
            name="ck_alerts_status",
        ),
        Index("ix_alerts_lab_status", "lab_id", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    rule_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=AlertStatus.NEW.value)
    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False)


class Case(Base):
    """9. cases: lab_id, title, severity, status, owner_id, opened_at, closed_at (+ version for optimistic locking)."""

    __tablename__ = "cases"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_cases_lab_id"),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_cases_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'investigating', 'contained', 'closed')",
            name="ck_cases_status",
        ),
        Index("ix_cases_lab_status", "lab_id", "status"),
        Index("ix_cases_lab_opened_at", "lab_id", "opened_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=CaseStatus.OPEN.value)
    owner_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CaseAlert(Base):
    """10. case_alerts: lab_id, case_id, alert_id."""

    __tablename__ = "case_alerts"
    __table_args__ = (
        UniqueConstraint("lab_id", "case_id", "alert_id", name="uq_case_alerts_triple"),
        ForeignKeyConstraint(
            ["lab_id", "case_id"],
            ["cases.lab_id", "cases.id"],
            name="fk_case_alerts_lab_case",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["lab_id", "alert_id"],
            ["alerts.lab_id", "alerts.id"],
            name="fk_case_alerts_lab_alert",
            ondelete="CASCADE",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    alert_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)


class TimelineEntry(Base):
    """11. timeline: lab_id, case_id, actor_id, occurred_at, note."""

    __tablename__ = "timeline"
    __table_args__ = (
        ForeignKeyConstraint(
            ["lab_id", "case_id"],
            ["cases.lab_id", "cases.id"],
            name="fk_timeline_lab_case",
            ondelete="CASCADE",
        ),
        Index("ix_timeline_lab_case_occurred", "lab_id", "case_id", "occurred_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    actor_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    note: Mapped[str] = mapped_column(Text, nullable=False)


class Evidence(Base):
    """12. evidence: lab_id, case_id, storage_key, sha256, size_bytes, acquired_at, collector_id."""

    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_evidence_lab_id"),
        ForeignKeyConstraint(
            ["lab_id", "case_id"],
            ["cases.lab_id", "cases.id"],
            name="fk_evidence_lab_case",
            ondelete="RESTRICT",
        ),
        CheckConstraint("length(sha256) = 64", name="ck_evidence_sha256_len"),
        CheckConstraint("size_bytes >= 0", name="ck_evidence_size_nonneg"),
        Index("ix_evidence_lab_case", "lab_id", "case_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    acquired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    collector_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )


class CustodyEvent(Base):
    """13. custody: lab_id, evidence_id, actor_id, action, occurred_at (append-only)."""

    __tablename__ = "custody"
    __table_args__ = (
        ForeignKeyConstraint(
            ["lab_id", "evidence_id"],
            ["evidence.lab_id", "evidence.id"],
            name="fk_custody_lab_evidence",
            ondelete="RESTRICT",
        ),
        Index("ix_custody_lab_evidence_time", "lab_id", "evidence_id", "occurred_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    actor_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class Action(Base):
    """14. actions: lab_id, case_id, asset_id, action_type, parameters, parameter_hash, state, requested_by, expires_at, idempotency_key."""

    __tablename__ = "actions"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_actions_lab_id"),
        UniqueConstraint("lab_id", "idempotency_key", name="uq_actions_lab_idempotency_key"),
        ForeignKeyConstraint(
            ["lab_id", "case_id"],
            ["cases.lab_id", "cases.id"],
            name="fk_actions_lab_case",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["lab_id", "asset_id"],
            ["assets.lab_id", "assets.id"],
            name="fk_actions_lab_asset",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "action_type IN ('isolate_host', 'disable_synthetic_user', 'revoke_sessions', 'block_internal_ip', 'restore_snapshot')",
            name="ck_actions_type",
        ),
        CheckConstraint(
            "state IN ('pending_approval', 'approved', 'rejected', 'queued', 'executing', 'completed', 'failed', 'rolled_back', 'expired')",
            name="ck_actions_state",
        ),
        CheckConstraint("length(parameter_hash) = 64", name="ck_actions_param_hash_len"),
        Index("ix_actions_lab_state", "lab_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    asset_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    parameter_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ActionState.PENDING_APPROVAL.value
    )
    requested_by: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)


class Approval(Base):
    """15. approvals: lab_id, action_id, approver_id, decision, parameter_hash, decided_at."""

    __tablename__ = "approvals"
    __table_args__ = (
        UniqueConstraint("lab_id", "action_id", name="uq_approvals_lab_action"),
        ForeignKeyConstraint(
            ["lab_id", "action_id"],
            ["actions.lab_id", "actions.id"],
            name="fk_approvals_lab_action",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "decision IN ('approved', 'rejected')",
            name="ck_approvals_decision",
        ),
        CheckConstraint("length(parameter_hash) = 64", name="ck_approvals_param_hash_len"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    action_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    approver_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    parameter_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AuditRecord(Base):
    """16. audit: lab_id, actor_id, operation, resource_id, occurred_at, outcome, correlation_id."""

    __tablename__ = "audit"
    __table_args__ = (
        Index("ix_audit_lab_occurred_at", "lab_id", "occurred_at"),
        Index("ix_audit_correlation_id", "correlation_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    actor_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    operation: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)


class OutboxEntry(Base):
    """17. outbox: lab_id, action_id, payload, state, attempts."""

    __tablename__ = "outbox"
    __table_args__ = (
        UniqueConstraint("lab_id", "id", name="uq_outbox_lab_id"),
        ForeignKeyConstraint(
            ["lab_id", "action_id"],
            ["actions.lab_id", "actions.id"],
            name="fk_outbox_lab_action",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "state IN ('pending', 'dispatched', 'completed', 'failed')",
            name="ck_outbox_state",
        ),
        Index("ix_outbox_lab_state", "lab_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    action_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    state: Mapped[str] = mapped_column(
        String(32), nullable=False, default=OutboxState.PENDING.value
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ControlAssessment(Base):
    """18. controls: lab_id, framework, control_key, assessment_status, evidence_id nullable."""

    __tablename__ = "controls"
    __table_args__ = (
        UniqueConstraint("lab_id", "framework", "control_key", name="uq_controls_lab_fw_key"),
        ForeignKeyConstraint(
            ["lab_id", "evidence_id"],
            ["evidence.lab_id", "evidence.id"],
            name="fk_controls_lab_evidence",
            ondelete="SET NULL",
        ),
        Index("ix_controls_lab_framework", "lab_id", "framework"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    framework: Mapped[str] = mapped_column(String(64), nullable=False)
    control_key: Mapped[str] = mapped_column(String(64), nullable=False)
    assessment_status: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)


class DetectionTestRun(Base):
    """19. detection_tests: lab_id, rule_id, fixture_ref, expected, actual, tested_at, commit_sha."""

    __tablename__ = "detection_tests"
    __table_args__ = (
        ForeignKeyConstraint(
            ["lab_id", "rule_id"],
            ["rules.lab_id", "rules.id"],
            name="fk_detection_tests_lab_rule",
            ondelete="CASCADE",
        ),
        Index("ix_detection_tests_lab_tested_at", "lab_id", "tested_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    lab_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("labs.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    fixture_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    expected: Mapped[str] = mapped_column(String(64), nullable=False)
    actual: Mapped[str] = mapped_column(String(64), nullable=False)
    tested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)

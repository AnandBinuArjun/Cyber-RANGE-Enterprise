"""FastAPI application entrypoint implementing REST API v1 and Phase 0 security controls."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, File, Form, Header, Query, Request, UploadFile
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from cyberrange_api.auth import AuthenticatedLabContext, require_lab_role
from cyberrange_api.config import Settings, get_settings
from cyberrange_api.database import get_db_session
from cyberrange_api.errors import (
    ProblemException,
    get_correlation_id,
    register_exception_handlers,
)
from cyberrange_api.logging_utils import redact_value
from cyberrange_api.models import (
    Action,
    ActionState,
    Alert,
    Approval,
    ApprovalDecision,
    Asset,
    AssetStatus,
    AuditRecord,
    Case,
    CaseAlert,
    CaseStatus,
    Connector,
    ControlAssessment,
    CustodyEvent,
    Event,
    Evidence,
    LabRole,
    OutboxEntry,
    OutboxState,
    Rule,
    RuleBackend,
    RuleStatus,
    Severity,
    TimelineEntry,
)
from cyberrange_api.schemas import (
    ActionApproveRequest,
    ActionCreateRequest,
    ActionResponse,
    AlertDetailResponse,
    AlertResponse,
    ApprovalResponse,
    AssetResponse,
    AuditRecordResponse,
    CaseCreateRequest,
    CaseResponse,
    CaseUpdateRequest,
    ConnectorHealthResponse,
    ControlAssessmentResponse,
    EvidenceResponse,
    HealthResponse,
    JobStatusResponse,
    PaginatedResponse,
    ReadinessResponse,
    RuleResponse,
    RuleTestRequest,
    TimelineCreateRequest,
    TimelineEntryResponse,
    decode_cursor,
    encode_cursor,
    validate_date_window,
)
from cyberrange_api.scope import compute_parameter_hash


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


async def _write_audit(
    session: AsyncSession,
    lab_id: UUID,
    actor_id: UUID,
    operation: str,
    resource_id: str,
    outcome: str,
    correlation_id: str,
) -> None:
    record = AuditRecord(
        lab_id=lab_id,
        actor_id=actor_id,
        operation=operation,
        resource_id=resource_id,
        outcome=outcome,
        correlation_id=correlation_id,
    )
    session.add(record)


def create_app() -> FastAPI:
    app = FastAPI(
        title="CyberRange Enterprise API",
        version="0.1.0",
        description="Authorised local-first enterprise security operations and validation lab API.",
        docs_url="/api/v1/docs",
        openapi_url="/api/v1/openapi.json",
    )
    register_exception_handlers(app)

    class SecurityHeadersMiddleware:
        """Pure ASGI 3.0 middleware attaching correlation ID and security headers without BaseHTTPMiddleware task groups."""

        def __init__(self, inner_app):  # type: ignore[no-untyped-def]
            self.inner_app = inner_app

        async def __call__(self, scope, receive, send):  # type: ignore[no-untyped-def]
            if scope["type"] != "http":
                await self.inner_app(scope, receive, send)
                return

            req = Request(scope)
            cid = get_correlation_id(req)

            async def send_with_headers(message):  # type: ignore[no-untyped-def]
                if message["type"] == "http.response.start":
                    raw_headers = list(message.get("headers", []))
                    existing_keys = {k.lower() for k, _ in raw_headers}
                    extra = [
                        (b"x-correlation-id", cid.encode("latin-1")),
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                        (b"cache-control", b"no-store"),
                    ]
                    for hk, hv in extra:
                        if hk not in existing_keys:
                            raw_headers.append((hk, hv))
                    message = {**message, "headers": raw_headers}
                await send(message)

            await self.inner_app(scope, receive, send_with_headers)

    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/api/v1/health", response_model=HealthResponse, tags=["health"])
    async def get_health(settings: Settings = Depends(get_settings)) -> HealthResponse:
        """Liveness probe returning zero secrets per API_CONTRACTS.md."""
        return HealthResponse(
            status="ok",
            version=settings.cyberrange_app_version,
            data_mode=settings.cyberrange_data_mode,
            timestamp=datetime.now(timezone.utc),
        )

    @app.get("/api/v1/ready", response_model=ReadinessResponse, tags=["health"])
    async def get_readiness(
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
    ) -> ReadinessResponse:
        """Readiness probe verifying database connectivity without leaking credentials."""
        db_ok = False
        try:
            await session.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            db_ok = False
        return ReadinessResponse(
            status="ready" if db_ok else "not_ready",
            database_reachable=db_ok,
            emergency_stop_global=settings.emergency_stop_global,
            timestamp=datetime.now(timezone.utc),
        )

    # 1. GET /api/v1/labs/{lab_id}/assets (viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/assets",
        response_model=PaginatedResponse[AssetResponse],
        tags=["assets"],
    )
    async def list_assets(
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.VIEWER)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
        cursor: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        status: AssetStatus | None = Query(default=None),
    ) -> PaginatedResponse[AssetResponse]:
        offset = decode_cursor(cursor)
        stmt = select(Asset).where(Asset.lab_id == ctx.lab.id).order_by(Asset.last_seen.desc())
        if status is not None:
            stmt = stmt.where(Asset.status == status.value)
        stmt = stmt.offset(offset).limit(limit + 1)
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        items = [AssetResponse.model_validate(r) for r in rows[:limit]]
        return PaginatedResponse(
            items=items,
            next_cursor=encode_cursor(offset + limit) if has_more else None,
            total_returned=len(items),
            data_mode=settings.cyberrange_data_mode,
        )

    # 2. GET /api/v1/labs/{lab_id}/alerts (viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/alerts",
        response_model=PaginatedResponse[AlertResponse],
        tags=["alerts"],
    )
    async def list_alerts(
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.VIEWER)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
        cursor: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        severity: Severity | None = Query(default=None),
        status: str | None = Query(default=None),
        from_dt: Annotated[datetime | None, Query(alias="from")] = None,
        to_dt: Annotated[datetime | None, Query(alias="to")] = None,
    ) -> PaginatedResponse[AlertResponse]:
        validate_date_window(from_dt, to_dt)
        offset = decode_cursor(cursor)
        stmt = (
            select(Alert)
            .join(Event, (Event.lab_id == Alert.lab_id) & (Event.id == Alert.event_id))
            .where(Alert.lab_id == ctx.lab.id)
            .order_by(Event.occurred_at.desc())
        )
        if severity is not None:
            stmt = stmt.where(Alert.severity == severity.value)
        if status is not None:
            stmt = stmt.where(Alert.status == status)
        if from_dt is not None:
            stmt = stmt.where(Event.occurred_at >= _ensure_utc(from_dt))
        if to_dt is not None:
            stmt = stmt.where(Event.occurred_at <= _ensure_utc(to_dt))
        stmt = stmt.offset(offset).limit(limit + 1)
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        items = [AlertResponse.model_validate(r) for r in rows[:limit]]
        return PaginatedResponse(
            items=items,
            next_cursor=encode_cursor(offset + limit) if has_more else None,
            total_returned=len(items),
            data_mode=settings.cyberrange_data_mode,
        )

    # 3. GET /api/v1/labs/{lab_id}/alerts/{alert_id} (viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/alerts/{alert_id}",
        response_model=AlertDetailResponse,
        tags=["alerts"],
    )
    async def get_alert(
        alert_id: UUID,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.VIEWER)),
        session: AsyncSession = Depends(get_db_session),
    ) -> AlertDetailResponse:
        stmt = (
            select(Alert, Event)
            .join(Event, (Event.lab_id == Alert.lab_id) & (Event.id == Alert.event_id))
            .where(Alert.lab_id == ctx.lab.id, Alert.id == alert_id)
        )
        row = (await session.execute(stmt)).first()
        if row is None:
            raise ProblemException(
                status=404,
                title="Alert Not Found",
                detail="Requested alert does not exist in this lab.",
            )
        alert, event = row
        return AlertDetailResponse(
            id=alert.id,
            lab_id=alert.lab_id,
            event_id=alert.event_id,
            rule_id=alert.rule_id,
            severity=Severity(alert.severity),
            status=alert.status,
            dedup_key=alert.dedup_key,
            source_event_id=event.source_event_id,
            connector_id=event.connector_id,
            asset_id=event.asset_id,
            occurred_at=event.occurred_at,
            ingested_at=event.ingested_at,
            summary=event.summary,
            raw_ref=event.raw_ref,
        )

    # 4. POST /api/v1/labs/{lab_id}/cases (analyst)
    @app.post(
        "/api/v1/labs/{lab_id}/cases",
        response_model=CaseResponse,
        status_code=201,
        tags=["cases"],
    )
    async def create_case(
        payload: CaseCreateRequest,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.ANALYST)),
        session: AsyncSession = Depends(get_db_session),
    ) -> CaseResponse:
        # Verify all referenced alerts belong strictly to this lab
        if payload.alert_ids:
            stmt = select(Alert).where(
                Alert.lab_id == ctx.lab.id, Alert.id.in_(payload.alert_ids)
            )
            found_alerts = list((await session.execute(stmt)).scalars().all())
            if len(found_alerts) != len(set(payload.alert_ids)):
                raise ProblemException(
                    status=404,
                    title="Alert Not Found in Lab",
                    detail="One or more alert_ids do not exist in the authorised lab.",
                )
        new_case = Case(
            lab_id=ctx.lab.id,
            title=payload.title,
            severity=payload.severity.value,
            status=CaseStatus.OPEN.value,
            owner_id=ctx.user.id,
            version=1,
        )
        session.add(new_case)
        await session.flush()

        for aid in set(payload.alert_ids):
            session.add(CaseAlert(lab_id=ctx.lab.id, case_id=new_case.id, alert_id=aid))

        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="case.create",
            resource_id=str(new_case.id),
            outcome="success",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        await session.refresh(new_case)
        return CaseResponse.model_validate(new_case)

    # 5. PATCH /api/v1/labs/{lab_id}/cases/{case_id} (analyst)
    @app.patch(
        "/api/v1/labs/{lab_id}/cases/{case_id}",
        response_model=CaseResponse,
        tags=["cases"],
    )
    async def update_case(
        case_id: UUID,
        payload: CaseUpdateRequest,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.ANALYST)),
        session: AsyncSession = Depends(get_db_session),
    ) -> CaseResponse:
        stmt = select(Case).where(Case.lab_id == ctx.lab.id, Case.id == case_id)
        case_obj = (await session.execute(stmt)).scalar_one_or_none()
        if case_obj is None:
            raise ProblemException(
                status=404,
                title="Case Not Found",
                detail="Requested case does not exist in this lab.",
            )
        if case_obj.version != payload.version:
            raise ProblemException(
                status=409,
                title="State Conflict",
                detail=f"Case version mismatch: expected {case_obj.version}, received {payload.version}.",
            )
        if payload.status is not None:
            case_obj.status = payload.status.value
            if payload.status == CaseStatus.CLOSED:
                case_obj.closed_at = datetime.now(timezone.utc)
        if payload.owner_id is not None:
            case_obj.owner_id = payload.owner_id
        case_obj.version += 1

        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="case.update",
            resource_id=str(case_obj.id),
            outcome="success",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        await session.refresh(case_obj)
        return CaseResponse.model_validate(case_obj)

    # 6. POST /api/v1/labs/{lab_id}/cases/{case_id}/timeline (analyst)
    @app.post(
        "/api/v1/labs/{lab_id}/cases/{case_id}/timeline",
        response_model=TimelineEntryResponse,
        status_code=201,
        tags=["cases"],
    )
    async def add_case_timeline(
        case_id: UUID,
        payload: TimelineCreateRequest,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.ANALYST)),
        session: AsyncSession = Depends(get_db_session),
    ) -> TimelineEntryResponse:
        case_obj = (
            await session.execute(
                select(Case).where(Case.lab_id == ctx.lab.id, Case.id == case_id)
            )
        ).scalar_one_or_none()
        if case_obj is None:
            raise ProblemException(
                status=404,
                title="Case Not Found",
                detail="Requested case does not exist in this lab.",
            )
        entry = TimelineEntry(
            lab_id=ctx.lab.id,
            case_id=case_obj.id,
            actor_id=ctx.user.id,
            note=payload.note,
        )
        session.add(entry)
        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="case.timeline.add",
            resource_id=str(case_obj.id),
            outcome="success",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        await session.refresh(entry)
        return TimelineEntryResponse.model_validate(entry)

    # 7. POST /api/v1/labs/{lab_id}/cases/{case_id}/evidence (analyst)
    @app.post(
        "/api/v1/labs/{lab_id}/cases/{case_id}/evidence",
        response_model=EvidenceResponse,
        status_code=201,
        tags=["evidence"],
    )
    async def upload_case_evidence(
        case_id: UUID,
        request: Request,
        file: UploadFile = File(...),
        metadata: str = Form(default="{}"),
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.ANALYST)),
        session: AsyncSession = Depends(get_db_session),
    ) -> EvidenceResponse:
        case_obj = (
            await session.execute(
                select(Case).where(Case.lab_id == ctx.lab.id, Case.id == case_id)
            )
        ).scalar_one_or_none()
        if case_obj is None:
            raise ProblemException(
                status=404,
                title="Case Not Found",
                detail="Requested case does not exist in this lab.",
            )
        content = await file.read()
        sha256_digest = hashlib.sha256(content).hexdigest()
        safe_filename = (file.filename or "artefact.bin").replace("..", "").replace("/", "_")
        storage_key = f"labs/{ctx.lab.id}/cases/{case_obj.id}/{sha256_digest}_{safe_filename}"

        ev = Evidence(
            lab_id=ctx.lab.id,
            case_id=case_obj.id,
            storage_key=storage_key,
            sha256=sha256_digest,
            size_bytes=len(content),
            collector_id=ctx.user.id,
        )
        session.add(ev)
        await session.flush()

        session.add(
            CustodyEvent(
                lab_id=ctx.lab.id,
                evidence_id=ev.id,
                actor_id=ctx.user.id,
                action=f"acquired:{metadata[:120]}",
            )
        )
        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="evidence.acquire",
            resource_id=str(ev.id),
            outcome="success",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        await session.refresh(ev)
        return EvidenceResponse.model_validate(ev)

    # 8. GET /api/v1/labs/{lab_id}/evidence/{evidence_id} (analyst or auditor)
    @app.get(
        "/api/v1/labs/{lab_id}/evidence/{evidence_id}",
        response_model=EvidenceResponse,
        tags=["evidence"],
    )
    async def get_evidence(
        evidence_id: UUID,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(
            require_lab_role(LabRole.ANALYST, LabRole.AUDITOR)
        ),
        session: AsyncSession = Depends(get_db_session),
    ) -> EvidenceResponse:
        ev = (
            await session.execute(
                select(Evidence).where(
                    Evidence.lab_id == ctx.lab.id, Evidence.id == evidence_id
                )
            )
        ).scalar_one_or_none()
        if ev is None:
            raise ProblemException(
                status=404,
                title="Evidence Not Found",
                detail="Requested evidence manifest does not exist in this lab.",
            )
        session.add(
            CustodyEvent(
                lab_id=ctx.lab.id,
                evidence_id=ev.id,
                actor_id=ctx.user.id,
                action="accessed_manifest",
            )
        )
        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="evidence.read",
            resource_id=str(ev.id),
            outcome="success",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        return EvidenceResponse.model_validate(ev)

    # 9. GET /api/v1/labs/{lab_id}/rules (viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/rules",
        response_model=PaginatedResponse[RuleResponse],
        tags=["detections"],
    )
    async def list_rules(
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.VIEWER)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
        cursor: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        backend: RuleBackend | None = Query(default=None),
        status: RuleStatus | None = Query(default=None),
    ) -> PaginatedResponse[RuleResponse]:
        offset = decode_cursor(cursor)
        stmt = select(Rule).where(Rule.lab_id == ctx.lab.id).order_by(Rule.rule_key.asc())
        if backend is not None:
            stmt = stmt.where(Rule.backend == backend.value)
        if status is not None:
            stmt = stmt.where(Rule.status == status.value)
        stmt = stmt.offset(offset).limit(limit + 1)
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        items = [RuleResponse.model_validate(r) for r in rows[:limit]]
        return PaginatedResponse(
            items=items,
            next_cursor=encode_cursor(offset + limit) if has_more else None,
            total_returned=len(items),
            data_mode=settings.cyberrange_data_mode,
        )

    # 10. POST /api/v1/labs/{lab_id}/rules/{rule_id}/tests (analyst)
    @app.post(
        "/api/v1/labs/{lab_id}/rules/{rule_id}/tests",
        response_model=JobStatusResponse,
        status_code=202,
        tags=["detections"],
    )
    async def trigger_rule_test(
        rule_id: UUID,
        payload: RuleTestRequest,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.ANALYST)),
        session: AsyncSession = Depends(get_db_session),
    ) -> JobStatusResponse:
        rule_obj = (
            await session.execute(
                select(Rule).where(Rule.lab_id == ctx.lab.id, Rule.id == rule_id)
            )
        ).scalar_one_or_none()
        if rule_obj is None:
            raise ProblemException(
                status=404,
                title="Rule Not Found",
                detail="Requested detection rule does not exist in this lab.",
            )
        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="rule.test.enqueue",
            resource_id=str(rule_obj.id),
            outcome="queued",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        return JobStatusResponse(
            id=rule_obj.id,
            lab_id=ctx.lab.id,
            state="queued",
            result_summary={"rule_id": str(rule_obj.id), "fixture_id": payload.fixture_id},
        )

    # 11. GET /api/v1/labs/{lab_id}/connectors (viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/connectors",
        response_model=list[ConnectorHealthResponse],
        tags=["connectors"],
    )
    async def list_connectors(
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.VIEWER)),
        session: AsyncSession = Depends(get_db_session),
    ) -> list[ConnectorHealthResponse]:
        rows = list(
            (
                await session.execute(
                    select(Connector).where(Connector.lab_id == ctx.lab.id)
                )
            )
            .scalars()
            .all()
        )
        now = datetime.now(timezone.utc)
        results: list[ConnectorHealthResponse] = []
        for conn in rows:
            if conn.last_success is None:
                health: str = "never_synced"
            else:
                last_sync = _ensure_utc(conn.last_success)
                health = "healthy" if (now - last_sync) <= timedelta(minutes=15) else "stale"
            results.append(
                ConnectorHealthResponse(
                    id=conn.id,
                    lab_id=conn.lab_id,
                    type=conn.type,
                    config_redacted=redact_value(None, conn.config_redacted),
                    checkpoint=conn.checkpoint,
                    last_success=conn.last_success,
                    health_status=health,  # type: ignore[arg-type]
                )
            )
        return results

    # 12. POST /api/v1/labs/{lab_id}/connectors/{connector_id}/sync (admin)
    @app.post(
        "/api/v1/labs/{lab_id}/connectors/{connector_id}/sync",
        response_model=JobStatusResponse,
        status_code=202,
        tags=["connectors"],
    )
    async def sync_connector(
        connector_id: UUID,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.ADMIN)),
        session: AsyncSession = Depends(get_db_session),
    ) -> JobStatusResponse:
        conn = (
            await session.execute(
                select(Connector).where(
                    Connector.lab_id == ctx.lab.id, Connector.id == connector_id
                )
            )
        ).scalar_one_or_none()
        if conn is None:
            raise ProblemException(
                status=404,
                title="Connector Not Found",
                detail="Requested connector does not exist in this lab.",
            )
        target_url = str(conn.config_redacted.get("endpoint_url", ""))
        if target_url:
            ctx.scope.verify_egress_url(target_url)

        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="connector.sync",
            resource_id=str(conn.id),
            outcome="queued",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        return JobStatusResponse(
            id=conn.id,
            lab_id=ctx.lab.id,
            state="queued",
            result_summary={"connector_id": str(conn.id), "type": conn.type},
        )

    # 13. POST /api/v1/labs/{lab_id}/actions (responder, requires Idempotency-Key)
    @app.post(
        "/api/v1/labs/{lab_id}/actions",
        response_model=ActionResponse,
        status_code=201,
        tags=["response"],
    )
    async def request_action(
        payload: ActionCreateRequest,
        request: Request,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.RESPONDER)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
    ) -> ActionResponse:
        if settings.emergency_stop_global or ctx.scope.emergency_stop:
            raise ProblemException(
                status=503,
                title="Emergency Stop Active",
                detail="Lab action requests are disabled while emergency stop is engaged.",
            )
        if not idempotency_key or len(idempotency_key.strip()) < 8:
            raise ProblemException(
                status=422,
                title="Missing Idempotency-Key",
                detail="Mutating action requests require an Idempotency-Key header (min 8 chars).",
            )
        clean_idem = idempotency_key.strip()
        param_hash = compute_parameter_hash(
            action_type=payload.type.value,
            asset_id=str(payload.asset_id),
            parameters=payload.parameters,
        )

        # Replay / Idempotency check
        existing = (
            await session.execute(
                select(Action).where(
                    Action.lab_id == ctx.lab.id, Action.idempotency_key == clean_idem
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            if existing.parameter_hash != param_hash:
                raise ProblemException(
                    status=409,
                    title="Idempotency Conflict",
                    detail="Idempotency-Key was already used with different action parameters.",
                )
            return ActionResponse.model_validate(existing)

        # Verify case and asset belong to this lab and asset is within scope manifest
        case_obj = (
            await session.execute(
                select(Case).where(Case.lab_id == ctx.lab.id, Case.id == payload.case_id)
            )
        ).scalar_one_or_none()
        if case_obj is None:
            raise ProblemException(
                status=404,
                title="Case Not Found",
                detail="Target case does not exist in this lab.",
            )
        asset_obj = (
            await session.execute(
                select(Asset).where(Asset.lab_id == ctx.lab.id, Asset.id == payload.asset_id)
            )
        ).scalar_one_or_none()
        if asset_obj is None:
            raise ProblemException(
                status=404,
                title="Asset Not Found",
                detail="Target asset does not exist in this lab.",
            )
        if not ctx.scope.is_asset_in_scope(asset_obj.external_id, str(asset_obj.id)):
            raise ProblemException(
                status=403,
                title="Asset Outside Authorised Lab Scope",
                detail=f"Asset '{asset_obj.external_id}' is not allowlisted in the lab scope manifest.",
            )

        action_obj = Action(
            lab_id=ctx.lab.id,
            case_id=case_obj.id,
            asset_id=asset_obj.id,
            action_type=payload.type.value,
            parameters=payload.parameters,
            parameter_hash=param_hash,
            state=ActionState.PENDING_APPROVAL.value,
            requested_by=ctx.user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
            idempotency_key=clean_idem,
        )
        session.add(action_obj)
        await session.flush()

        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="action.request",
            resource_id=str(action_obj.id),
            outcome="pending_approval",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        await session.refresh(action_obj)
        return ActionResponse.model_validate(action_obj)

    # 14. POST /api/v1/labs/{lab_id}/actions/{action_id}/approve (approver, no self-approval)
    @app.post(
        "/api/v1/labs/{lab_id}/actions/{action_id}/approve",
        response_model=ApprovalResponse,
        tags=["response"],
    )
    async def approve_action(
        action_id: UUID,
        payload: ActionApproveRequest,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.APPROVER)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
    ) -> ApprovalResponse:
        if settings.emergency_stop_global or ctx.scope.emergency_stop:
            raise ProblemException(
                status=503,
                title="Emergency Stop Active",
                detail="Action approvals are disabled while emergency stop is engaged.",
            )
        action_obj = (
            await session.execute(
                select(Action).where(Action.lab_id == ctx.lab.id, Action.id == action_id)
            )
        ).scalar_one_or_none()
        if action_obj is None:
            raise ProblemException(
                status=404,
                title="Action Not Found",
                detail="Requested action does not exist in this lab.",
            )
        if action_obj.requested_by == ctx.user.id:
            raise ProblemException(
                status=403,
                title="Self-Approval Prohibited",
                detail="Separation of duties prevents a user from approving their own action request.",
            )
        if action_obj.state != ActionState.PENDING_APPROVAL.value:
            raise ProblemException(
                status=409,
                title="Invalid Action State",
                detail=f"Action in state '{action_obj.state}' cannot be approved or rejected.",
            )
        now = datetime.now(timezone.utc)
        if _ensure_utc(action_obj.expires_at) <= now:
            action_obj.state = ActionState.EXPIRED.value
            await session.commit()
            raise ProblemException(
                status=409,
                title="Action Approval Expired",
                detail="The approval window for this action has expired; fail-closed.",
            )
        if action_obj.parameter_hash != payload.parameter_hash:
            raise ProblemException(
                status=409,
                title="Parameter Hash Mismatch",
                detail="Approval parameter_hash does not match the requested action's canonical parameter hash.",
            )

        new_state = (
            ActionState.APPROVED
            if payload.decision == ApprovalDecision.APPROVED
            else ActionState.REJECTED
        )
        action_obj.state = new_state.value
        approval = Approval(
            lab_id=ctx.lab.id,
            action_id=action_obj.id,
            approver_id=ctx.user.id,
            decision=payload.decision.value,
            parameter_hash=payload.parameter_hash,
            decided_at=now,
        )
        session.add(approval)
        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation=f"action.{payload.decision.value}",
            resource_id=str(action_obj.id),
            outcome=new_state.value,
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        return ApprovalResponse(
            action_id=action_obj.id,
            lab_id=ctx.lab.id,
            approver_id=ctx.user.id,
            decision=payload.decision,
            parameter_hash=payload.parameter_hash,
            state=new_state,
            decided_at=now,
        )

    # 15. POST /api/v1/labs/{lab_id}/actions/{action_id}/execute (responder, independent scope & heartbeat recheck)
    @app.post(
        "/api/v1/labs/{lab_id}/actions/{action_id}/execute",
        response_model=JobStatusResponse,
        status_code=202,
        tags=["response"],
    )
    async def execute_action(
        action_id: UUID,
        request: Request,
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.RESPONDER)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
    ) -> JobStatusResponse:
        if settings.emergency_stop_global or ctx.scope.emergency_stop:
            raise ProblemException(
                status=503,
                title="Emergency Stop Active",
                detail="Action execution is disabled while emergency stop is engaged.",
            )
        action_obj = (
            await session.execute(
                select(Action).where(Action.lab_id == ctx.lab.id, Action.id == action_id)
            )
        ).scalar_one_or_none()
        if action_obj is None:
            raise ProblemException(
                status=404,
                title="Action Not Found",
                detail="Requested action does not exist in this lab.",
            )
        if action_obj.state != ActionState.APPROVED.value:
            raise ProblemException(
                status=409,
                title="Action Not Approved",
                detail="Only independently approved actions can be queued for execution.",
            )
        now = datetime.now(timezone.utc)
        if _ensure_utc(action_obj.expires_at) <= now:
            action_obj.state = ActionState.EXPIRED.value
            await session.commit()
            raise ProblemException(
                status=409,
                title="Approval Expired Before Execution",
                detail="Action approval expired before execution; failing closed.",
            )

        # Independent scope & asset heartbeat recheck per SECURITY.md
        asset_obj = (
            await session.execute(
                select(Asset).where(
                    Asset.lab_id == ctx.lab.id, Asset.id == action_obj.asset_id
                )
            )
        ).scalar_one_or_none()
        if asset_obj is None or not ctx.scope.is_asset_in_scope(
            asset_obj.external_id, str(asset_obj.id)
        ):
            raise ProblemException(
                status=403,
                title="Scope Recheck Failed",
                detail="Target asset is no longer within the authorised lab scope manifest.",
            )
        if (now - _ensure_utc(asset_obj.last_seen)) > timedelta(minutes=15):
            raise ProblemException(
                status=409,
                title="Missing Asset Heartbeat",
                detail="Target asset heartbeat is stale or missing; failing closed.",
            )

        action_obj.state = ActionState.QUEUED.value
        outbox_job = OutboxEntry(
            lab_id=ctx.lab.id,
            action_id=action_obj.id,
            payload={
                "action_id": str(action_obj.id),
                "action_type": action_obj.action_type,
                "asset_id": str(action_obj.asset_id),
                "parameter_hash": action_obj.parameter_hash,
            },
            state=OutboxState.PENDING.value,
            attempts=0,
        )
        session.add(outbox_job)
        await session.flush()

        await _write_audit(
            session=session,
            lab_id=ctx.lab.id,
            actor_id=ctx.user.id,
            operation="action.execute.enqueue",
            resource_id=str(action_obj.id),
            outcome="queued",
            correlation_id=get_correlation_id(request),
        )
        await session.commit()
        return JobStatusResponse(
            id=outbox_job.id,
            lab_id=ctx.lab.id,
            state=outbox_job.state,
            result_summary={
                "action_id": str(action_obj.id),
                "action_type": action_obj.action_type,
                "parameter_hash": action_obj.parameter_hash,
            },
        )

    # 16. GET /api/v1/labs/{lab_id}/jobs/{job_id} (authorised member: viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/jobs/{job_id}",
        response_model=JobStatusResponse,
        tags=["jobs"],
    )
    async def get_job_status(
        job_id: UUID,
        ctx: AuthenticatedLabContext = Depends(
            require_lab_role(
                LabRole.VIEWER,
                LabRole.ANALYST,
                LabRole.RESPONDER,
                LabRole.APPROVER,
                LabRole.ADMIN,
                LabRole.AUDITOR,
            )
        ),
        session: AsyncSession = Depends(get_db_session),
    ) -> JobStatusResponse:
        job = (
            await session.execute(
                select(OutboxEntry).where(
                    OutboxEntry.lab_id == ctx.lab.id, OutboxEntry.id == job_id
                )
            )
        ).scalar_one_or_none()
        if job is None:
            raise ProblemException(
                status=404,
                title="Job Not Found",
                detail="Requested job does not exist in this lab.",
            )
        return JobStatusResponse(
            id=job.id,
            lab_id=job.lab_id,
            state=job.state,
            result_summary=job.payload,
        )

    # 17. GET /api/v1/labs/{lab_id}/audit (auditor)
    @app.get(
        "/api/v1/labs/{lab_id}/audit",
        response_model=PaginatedResponse[AuditRecordResponse],
        tags=["governance"],
    )
    async def list_audit_records(
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.AUDITOR)),
        session: AsyncSession = Depends(get_db_session),
        settings: Settings = Depends(get_settings),
        cursor: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        from_dt: Annotated[datetime | None, Query(alias="from")] = None,
        to_dt: Annotated[datetime | None, Query(alias="to")] = None,
    ) -> PaginatedResponse[AuditRecordResponse]:
        validate_date_window(from_dt, to_dt)
        offset = decode_cursor(cursor)
        stmt = (
            select(AuditRecord)
            .where(AuditRecord.lab_id == ctx.lab.id)
            .order_by(AuditRecord.occurred_at.desc())
        )
        if from_dt is not None:
            stmt = stmt.where(AuditRecord.occurred_at >= _ensure_utc(from_dt))
        if to_dt is not None:
            stmt = stmt.where(AuditRecord.occurred_at <= _ensure_utc(to_dt))
        stmt = stmt.offset(offset).limit(limit + 1)
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        items = [AuditRecordResponse.model_validate(r) for r in rows[:limit]]
        return PaginatedResponse(
            items=items,
            next_cursor=encode_cursor(offset + limit) if has_more else None,
            total_returned=len(items),
            data_mode=settings.cyberrange_data_mode,
        )

    # 18. GET /api/v1/labs/{lab_id}/controls (viewer+)
    @app.get(
        "/api/v1/labs/{lab_id}/controls",
        response_model=list[ControlAssessmentResponse],
        tags=["governance"],
    )
    async def list_controls(
        ctx: AuthenticatedLabContext = Depends(require_lab_role(LabRole.VIEWER)),
        session: AsyncSession = Depends(get_db_session),
        framework: str | None = Query(default=None),
    ) -> list[ControlAssessmentResponse]:
        stmt = (
            select(ControlAssessment)
            .where(ControlAssessment.lab_id == ctx.lab.id)
            .order_by(ControlAssessment.framework.asc(), ControlAssessment.control_key.asc())
        )
        if framework is not None:
            stmt = stmt.where(ControlAssessment.framework == framework)
        rows = list((await session.execute(stmt)).scalars().all())
        return [ControlAssessmentResponse.model_validate(r) for r in rows]

    return app


app = create_app()

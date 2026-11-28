"""RFC 9457 / RFC 7807 application/problem+json error handling with correlation IDs."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel


class ProblemDetails(BaseModel):
    """Standard RFC 9457 problem details payload with correlation_id."""

    type: str = "about:blank"
    title: str
    status: int
    detail: str
    instance: str | None = None
    correlation_id: str
    errors: list[dict[str, Any]] | None = None


class ProblemException(Exception):
    """Domain/HTTP exception rendered strictly as application/problem+json."""

    def __init__(
        self,
        status: int,
        title: str,
        detail: str,
        problem_type: str = "about:blank",
        errors: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.title = title
        self.detail = detail
        self.problem_type = problem_type
        self.errors = errors


def get_correlation_id(request: Request) -> str:
    existing = getattr(request.state, "correlation_id", None)
    if existing:
        return str(existing)
    header_cid = request.headers.get("X-Correlation-ID")
    cid = header_cid.strip() if header_cid and len(header_cid.strip()) <= 64 else str(uuid4())
    request.state.correlation_id = cid
    return cid


def register_exception_handlers(app: FastAPI) -> None:
    """Attach problem+json exception handlers for 401/403/404/409/422/429/503."""

    @app.exception_handler(ProblemException)
    async def handle_problem_exception(request: Request, exc: ProblemException) -> JSONResponse:
        cid = get_correlation_id(request)
        payload = ProblemDetails(
            type=exc.problem_type,
            title=exc.title,
            status=exc.status,
            detail=exc.detail,
            instance=str(request.url.path),
            correlation_id=cid,
            errors=exc.errors,
        )
        return JSONResponse(
            status_code=exc.status,
            content=payload.model_dump(exclude_none=True),
            media_type="application/problem+json",
            headers={"X-Correlation-ID": cid},
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        cid = get_correlation_id(request)
        sanitized_errors = [
            {
                "loc": [str(part) for part in err.get("loc", [])],
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        payload = ProblemDetails(
            type="https://cyberrange.lab.example.test/problems/validation-error",
            title="Validation Error",
            status=422,
            detail="Request parameters or payload failed schema validation.",
            instance=str(request.url.path),
            correlation_id=cid,
            errors=sanitized_errors,
        )
        return JSONResponse(
            status_code=422,
            content=payload.model_dump(exclude_none=True),
            media_type="application/problem+json",
            headers={"X-Correlation-ID": cid},
        )

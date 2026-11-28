"""OIDC token validation and lab-scoped RBAC enforcement (deny-by-default)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable
from uuid import UUID

from fastapi import Depends, Request
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cyberrange_api.config import Settings, get_settings
from cyberrange_api.database import get_db_session
from cyberrange_api.errors import ProblemException
from cyberrange_api.models import Lab, LabRole, LabStatus, Membership, User
from cyberrange_api.scope import ScopeManifest


@dataclass(frozen=True)
class AuthenticatedLabContext:
    """Verified user, lab, membership role, and validated ScopeManifest."""

    user: User
    lab: Lab
    role: LabRole
    scope: ScopeManifest


def decode_oidc_token(token: str, settings: Settings) -> dict[str, object]:
    """Validate OIDC JWT signature, expiration, issuer, and audience."""
    if not settings.oidc_verify_key:
        raise ProblemException(
            status=401,
            title="Authentication Configuration Unavailable",
            detail="OIDC verification key is not configured; failing closed.",
        )
    try:
        claims = jwt.decode(
            token,
            settings.oidc_verify_key,
            algorithms=settings.allowed_algorithms,
            audience=settings.oidc_audience,
            issuer=settings.oidc_issuer,
            options={
                "require_sub": True,
                "require_exp": True,
                "require_iss": True,
                "require_aud": True,
            },
        )
        return claims
    except JWTError as exc:
        raise ProblemException(
            status=401,
            title="Unauthenticated",
            detail="Invalid, expired, or untrusted OIDC Bearer token.",
        ) from exc


async def get_authenticated_user(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> User:
    """Extract and verify OIDC Bearer token and resolve registered User record."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise ProblemException(
            status=401,
            title="Unauthenticated",
            detail="Missing or malformed Authorization Bearer header.",
        )
    raw_token = auth_header.removeprefix("Bearer ").strip()
    if not raw_token:
        raise ProblemException(
            status=401,
            title="Unauthenticated",
            detail="Empty Bearer token.",
        )
    claims = decode_oidc_token(raw_token, settings)
    subject = str(claims.get("sub", "")).strip()
    if not subject:
        raise ProblemException(
            status=401,
            title="Unauthenticated",
            detail="OIDC token missing 'sub' claim.",
        )
    result = await session.execute(select(User).where(User.oidc_subject == subject))
    user = result.scalar_one_or_none()
    if user is None:
        raise ProblemException(
            status=403,
            title="Forbidden",
            detail="Authenticated OIDC identity is not provisioned in CyberRange Enterprise.",
        )
    return user


# Role permission inheritance per API_CONTRACTS.md and SECURITY.md:
# Note: 'approver' and 'responder' are strictly separated so no role grants both request & self-approval.
ROLE_CAPABILITIES: dict[LabRole, set[LabRole]] = {
    LabRole.VIEWER: {LabRole.VIEWER},
    LabRole.ANALYST: {LabRole.VIEWER, LabRole.ANALYST},
    LabRole.RESPONDER: {LabRole.VIEWER, LabRole.RESPONDER},
    LabRole.APPROVER: {LabRole.VIEWER, LabRole.APPROVER},
    LabRole.AUDITOR: {LabRole.VIEWER, LabRole.AUDITOR},
    LabRole.ADMIN: {LabRole.VIEWER, LabRole.ADMIN},
}


def require_lab_role(*allowed_roles: LabRole) -> Callable[..., AuthenticatedLabContext]:
    """FastAPI dependency enforcing server-side lab membership, active lab status, and role permissions."""

    allowed_set = set(allowed_roles)

    async def _dependency(
        lab_id: UUID,
        user: User = Depends(get_authenticated_user),
        session: AsyncSession = Depends(get_db_session),
    ) -> AuthenticatedLabContext:
        stmt = (
            select(Lab, Membership)
            .join(Membership, Membership.lab_id == Lab.id)
            .where(Lab.id == lab_id, Membership.user_id == user.id)
        )
        row = (await session.execute(stmt)).first()
        if row is None:
            # Return 404 or 403 without leaking cross-lab existence
            raise ProblemException(
                status=403,
                title="Forbidden",
                detail="User is not an authorised member of the requested lab.",
            )
        lab, membership = row
        if lab.status != LabStatus.ACTIVE.value:
            raise ProblemException(
                status=403,
                title="Lab Suspended",
                detail="Access to this lab is currently suspended or archived.",
            )
        member_role = LabRole(membership.role)
        effective_roles = ROLE_CAPABILITIES.get(member_role, {member_role})
        if not (effective_roles & allowed_set):
            raise ProblemException(
                status=403,
                title="Insufficient Role Privileges",
                detail=f"Role '{member_role.value}' is not permitted to perform this operation.",
            )
        try:
            scope = ScopeManifest.model_validate(lab.scope_json)
        except Exception as exc:
            raise ProblemException(
                status=503,
                title="Invalid Lab Scope Manifest",
                detail="Lab scope manifest failed security validation; failing closed.",
            ) from exc
        return AuthenticatedLabContext(user=user, lab=lab, role=member_role, scope=scope)

    return _dependency

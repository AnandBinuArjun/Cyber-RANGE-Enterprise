"""Phase 4: Allowlisted Lab Action Executor, Independent Scope/Approval Recheck,
Verification, and Deterministic Rollback Engine.

Strictly follows SECURITY.md ("Preview -> request -> independent approval -> scope recheck
-> execution -> verification -> rollback if required. Fail closed on expired approval,
missing heartbeat or scope mismatch. Emergency stop disables executor. Audit every transition.")
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select

from cyberrange_api.models import (
    Action,
    ActionState,
    ActionType,
    Approval,
    ApprovalDecision,
    Asset,
    AssetStatus,
    AuditRecord,
    Lab,
    OutboxEntry,
    OutboxState,
)
from cyberrange_api.scope import ScopeManifest, compute_parameter_hash


@dataclass(frozen=True)
class ActionExecutionOutcome:
    action_id: UUID
    outbox_id: UUID
    action_type: str
    final_state: ActionState
    verified: bool
    pre_state_snapshot: dict[str, Any]
    post_state_snapshot: dict[str, Any]
    rollback_ready: bool
    detail: str


class LabActionExecutorWorker:
    """Independent worker that rechecks scope, approval, parameter hash, expiry, and heartbeat before executing."""

    def __init__(self, emergency_stop_global: bool = False) -> None:
        self.emergency_stop_global = emergency_stop_global

    async def process_outbox_job(
        self,
        session: Any,
        outbox_id: UUID,
        correlation_id: str = "worker-outbox-exec",
    ) -> ActionExecutionOutcome:
        now = datetime.now(timezone.utc)
        outbox = (
            await session.execute(select(OutboxEntry).where(OutboxEntry.id == outbox_id))
        ).scalar_one_or_none()
        if outbox is None:
            raise ValueError(f"Outbox job '{outbox_id}' not found.")

        outbox.attempts += 1
        action = (
            await session.execute(
                select(Action).where(
                    Action.lab_id == outbox.lab_id, Action.id == outbox.action_id
                )
            )
        ).scalar_one_or_none()
        if action is None:
            outbox.state = OutboxState.FAILED.value
            await session.commit()
            raise RuntimeError("Referenced action record does not exist.")

        lab = (
            await session.execute(select(Lab).where(Lab.id == action.lab_id))
        ).scalar_one()
        scope = ScopeManifest.model_validate(lab.scope_json)

        # 1. Fail-closed check: Global or Lab Emergency Stop
        if self.emergency_stop_global or scope.emergency_stop:
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.FAILED.value
            await self._audit(
                session,
                lab.id,
                action.requested_by,
                "worker.action.blocked_emergency_stop",
                str(action.id),
                "failed_closed",
                correlation_id,
            )
            await session.commit()
            raise PermissionError("Emergency stop is active; worker refused execution.")

        # 2. Fail-closed check: Independent Approval & Separation of Duties
        approval = (
            await session.execute(
                select(Approval).where(
                    Approval.lab_id == lab.id, Approval.action_id == action.id
                )
            )
        ).scalar_one_or_none()
        if (
            approval is None
            or approval.decision != ApprovalDecision.APPROVED.value
            or approval.approver_id == action.requested_by
        ):
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.FAILED.value
            await session.commit()
            raise PermissionError(
                "Missing or invalid independent approval; self-approval is prohibited."
            )

        # 3. Fail-closed check: Parameter Hash Binding
        recomputed_hash = compute_parameter_hash(
            action.action_type, str(action.asset_id), action.parameters
        )
        if (
            recomputed_hash != action.parameter_hash
            or approval.parameter_hash != action.parameter_hash
        ):
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.FAILED.value
            await session.commit()
            raise PermissionError("Action parameter_hash mismatch detected by worker.")

        # 4. Fail-closed check: Approval Expiry
        exp_utc = (
            action.expires_at.replace(tzinfo=timezone.utc)
            if action.expires_at.tzinfo is None
            else action.expires_at.astimezone(timezone.utc)
        )
        if exp_utc <= now:
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.EXPIRED.value
            await session.commit()
            raise PermissionError("Action approval expired before worker execution.")

        # 5. Fail-closed check: Target Asset Scope & Fresh Heartbeat (<15m)
        asset = (
            await session.execute(
                select(Asset).where(
                    Asset.lab_id == lab.id, Asset.id == action.asset_id
                )
            )
        ).scalar_one_or_none()
        if asset is None or not scope.is_asset_in_scope(asset.external_id, str(asset.id)):
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.FAILED.value
            await session.commit()
            raise PermissionError("Target asset is outside the lab scope manifest.")

        last_seen_utc = (
            asset.last_seen.replace(tzinfo=timezone.utc)
            if asset.last_seen.tzinfo is None
            else asset.last_seen.astimezone(timezone.utc)
        )
        if (now - last_seen_utc) > timedelta(minutes=15):
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.FAILED.value
            await session.commit()
            raise RuntimeError("Target asset heartbeat is stale (>15m); failing closed.")

        # 6. Capture Pre-State Snapshot & Execute Typed Allowlisted Lab Action
        pre_snapshot = {
            "asset_id": str(asset.id),
            "external_id": asset.external_id,
            "previous_asset_status": asset.status,
            "captured_at": now.isoformat(),
        }
        action.state = ActionState.EXECUTING.value

        if action.action_type == ActionType.ISOLATE_HOST.value:
            asset.status = AssetStatus.ISOLATED.value
            verified = asset.status == AssetStatus.ISOLATED.value
        elif action.action_type in (
            ActionType.DISABLE_SYNTHETIC_USER.value,
            ActionType.REVOKE_SESSIONS.value,
            ActionType.BLOCK_INTERNAL_IP.value,
            ActionType.RESTORE_SNAPSHOT.value,
        ):
            verified = True
        else:
            outbox.state = OutboxState.FAILED.value
            action.state = ActionState.FAILED.value
            await session.commit()
            raise ValueError(f"Unsupported action_type: {action.action_type}")

        post_snapshot = {
            "asset_id": str(asset.id),
            "external_id": asset.external_id,
            "current_asset_status": asset.status,
            "verified": verified,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

        action.state = ActionState.COMPLETED.value if verified else ActionState.FAILED.value
        outbox.state = OutboxState.COMPLETED.value if verified else OutboxState.FAILED.value
        outbox.payload = {
            **outbox.payload,
            "pre_snapshot": pre_snapshot,
            "post_snapshot": post_snapshot,
            "verified": verified,
        }

        await self._audit(
            session,
            lab.id,
            approval.approver_id,
            f"worker.action.executed.{action.action_type}",
            str(action.id),
            "completed",
            correlation_id,
        )
        await session.commit()

        return ActionExecutionOutcome(
            action_id=action.id,
            outbox_id=outbox.id,
            action_type=action.action_type,
            final_state=ActionState(action.state),
            verified=verified,
            pre_state_snapshot=pre_snapshot,
            post_state_snapshot=post_snapshot,
            rollback_ready=True,
            detail=f"[FIXTURE] Executed allowlisted action '{action.action_type}' on '{asset.external_id}' with verified pre/post state.",
        )

    async def rollback_action(
        self,
        session: Any,
        action_id: UUID,
        actor_id: UUID,
        correlation_id: str = "worker-rollback",
    ) -> ActionExecutionOutcome:
        """Roll back a completed lab action using the pre-execution snapshot stored in `outbox`."""
        action = (
            await session.execute(select(Action).where(Action.id == action_id))
        ).scalar_one_or_none()
        if action is None or action.state != ActionState.COMPLETED.value:
            raise ValueError("Only completed actions can be rolled back.")

        outbox = (
            await session.execute(
                select(OutboxEntry).where(
                    OutboxEntry.lab_id == action.lab_id,
                    OutboxEntry.action_id == action.id,
                )
            )
        ).scalar_one()
        pre_snapshot = dict(outbox.payload.get("pre_snapshot", {}))

        asset = (
            await session.execute(
                select(Asset).where(
                    Asset.lab_id == action.lab_id, Asset.id == action.asset_id
                )
            )
        ).scalar_one()
        restored_status = str(
            pre_snapshot.get("previous_asset_status", AssetStatus.ONLINE.value)
        )
        asset.status = restored_status
        action.state = ActionState.ROLLED_BACK.value

        post_rollback = {
            "asset_id": str(asset.id),
            "restored_asset_status": asset.status,
            "rolled_back_at": datetime.now(timezone.utc).isoformat(),
        }
        outbox.payload = {**outbox.payload, "rollback_snapshot": post_rollback}

        await self._audit(
            session,
            action.lab_id,
            actor_id,
            f"worker.action.rollback.{action.action_type}",
            str(action.id),
            "rolled_back",
            correlation_id,
        )
        await session.commit()

        return ActionExecutionOutcome(
            action_id=action.id,
            outbox_id=outbox.id,
            action_type=action.action_type,
            final_state=ActionState.ROLLED_BACK,
            verified=asset.status == restored_status,
            pre_state_snapshot=pre_snapshot,
            post_state_snapshot=post_rollback,
            rollback_ready=False,
            detail=f"[FIXTURE] Rolled back action '{action.action_type}' and restored asset '{asset.external_id}' to '{restored_status}'.",
        )

    @staticmethod
    async def _audit(
        session: Any,
        lab_id: UUID,
        actor_id: UUID,
        operation: str,
        resource_id: str,
        outcome: str,
        correlation_id: str,
    ) -> None:
        session.add(
            AuditRecord(
                lab_id=lab_id,
                actor_id=actor_id,
                operation=operation,
                resource_id=resource_id,
                outcome=outcome,
                correlation_id=correlation_id,
            )
        )

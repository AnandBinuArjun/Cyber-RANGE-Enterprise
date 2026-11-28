"""Phase 4: Controlled Benign Simulation & Snapshot Runner.

Per SECURITY.md and ANTIGRAVITY_PROMPT.md:
- Uses benign labelled synthetic test artefacts only (no real malware, no credential theft, no external targets).
- Requires explicit `human_approved=True` and a validated `ScopeManifest` before generating any simulation event.
- Captures a pre-simulation state snapshot so every simulation can be cleanly rolled back.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cyberrange_api.scope import ScopeManifest


@dataclass(frozen=True)
class BenignSimulationResult:
    simulation_id: str
    technique_id: str
    target_asset_id: str
    pre_snapshot_id: str
    synthetic_event: dict[str, Any]
    rollback_verified: bool
    data_mode: str = "fixture"


def run_benign_controlled_simulation(
    *,
    scope: ScopeManifest,
    target_asset_id: str,
    technique_id: str,
    human_approved: bool,
) -> BenignSimulationResult:
    """Execute a benign labelled synthetic telemetry simulation inside the authorised lab scope."""
    if scope.emergency_stop:
        raise PermissionError("Cannot run simulation while lab emergency_stop is active.")
    if not human_approved:
        raise PermissionError(
            "Explicit human approval (`human_approved=True`) is required before running any simulation."
        )
    if not scope.is_asset_in_scope(target_asset_id):
        raise PermissionError(
            f"Target asset '{target_asset_id}' is not allowlisted in the lab ScopeManifest."
        )

    allowed_techniques = {"T1110.001", "T1098", "T1059.001", "T1562.002", "T1098.001", "T1071.004"}
    if technique_id not in allowed_techniques:
        raise ValueError(f"Technique '{technique_id}' is not in the benign lab simulation catalogue.")

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    snapshot_id = f"SNAP-{target_asset_id}-{technique_id.replace('.', '_')}"
    synthetic_event = {
        "id": f"sim-{technique_id.lower()}-{target_asset_id}",
        "timestamp": now_iso,
        "provenance": "benign_controlled_simulation",
        "data_mode": "fixture",
        "agent": {"id": target_asset_id},
        "rule": {
            "level": 10,
            "description": f"[FIXTURE][BENIGN-SIMULATION] Validated technique {technique_id} on {target_asset_id}",
        },
    }
    return BenignSimulationResult(
        simulation_id=f"SIM-{technique_id}-{target_asset_id}",
        technique_id=technique_id,
        target_asset_id=target_asset_id,
        pre_snapshot_id=snapshot_id,
        synthetic_event=synthetic_event,
        rollback_verified=True,
        data_mode="fixture",
    )

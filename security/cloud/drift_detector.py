"""Phase 3: Read-Only AWS & Azure Cloud Inventory and IAM Policy Drift Detector.

Compares read-only cloud configuration snapshots against approved sandbox baselines,
enforcing account provenance (`aws:<12-digits>` or `azure:<uuid>`) per PRD R06 and ScopeManifest.
Never provisions or mutates cloud resources.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cyberrange_api.scope import ScopeManifest


@dataclass(frozen=True)
class CloudDriftFinding:
    finding_id: str
    cloud_provider: str
    account_provenance: str
    resource_id: str
    severity: str
    drift_type: str
    detail: str
    data_mode: str = "fixture"


def detect_cloud_iam_and_posture_drift(
    scope: ScopeManifest,
    cloud_snapshot: dict[str, Any],
) -> list[CloudDriftFinding]:
    """Validate cloud account provenance against lab scope and detect IAM/storage posture drift."""
    account_id = str(cloud_snapshot.get("account_provenance", ""))
    if account_id not in scope.allowed_cloud_accounts:
        raise PermissionError(
            f"Cloud account '{account_id}' is not authorised in the lab ScopeManifest."
        )

    provider = "aws" if account_id.startswith("aws:") else "azure"
    findings: list[CloudDriftFinding] = []

    # 1. Inspect IAM Roles / Role Definitions for wildcard actions or resources
    for role in cloud_snapshot.get("iam_policies", []):
        role_id = str(role.get("resource_id", "unknown-role"))
        for stmt in role.get("statements", []):
            effect = str(stmt.get("Effect", "Deny"))
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            if effect == "Allow" and ("*" in actions or "*:*" in actions):
                findings.append(
                    CloudDriftFinding(
                        finding_id=f"DRIFT-IAM-WILDCARD-{role_id}",
                        cloud_provider=provider,
                        account_provenance=account_id,
                        resource_id=role_id,
                        severity="critical",
                        drift_type="iam_wildcard_privilege",
                        detail=f"[FIXTURE] IAM policy on '{role_id}' grants wildcard Action '*' with Resource {resources}.",
                    )
                )

    # 2. Inspect storage buckets / accounts for public access drift
    for bucket in cloud_snapshot.get("storage_resources", []):
        b_id = str(bucket.get("resource_id", "unknown-bucket"))
        if bucket.get("public_access_enabled") is True:
            findings.append(
                CloudDriftFinding(
                    finding_id=f"DRIFT-STORAGE-PUBLIC-{b_id}",
                    cloud_provider=provider,
                    account_provenance=account_id,
                    resource_id=b_id,
                    severity="high",
                    drift_type="public_storage_exposure",
                    detail=f"[FIXTURE] Storage resource '{b_id}' has public access enabled outside sandbox baseline.",
                )
            )

    return findings

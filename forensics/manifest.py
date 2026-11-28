"""Phase 2: Forensic Evidence Manifest Verification, Chain of Custody, and Investigation Report Exporter.

Strictly follows INVESTIGATION_TEMPLATE.md, DATABASE_SCHEMA.md, and SECURITY.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any
from uuid import UUID

SHA256_REGEX = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class EvidenceManifestItem:
    evidence_id: str
    storage_key: str
    sha256: str
    size_bytes: int
    acquired_at: str
    collector_id: str


@dataclass(frozen=True)
class CustodyRecordItem:
    actor_id: str
    action: str
    occurred_at: str


def verify_evidence_integrity(content: bytes, expected_sha256: str) -> bool:
    """Cryptographically verify evidence bytes against a 64-char hex SHA-256 manifest digest."""
    if not SHA256_REGEX.match(expected_sha256):
        raise ValueError("Expected SHA-256 digest must be exactly 64 lowercase hex characters.")
    actual = hashlib.sha256(content).hexdigest()
    return actual == expected_sha256


def build_signed_evidence_manifest(
    case_id: UUID,
    lab_id: UUID,
    evidence_items: list[EvidenceManifestItem],
    custody_history: list[CustodyRecordItem],
) -> dict[str, Any]:
    """Produce a deterministic JSON evidence manifest with root integrity hash."""
    body = {
        "case_id": str(case_id),
        "lab_id": str(lab_id),
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "evidence": [
            {
                "evidence_id": item.evidence_id,
                "storage_key": item.storage_key,
                "sha256": item.sha256,
                "size_bytes": item.size_bytes,
                "acquired_at": item.acquired_at,
                "collector_id": item.collector_id,
            }
            for item in evidence_items
        ],
        "custody": [
            {
                "actor_id": c.actor_id,
                "action": c.action,
                "occurred_at": c.occurred_at,
            }
            for c in custody_history
        ],
    }
    canonical = json.dumps(body["evidence"], sort_keys=True, separators=(",", ":"))
    body["manifest_root_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return body


def render_investigation_report_markdown(
    *,
    case_id: str,
    date_utc: str,
    analyst: str,
    lab_scope: str,
    commit_sha: str,
    executive_summary: str,
    alert_source: str,
    rule_key: str,
    event_ids: list[str],
    evidence_items: list[EvidenceManifestItem],
    custody_history: list[CustodyRecordItem],
    timeline_notes: list[str],
    attack_techniques: list[str],
    limitations: str,
    response_summary: str,
    lessons_learned: str,
) -> str:
    """Render an investigation report strictly matching INVESTIGATION_TEMPLATE.md headings."""
    ev_lines = "\n".join(
        f"- `{e.evidence_id}` | SHA-256: `{e.sha256}` | Size: {e.size_bytes} bytes | Acquired: `{e.acquired_at}`"
        for e in evidence_items
    ) or "- None recorded"
    custody_lines = "\n".join(
        f"- `{c.occurred_at}` | Actor: `{c.actor_id}` | Action: `{c.action}`"
        for c in custody_history
    ) or "- None recorded"
    timeline_lines = "\n".join(f"- {note}" for note in timeline_notes) or "- None recorded"
    attack_str = ", ".join(attack_techniques) if attack_techniques else "None (insufficient evidence)"
    events_str = ", ".join(event_ids) if event_ids else "None"

    return f"""# Investigation report template
{case_id} / {date_utc} / {analyst} / {lab_scope} / {commit_sha}
## Executive summary
{executive_summary}
## Alert and evidence
- Source: {alert_source}
- Rule: {rule_key}
- Event IDs: {events_str}
- Evidence Manifest:
{ev_lines}
- Custody History:
{custody_lines}
## Timeline and analysis
{timeline_lines}
- ATT&CK Mapping: {attack_str}
- Limitations: {limitations}
## Response
{response_summary}
## Lessons
{lessons_learned}
"""

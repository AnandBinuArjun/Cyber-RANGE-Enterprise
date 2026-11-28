"""Phase 2: Deterministic Detection Rule Evaluator, Fixture Runner, and Metrics Calculator.

Supports structured Sigma selection criteria:
- exact match (`field: value`)
- list membership (`field_in: [v1, v2]`)
- numeric threshold (`field_gte: number`)
- substring match (`field_contains_any: [s1, s2]`)
Computes precision, recall, true/false positives/negatives, and records results into `detection_tests`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import yaml

from cyberrange_api.models import DetectionTestRun, Rule


@dataclass(frozen=True)
class DetectionFixtureCase:
    fixture_id: str
    rule_key: str
    expected_match: bool
    event_payload: dict[str, Any]
    description: str


@dataclass(frozen=True)
class RuleEvaluationMetrics:
    rule_key: str
    version: str
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    sample_size: int
    commit_sha: str


# Explicitly labelled positive and negative fixture catalogue for the initial 6 rules
LABELLED_DETECTION_FIXTURES: list[DetectionFixtureCase] = [
    DetectionFixtureCase(
        fixture_id="FIXTURE-POS-WIN-4625",
        rule_key="WIN-AUTH-4625",
        expected_match=True,
        event_payload={
            "EventID": 4625,
            "TargetUserName": "svc_sql_test",
            "IpAddress": "10.77.30.15",
            "FailedCount": 8,
        },
        description="[FIXTURE] Synthetic repeated failed logon (8 attempts in 5m)",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-NEG-WIN-4625",
        rule_key="WIN-AUTH-4625",
        expected_match=False,
        event_payload={
            "EventID": 4625,
            "TargetUserName": "analyst_01",
            "IpAddress": "10.77.30.11",
            "FailedCount": 1,
        },
        description="[FIXTURE] Single benign password typo below threshold",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-POS-WIN-4728",
        rule_key="WIN-IAM-4728",
        expected_match=True,
        event_payload={
            "EventID": 4728,
            "TargetUserName": "Domain Admins",
            "MemberName": "CN=temp_contractor,OU=LabUsers,DC=lab,DC=example,DC=test",
        },
        description="[FIXTURE] Approved synthetic addition to Domain Admins",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-NEG-WIN-4728",
        rule_key="WIN-IAM-4728",
        expected_match=False,
        event_payload={
            "EventID": 4728,
            "TargetUserName": "Helpdesk Readers",
            "MemberName": "CN=helpdesk_01,OU=LabUsers,DC=lab,DC=example,DC=test",
        },
        description="[FIXTURE] Ordinary non-privileged group membership change",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-POS-WIN-4104",
        rule_key="WIN-EXEC-4104",
        expected_match=True,
        event_payload={
            "EventID": 4104,
            "ScriptBlockText": "powershell.exe -NoP -EncodedCommand FIXTURE_BENIGN_ENCODED_MARKER",
        },
        description="[FIXTURE] Benign labelled encoded PowerShell script block",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-NEG-WIN-4104",
        rule_key="WIN-EXEC-4104",
        expected_match=False,
        event_payload={
            "EventID": 4104,
            "ScriptBlockText": "Get-Service -Name WinDefend | Select-Object Status",
        },
        description="[FIXTURE] Normal administrative Get-Service check",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-POS-WIN-4719",
        rule_key="WIN-AUDIT-4719",
        expected_match=True,
        event_payload={
            "EventID": 4719,
            "CategoryId": "%%8273",
            "AuditPolicyChanges": "%%8448 (Success Removed), %%8450 (Failure Removed)",
        },
        description="[FIXTURE] Synthetic audit policy removal event",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-NEG-WIN-4719",
        rule_key="WIN-AUDIT-4719",
        expected_match=False,
        event_payload={
            "EventID": 4719,
            "CategoryId": "%%8273",
            "AuditPolicyChanges": "%%8449 (Success Added), %%8451 (Failure Added)",
        },
        description="[FIXTURE] Hardening baseline enabling audit policy",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-POS-CLOUD-IAM",
        rule_key="CLOUD-IAM-DRIFT",
        expected_match=True,
        event_payload={
            "eventName": "PutRolePolicy",
            "policyEffect": "Allow",
            "wildcardAction": True,
        },
        description="[FIXTURE] Synthetic IAM role policy drift introducing Action:*",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-NEG-CLOUD-IAM",
        rule_key="CLOUD-IAM-DRIFT",
        expected_match=False,
        event_payload={
            "eventName": "PutRolePolicy",
            "policyEffect": "Allow",
            "wildcardAction": False,
        },
        description="[FIXTURE] Least-privilege scoped read-only IAM policy update",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-POS-ZEEK-DNS",
        rule_key="NET-ZEEK-DNS",
        expected_match=True,
        event_payload={
            "id_orig_h": "10.77.30.22",
            "query": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6.c2.lab.example.test",
            "query_count_1m": 185,
            "max_label_len": 52,
        },
        description="[FIXTURE] Synthetic high-volume long-label internal DNS beacon fixture",
    ),
    DetectionFixtureCase(
        fixture_id="FIXTURE-NEG-ZEEK-DNS",
        rule_key="NET-ZEEK-DNS",
        expected_match=False,
        event_payload={
            "id_orig_h": "10.77.30.10",
            "query": "dc01.lab.example.test",
            "query_count_1m": 12,
            "max_label_len": 4,
        },
        description="[FIXTURE] Normal internal Active Directory DNS lookup",
    ),
]


def evaluate_sigma_selection(definition: dict[str, Any], event_payload: dict[str, Any]) -> bool:
    """Evaluate a Sigma rule definition's required_fields and selection block against an event."""
    required_fields = definition.get("required_fields", [])
    for req in required_fields:
        if req not in event_payload:
            return False

    selection = definition.get("detection", {}).get("selection", {})
    if not selection:
        return False

    for key, expected in selection.items():
        if key.endswith("_gte"):
            field_name = key.removesuffix("_gte")
            val = event_payload.get(field_name)
            if not isinstance(val, (int, float)) or val < float(expected):
                return False
        elif key.endswith("_in"):
            field_name = key.removesuffix("_in")
            val = event_payload.get(field_name)
            if val not in expected:
                return False
        elif key.endswith("_contains_any"):
            field_name = key.removesuffix("_contains_any")
            val = str(event_payload.get(field_name, ""))
            if not any(str(sub).lower() in val.lower() for sub in expected):
                return False
        else:
            if event_payload.get(key) != expected:
                return False
    return True


def load_all_detection_fixtures() -> list[DetectionFixtureCase]:
    """Load the complete 100-fixture catalogue (`detections/fixtures_catalogue_100.json`) or fallback to built-in 12."""
    import json

    repo_root = Path(__file__).resolve().parents[4]
    json_path = repo_root / "detections" / "fixtures_catalogue_100.json"
    if json_path.exists():
        raw_list = json.loads(json_path.read_text(encoding="utf-8"))
        return [
            DetectionFixtureCase(
                fixture_id=str(item["fixture_id"]),
                rule_key=str(item["rule_key"]),
                expected_match=bool(item["expected_match"]),
                event_payload=dict(item["event_payload"]),
                description=str(item["description"]),
            )
            for item in raw_list
        ]
    return LABELLED_DETECTION_FIXTURES


def load_sigma_catalogue_from_disk(sigma_dir: Path) -> list[dict[str, Any]]:
    """Load all versioned Sigma YAML rules from `detections/sigma/*.yml` (converting dates to ISO strings)."""
    import json

    rules: list[dict[str, Any]] = []
    for path in sorted(sigma_dir.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "rule_key" in data:
            normalized = json.loads(json.dumps(data, default=str))
            rules.append(normalized)
    return rules


async def run_rule_fixtures_and_record(
    session: Any,
    lab_id: UUID,
    rule_obj: Rule,
    fixtures: list[DetectionFixtureCase],
    commit_sha: str = "phase2-verified-sha",
) -> RuleEvaluationMetrics:
    """Run all matching positive/negative fixtures for `rule_obj` and persist `DetectionTestRun` records."""
    tp = fp = tn = fn = 0
    now = datetime.now(timezone.utc)
    relevant = [f for f in fixtures if f.rule_key == rule_obj.rule_key]

    for fix in relevant:
        matched = evaluate_sigma_selection(rule_obj.definition, fix.event_payload)
        if fix.expected_match and matched:
            tp += 1
        elif not fix.expected_match and matched:
            fp += 1
        elif not fix.expected_match and not matched:
            tn += 1
        else:
            fn += 1

        test_record = DetectionTestRun(
            lab_id=lab_id,
            rule_id=rule_obj.id,
            fixture_ref=fix.fixture_id,
            expected="match" if fix.expected_match else "no_match",
            actual="match" if matched else "no_match",
            tested_at=now,
            commit_sha=commit_sha,
        )
        session.add(test_record)

    await session.commit()
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    return RuleEvaluationMetrics(
        rule_key=rule_obj.rule_key,
        version=rule_obj.version,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        sample_size=len(relevant),
        commit_sha=commit_sha,
    )

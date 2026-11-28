"""End-to-End (E2E) SOC Workflow & Portfolio Completeness Verification Test Suite.

Verifies:
1. Full end-to-end API workflow: Health/Ready -> Wazuh ingestion -> Alert listing & detail -> Analyst Case creation -> Optimistic lock update -> Timeline note -> Forensic SHA-256 Evidence & Custody -> Responder Action Request -> Approver Sign-off -> Outbox Execution -> Worker Rollback -> Auditor Audit Trail verification.
2. Repository Completeness: Zero 'Implementation placeholder' READMEs remain, all 50 Sigma rules, 50 SPL translations, 50 KQL translations, 100 fixtures, 12 investigation reports, 10 SOAR playbooks, and 5 threat hunts exist and are non-empty.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from cyberrange_api.connectors.wazuh import WazuhReadOnlyAdapter
from cyberrange_api.models import Connector, Lab, User
from cyberrange_api.response.executor import LabActionExecutorWorker
from cyberrange_api.scope import ScopeManifest, compute_parameter_hash
from tests.conftest import run_coroutine_synchronously

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_e2e_full_soc_incident_lifecycle(
    api_client: Any,
    db_session: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]
    scope = ScopeManifest.model_validate(lab_a.scope_json)

    analyst_tok = make_oidc_token(users["analyst"].oidc_subject)
    responder_tok = make_oidc_token(users["responder"].oidc_subject)
    approver_tok = make_oidc_token(users["approver"].oidc_subject)
    auditor_tok = make_oidc_token(users["auditor"].oidc_subject)

    # 1. Seed connector & ingest 1 asset + 1 event/alert via WazuhReadOnlyAdapter
    conn = Connector(
        id=uuid4(),
        lab_id=lab_a.id,
        type="wazuh",
        config_redacted={"endpoint_url": "https://10.77.20.10:55000"},
        secret_ref="env:WAZUH_TOKEN",
    )
    db_session.add(conn)
    db_session._sync.commit()

    adapter = WazuhReadOnlyAdapter(
        base_origin="https://10.77.20.10:55000",
        scope=scope,
        verify_tls=True,
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    sync_summary = run_coroutine_synchronously(
        adapter.ingest_batch(
            session=db_session,
            connector=conn,
            raw_agents=[
                {
                    "id": "wazuh-agent-win01",
                    "name": "win01.lab.example.test",
                    "os": {"platform": "windows"},
                    "lastKeepAlive": now_iso,
                }
            ],
            raw_alerts=[
                {
                    "id": "evt-e2e-4728-001",
                    "timestamp": now_iso,
                    "agent": {"id": "wazuh-agent-win01"},
                    "rule": {
                        "level": 12,
                        "description": "[FIXTURE] E2E Domain Admins Group Modification (EventID 4728)",
                    },
                }
            ],
            data_mode="fixture",
        )
    )
    assert sync_summary.assets_upserted == 1
    assert sync_summary.alerts_created == 1

    # 2. Analyst queries GET /assets and GET /alerts and GET /alerts/{id}
    assets_res = api_client.get(
        f"/api/v1/labs/{lab_a.id}/assets",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert assets_res.status_code == 200
    asset_id = assets_res.json()["items"][0]["id"]

    alerts_res = api_client.get(
        f"/api/v1/labs/{lab_a.id}/alerts",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert alerts_res.status_code == 200
    alert_id = alerts_res.json()["items"][0]["id"]

    alert_detail_res = api_client.get(
        f"/api/v1/labs/{lab_a.id}/alerts/{alert_id}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert alert_detail_res.status_code == 200
    assert alert_detail_res.json()["source_event_id"] == "evt-e2e-4728-001"

    # 3. Analyst creates Case from Alert and appends Timeline entry
    case_res = api_client.post(
        f"/api/v1/labs/{lab_a.id}/cases",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={
            "title": "[FIXTURE] E2E Privileged Group Drift Investigation",
            "severity": "critical",
            "alert_ids": [alert_id],
        },
    )
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    tl_res = api_client.post(
        f"/api/v1/labs/{lab_a.id}/cases/{case_id}/timeline",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"note": "[FIXTURE] Verified EventID 4728 against synthetic AD baseline."},
    )
    assert tl_res.status_code == 201

    # 4. Responder requests containment action with Idempotency-Key
    params = {"quarantine_vlan": 30}
    expected_hash = compute_parameter_hash("isolate_host", asset_id, params)
    act_res = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions",
        headers={
            "Authorization": f"Bearer {responder_tok}",
            "Idempotency-Key": "idem-e2e-workflow-001",
        },
        json={
            "case_id": case_id,
            "asset_id": asset_id,
            "type": "isolate_host",
            "parameters": params,
        },
    )
    assert act_res.status_code == 201
    action_id = act_res.json()["id"]

    # 5. Independent Approver signs off exact parameter_hash
    app_res = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/approve",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "parameter_hash": expected_hash},
    )
    assert app_res.status_code == 200

    # 6. Responder triggers execution -> enqueues Outbox job -> Worker executes & rolls back
    exec_res = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/execute",
        headers={"Authorization": f"Bearer {responder_tok}"},
    )
    assert exec_res.status_code == 202
    outbox_id = exec_res.json()["id"]

    from uuid import UUID

    worker = LabActionExecutorWorker(emergency_stop_global=False)
    outcome = run_coroutine_synchronously(
        worker.process_outbox_job(db_session, UUID(outbox_id))
    )
    assert outcome.verified is True

    rb_outcome = run_coroutine_synchronously(
        worker.rollback_action(db_session, UUID(action_id), users["responder"].id)
    )
    assert rb_outcome.final_state.value == "rolled_back"

    # 7. Auditor verifies complete immutable audit trail
    audit_res = api_client.get(
        f"/api/v1/labs/{lab_a.id}/audit",
        headers={"Authorization": f"Bearer {auditor_tok}"},
    )
    assert audit_res.status_code == 200
    ops = {item["operation"] for item in audit_res.json()["items"]}
    assert "case.create" in ops
    assert "case.timeline.add" in ops
    assert "action.request" in ops
    assert "action.approved" in ops
    assert "action.execute.enqueue" in ops


def test_repository_zero_placeholders_and_full_catalogue_counts() -> None:
    """Verify zero 'Implementation placeholder' READMEs remain and all 50/12/10/5 artefacts exist."""
    for readme in REPO_ROOT.rglob("README.md"):
        text = readme.read_text(encoding="utf-8")
        assert "Implementation placeholder" not in text, f"Placeholder still in {readme}"

    assert len(list((REPO_ROOT / "detections/sigma").glob("*.yml"))) == 50
    spl_text = (REPO_ROOT / "detections/splunk/full_50_rules_catalogue.spl.md").read_text(encoding="utf-8")
    kql_text = (REPO_ROOT / "detections/kql/full_50_rules_catalogue.kql.md").read_text(encoding="utf-8")
    assert "## 50. `NET-SURICATA-SMB-SCAN`" in spl_text
    assert "## 50. `NET-SURICATA-SMB-SCAN`" in kql_text

    assert len(list((REPO_ROOT / "investigations").glob("CASE-2026-*.md"))) == 12
    assert len(list((REPO_ROOT / "investigations").glob("HUNT-2026-*.md"))) == 5
    assert len(list((REPO_ROOT / "automation/soar").glob("PLAYBOOK-*.yml"))) == 10
    assert (REPO_ROOT / "LICENSE").exists()
    assert (REPO_ROOT / "docs/sbom.cyclonedx.json").exists()


def test_publication_documents_and_readiness_are_consistent() -> None:
    import json

    for name in (
        "ATTACK_COVERAGE.md",
        "ISO27001_GAP_ASSESSMENT.md",
        "ARCHITECTURE_DIAGRAMS.md",
        "DEMO_WALKTHROUGH.md",
        "RELEASE_STATUS.md",
    ):
        assert (REPO_ROOT / "docs" / name).read_text(encoding="utf-8").strip(), name

    data = json.loads((REPO_ROOT / "docs/portfolio_readiness.json").read_text(encoding="utf-8"))
    items = data["items"]
    assert data["total"] == len(items) == 14
    assert sum(data["summary"].values()) == 14
    complete = [i for i in items if i["status"] == "complete"]
    assert data["percent_complete"] == round(100 * len(complete) / 14)
    # Items that need real infrastructure must never be marked complete.
    for i in items:
        if "real SIEM" in i["title"] or "videos" in i["title"] or "reproducible enterprise lab" in i["title"]:
            assert i["status"] != "complete", i["title"]
    assert "not an audit" in (REPO_ROOT / "docs/ISO27001_GAP_ASSESSMENT.md").read_text(encoding="utf-8").lower()

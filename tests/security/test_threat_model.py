"""Security & threat model tests verifying all controls in SECURITY.md and TESTING.md:
- Cross-lab IDOR isolation
- No self-approval (separation of duties)
- Parameter hash binding & tampering rejection
- Expired approval fail-closed
- Replay / Idempotency-Key conflict detection
- Command injection parameter rejection
- Optimistic concurrency 409 conflict on cases
- Evidence SHA-256 verification and append-only custody trail
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Callable
from uuid import UUID, uuid4

from sqlalchemy import select

from cyberrange_api.models import (
    Action,
    Asset,
    Case,
    Connector,
    CustodyEvent,
    Evidence,
    Lab,
    LabRole,
    Membership,
    User,
)
from cyberrange_api.scope import compute_parameter_hash


def test_cross_lab_idor_blocked(
    api_client: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    """User authorised in Lab B must receive 403 Forbidden when accessing Lab A resources."""
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]

    beta_token = make_oidc_token(users["beta_analyst"].oidc_subject)
    resp = api_client.get(
        f"/api/v1/labs/{lab_a.id}/assets",
        headers={"Authorization": f"Bearer {beta_token}"},
    )
    assert resp.status_code == 403
    assert resp.headers["content-type"].startswith("application/problem+json")


def test_action_safety_lifecycle_self_approval_replay_and_expiry(
    api_client: Any,
    db_session: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    """Verify preview/request -> idempotency -> no self-approval -> hash binding -> expiry -> execution."""
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]

    asset = Asset(
        id=uuid4(),
        lab_id=lab_a.id,
        external_id="wazuh-agent-win01",
        hostname="win01.lab.example.test",
        platform="windows",
        last_seen=datetime.now(timezone.utc),
        status="online",
    )
    unlisted_asset = Asset(
        id=uuid4(),
        lab_id=lab_a.id,
        external_id="unauthorised-shadow-host",
        hostname="shadow.lab.example.test",
        platform="linux",
        last_seen=datetime.now(timezone.utc),
        status="online",
    )
    case_obj = Case(
        id=uuid4(),
        lab_id=lab_a.id,
        title="FIXTURE Containment Case",
        severity="high",
        status="open",
        owner_id=users["analyst"].id,
    )
    db_session.add_all([asset, unlisted_asset, case_obj])
    db_session._sync.commit()

    responder_tok = make_oidc_token(users["responder"].oidc_subject)
    approver_tok = make_oidc_token(users["approver"].oidc_subject)

    # 1. Command injection keys in parameters must be rejected (422)
    inj_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions",
        headers={
            "Authorization": f"Bearer {responder_tok}",
            "Idempotency-Key": "idem-inj-0001",
        },
        json={
            "case_id": str(case_obj.id),
            "asset_id": str(asset.id),
            "type": "isolate_host",
            "parameters": {"powershell": "Invoke-Expression evil"},
        },
    )
    assert inj_resp.status_code == 422

    # 2. Action targeting asset outside lab scope manifest must fail closed (403)
    out_of_scope_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions",
        headers={
            "Authorization": f"Bearer {responder_tok}",
            "Idempotency-Key": "idem-oos-0001",
        },
        json={
            "case_id": str(case_obj.id),
            "asset_id": str(unlisted_asset.id),
            "type": "isolate_host",
            "parameters": {"vlan": 30},
        },
    )
    assert out_of_scope_resp.status_code == 403

    # 3. Valid action request with Idempotency-Key succeeds (201)
    req_payload = {
        "case_id": str(case_obj.id),
        "asset_id": str(asset.id),
        "type": "isolate_host",
        "parameters": {"isolation_policy": "quarantine_vlan_30"},
    }
    act_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions",
        headers={
            "Authorization": f"Bearer {responder_tok}",
            "Idempotency-Key": "idem-valid-0001",
        },
        json=req_payload,
    )
    assert act_resp.status_code == 201
    action_data = act_resp.json()
    action_id = action_data["id"]
    expected_hash = compute_parameter_hash(
        "isolate_host", str(asset.id), {"isolation_policy": "quarantine_vlan_30"}
    )
    assert action_data["parameter_hash"] == expected_hash

    # 4. Replay with same Idempotency-Key but mutated parameters -> 409 Conflict
    replay_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions",
        headers={
            "Authorization": f"Bearer {responder_tok}",
            "Idempotency-Key": "idem-valid-0001",
        },
        json={
            "case_id": str(case_obj.id),
            "asset_id": str(asset.id),
            "type": "isolate_host",
            "parameters": {"isolation_policy": "DIFFERENT_TAMPERED_POLICY"},
        },
    )
    assert replay_resp.status_code == 409

    # 5. Executing before approval -> 409 Conflict
    early_exec = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/execute",
        headers={"Authorization": f"Bearer {responder_tok}"},
    )
    assert early_exec.status_code == 409

    # 6. Self-approval attempt -> 403
    membership = db_session._sync.execute(
        select(Membership).where(
            Membership.lab_id == lab_a.id,
            Membership.user_id == users["responder"].id,
        )
    ).scalar_one()
    membership.role = LabRole.APPROVER.value
    db_session._sync.commit()

    self_approve_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/approve",
        headers={"Authorization": f"Bearer {responder_tok}"},
        json={"decision": "approved", "parameter_hash": expected_hash},
    )
    assert self_approve_resp.status_code == 403
    assert "Self-Approval" in self_approve_resp.json()["title"]

    membership.role = LabRole.RESPONDER.value
    db_session._sync.commit()

    # 7. Independent approver with wrong parameter_hash -> 409 Conflict
    tampered_hash_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/approve",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "parameter_hash": "a" * 64},
    )
    assert tampered_hash_resp.status_code == 409

    # 8. Independent approver with exact parameter_hash -> 200 Approved
    approve_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/approve",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "parameter_hash": expected_hash},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["state"] == "approved"

    # 9. Execute approved action with fresh asset heartbeat -> 202 Queued
    exec_resp = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{action_id}/execute",
        headers={"Authorization": f"Bearer {responder_tok}"},
    )
    assert exec_resp.status_code == 202
    job_id = exec_resp.json()["id"]

    job_resp = api_client.get(
        f"/api/v1/labs/{lab_a.id}/jobs/{job_id}",
        headers={"Authorization": f"Bearer {responder_tok}"},
    )
    assert job_resp.status_code == 200
    assert job_resp.json()["state"] == "pending"

    # 10. Expired approval fail-closed check
    expired_action = Action(
        id=uuid4(),
        lab_id=lab_a.id,
        case_id=case_obj.id,
        asset_id=asset.id,
        action_type="revoke_sessions",
        parameters={"target_user": "synthetic_user_01"},
        parameter_hash=compute_parameter_hash(
            "revoke_sessions", str(asset.id), {"target_user": "synthetic_user_01"}
        ),
        state="pending_approval",
        requested_by=users["responder"].id,
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        idempotency_key="idem-expired-0002",
    )
    db_session.add(expired_action)
    db_session._sync.commit()

    exp_approve = api_client.post(
        f"/api/v1/labs/{lab_a.id}/actions/{expired_action.id}/approve",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "parameter_hash": expired_action.parameter_hash},
    )
    assert exp_approve.status_code == 409
    assert "Expired" in exp_approve.json()["title"]


def test_ssrf_blocked_on_connector_sync(
    api_client: Any,
    db_session: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    """Connector configured with non-allowlisted egress URL must fail closed (403) on sync."""
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]

    bad_conn = Connector(
        id=uuid4(),
        lab_id=lab_a.id,
        type="wazuh",
        config_redacted={"endpoint_url": "https://169.254.169.254/latest/meta-data/"},
        secret_ref="env:WAZUH_API_TOKEN",
    )
    good_conn = Connector(
        id=uuid4(),
        lab_id=lab_a.id,
        type="wazuh",
        config_redacted={"endpoint_url": "https://10.77.20.10:55000/agents"},
        secret_ref="env:WAZUH_API_TOKEN",
    )
    db_session.add_all([bad_conn, good_conn])
    db_session._sync.commit()

    admin_tok = make_oidc_token(users["admin"].oidc_subject)

    r_bad = api_client.post(
        f"/api/v1/labs/{lab_a.id}/connectors/{bad_conn.id}/sync",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert r_bad.status_code == 403
    assert "SSRF" in r_bad.json()["title"]

    r_good = api_client.post(
        f"/api/v1/labs/{lab_a.id}/connectors/{good_conn.id}/sync",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert r_good.status_code == 202


def test_case_optimistic_concurrency_and_evidence_sha256_custody(
    api_client: Any,
    db_session: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    """Verify case version conflict (409) and SHA-256 evidence manifest + custody log."""
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]

    analyst_tok = make_oidc_token(users["analyst"].oidc_subject)
    auditor_tok = make_oidc_token(users["auditor"].oidc_subject)

    create_res = api_client.post(
        f"/api/v1/labs/{lab_a.id}/cases",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"title": "FIXTURE Forensic Custody Case", "severity": "medium", "alert_ids": []},
    )
    assert create_res.status_code == 201
    case_id = create_res.json()["id"]

    # Update with version=1 -> succeeds and increments version to 2
    patch_ok = api_client.patch(
        f"/api/v1/labs/{lab_a.id}/cases/{case_id}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"status": "investigating", "version": 1},
    )
    assert patch_ok.status_code == 200
    assert patch_ok.json()["version"] == 2

    # Replay stale version=1 -> 409 State Conflict
    patch_stale = api_client.patch(
        f"/api/v1/labs/{lab_a.id}/cases/{case_id}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"status": "closed", "version": 1},
    )
    assert patch_stale.status_code == 409

    # Create SHA-256 verified evidence manifest and custody entry
    artefact_bytes = b"FIXTURE_BENIGN_SYSMON_EVENT_LOG_SAMPLE_4625"
    expected_sha256 = hashlib.sha256(artefact_bytes).hexdigest()

    ev = Evidence(
        id=uuid4(),
        lab_id=lab_a.id,
        case_id=UUID(case_id),
        storage_key=f"labs/{lab_a.id}/cases/{case_id}/{expected_sha256}_sysmon_fixture.log",
        sha256=expected_sha256,
        size_bytes=len(artefact_bytes),
        collector_id=users["analyst"].id,
    )
    db_session.add(ev)
    db_session._sync.flush()
    db_session.add(
        CustodyEvent(
            lab_id=lab_a.id,
            evidence_id=ev.id,
            actor_id=users["analyst"].id,
            action="acquired:synthetic_sysmon_capture",
        )
    )
    db_session._sync.commit()

    # Auditor retrieves evidence manifest via API -> appends second custody event
    aud_ev_res = api_client.get(
        f"/api/v1/labs/{lab_a.id}/evidence/{ev.id}",
        headers={"Authorization": f"Bearer {auditor_tok}"},
    )
    assert aud_ev_res.status_code == 200
    assert aud_ev_res.json()["sha256"] == expected_sha256

    custody_rows = list(
        db_session._sync.execute(
            select(CustodyEvent).where(CustodyEvent.evidence_id == ev.id)
        )
        .scalars()
        .all()
    )
    assert len(custody_rows) == 2

"""Comprehensive automated verification tests for Phases 1 through 5:
- Phase 1: Wazuh read-only TLS adapter, pagination, retries, checkpointing, deduplication, and real benign Windows Event Log ingestion end-to-end into Case creation
- Phase 2: Versioned Sigma/SPL/KQL/YARA catalogue, fixture runner precision/recall metrics, SHA-256 evidence manifest verification, and INVESTIGATION_TEMPLATE.md Markdown export
- Phase 3: Active Directory synthetic lifecycle & Entra ID P2 license boundary audit, Zeek/Suricata network telemetry correlation, and read-only AWS/Azure IAM drift detection
- Phase 4: LabActionExecutorWorker independent scope/approval/hash/heartbeat recheck, execution, rollback, benign controlled simulation guardrails, and external adapter contracts (Splunk, Sentinel, TheHive, Shuffle, MISP, Portfolio)
- Phase 5: Compliance evidence mappings (ISO 27001, NIST, NCSC CAF, Cyber Essentials) with non-certification disclaimer, CycloneDX 1.5 SBOM generation, and database + evidence backup/restore verification
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
from typing import Any
from uuid import uuid4

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from automation.python.sbom_and_backup import (
    generate_cyclonedx_sbom,
    verify_database_and_evidence_backup_restore,
)
from compliance.mappings import NON_CERTIFICATION_DISCLAIMER, get_compliance_report
from cyberrange_api.connectors.external_adapters import ExternalAdapterRegistry
from cyberrange_api.connectors.wazuh import WazuhReadOnlyAdapter
from cyberrange_api.detections.runner import (
    LABELLED_DETECTION_FIXTURES,
    load_all_detection_fixtures,
    load_sigma_catalogue_from_disk,
    run_rule_fixtures_and_record,
)
from cyberrange_api.models import (
    Action,
    ActionState,
    Approval,
    ApprovalDecision,
    Asset,
    Case,
    Connector,
    Lab,
    OutboxEntry,
    OutboxState,
    Rule,
    User,
)
from cyberrange_api.response.executor import LabActionExecutorWorker
from cyberrange_api.scope import ScopeManifest, compute_parameter_hash
from forensics.manifest import (
    CustodyRecordItem,
    EvidenceManifestItem,
    build_signed_evidence_manifest,
    render_investigation_report_markdown,
    verify_evidence_integrity,
)
from security.cloud.drift_detector import detect_cloud_iam_and_posture_drift
from security.identity.ad_entra_auditor import ActiveDirectoryLifecycleAuditor
from security.network.zeek_suricata_correlator import (
    correlate_network_with_endpoint_alerts,
    parse_suricata_eve_alert,
    parse_zeek_dns_record,
)
from security.siem.windows_event_collector import read_real_benign_windows_event
from simulations.benign_runner import run_benign_controlled_simulation
from tests.conftest import run_coroutine_synchronously


def test_phase1_wazuh_adapter_retries_pagination_dedup_and_real_windows_event(
    db_session: Any,
    seeded_labs: dict[str, object],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    scope = ScopeManifest.model_validate(lab_a.scope_json)

    connector = Connector(
        id=uuid4(),
        lab_id=lab_a.id,
        type="wazuh",
        config_redacted={"endpoint_url": "https://10.77.20.10:55000"},
        secret_ref="env:WAZUH_READONLY_TOKEN",
        checkpoint=None,
    )
    db_session.add(connector)
    db_session._sync.commit()

    # 1. Verify HTTP pagination and retry backoff via mock transport
    call_count = {"agents": 0}

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/agents":
            call_count["agents"] += 1
            if call_count["agents"] == 1:
                return httpx.Response(503, json={"error": "transient overload"})
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "id": "wazuh-agent-win01",
                                "name": "win01.lab.example.test",
                                "os": {"platform": "windows"},
                                "lastKeepAlive": datetime.now(timezone.utc).isoformat(),
                            }
                        ],
                        "total_affected_items": 1,
                    }
                },
            )
        return httpx.Response(404)

    adapter = WazuhReadOnlyAdapter(
        base_origin="https://10.77.20.10:55000",
        scope=scope,
        verify_tls=True,
        max_retries=3,
        page_size=50,
        transport=httpx.MockTransport(_mock_handler),
    )
    fetched_agents = adapter.fetch_agents_paginated(token="fixture-token")
    assert len(fetched_agents) == 1
    assert call_count["agents"] == 2

    # 2. Capture one REAL benign Windows event on Windows, or visibly labelled [FIXTURE] event on non-Windows CI
    import platform

    is_windows = platform.system().lower() == "windows"
    if is_windows:
        real_win_event = read_real_benign_windows_event(channel="Application")
        assert real_win_event["provenance"] in ("live_windows_eventlog", "live_windows_host_telemetry")
        ingest_mode = "live"
    else:
        real_win_event = {
            "id": "fixture-ci-host-heartbeat-001",
            "timestamp": "2026-11-28T00:00:00Z",
            "provenance": "fixture_ci_host_telemetry",
            "agent": {"id": "wazuh-agent-win01", "name": "win01.lab.example.test"},
            "rule": {
                "id": "win-host-heartbeat",
                "level": 5,
                "description": "[FIXTURE] Benign host heartbeat event for non-Windows CI",
            },
            "windows_event": {
                "channel": "Application",
                "provider": "FixtureCIProbe",
                "event_id": 1000,
                "record_id": 1,
            },
        }
        ingest_mode = "fixture"
    assert real_win_event["windows_event"]["record_id"] >= 1

    # 3. Ingest batch once -> 1 asset upserted, 1 event ingested, 1 alert created
    summary_1 = run_coroutine_synchronously(
        adapter.ingest_batch(
            session=db_session,
            connector=connector,
            raw_agents=fetched_agents,
            raw_alerts=[real_win_event],
            data_mode=ingest_mode,
        )
    )
    assert summary_1.assets_upserted == 1
    assert summary_1.events_ingested == 1
    assert summary_1.events_deduplicated == 0
    assert summary_1.alerts_created == 1
    assert summary_1.new_checkpoint == real_win_event["timestamp"]

    # 4. Re-ingest identical event -> idempotent deduplication
    summary_2 = run_coroutine_synchronously(
        adapter.ingest_batch(
            session=db_session,
            connector=connector,
            raw_agents=fetched_agents,
            raw_alerts=[real_win_event],
            data_mode=ingest_mode,
        )
    )
    assert summary_2.events_ingested == 0
    assert summary_2.events_deduplicated == 1


def test_phase2_detection_catalogue_fixture_runner_and_forensics(
    db_session: Any,
    seeded_labs: dict[str, object],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    sigma_dir = REPO_ROOT / "detections" / "sigma"
    sigma_defs = load_sigma_catalogue_from_disk(sigma_dir)
    assert len(sigma_defs) == 50
    all_fixtures = load_all_detection_fixtures()
    assert len(all_fixtures) == 100

    # Also verify 12 investigation reports, 10 playbooks, and 5 threat hunts exist on disk
    inv_dir = REPO_ROOT / "investigations"
    soar_dir = REPO_ROOT / "automation" / "soar"
    assert len(list(inv_dir.glob("CASE-2026-*.md"))) == 12
    assert len(list(inv_dir.glob("HUNT-2026-*.md"))) == 5
    assert len(list(soar_dir.glob("PLAYBOOK-*.yml"))) == 10

    for definition in sigma_defs:
        rule_obj = Rule(
            id=uuid4(),
            lab_id=lab_a.id,
            rule_key=str(definition["rule_key"]),
            version=str(definition["version"]),
            backend="sigma",
            definition=definition,
            status="active",
        )
        db_session.add(rule_obj)
        db_session._sync.flush()

        metrics = run_coroutine_synchronously(
            run_rule_fixtures_and_record(
                session=db_session,
                lab_id=lab_a.id,
                rule_obj=rule_obj,
                fixtures=all_fixtures,
                commit_sha="phase5-verified-50-rules",
            )
        )
        assert metrics.sample_size == 2
        assert metrics.true_positives == 1
        assert metrics.true_negatives == 1
        assert metrics.false_positives == 0
        assert metrics.false_negatives == 0
        assert metrics.precision == 1.0
        assert metrics.recall == 1.0

    sample_bytes = b"FIXTURE_FORENSIC_ARTEFACT_BYTES"
    digest = hashlib.sha256(sample_bytes).hexdigest()
    assert verify_evidence_integrity(sample_bytes, digest) is True
    assert verify_evidence_integrity(b"tampered", digest) is False

    ev_item = EvidenceManifestItem(
        evidence_id=str(uuid4()),
        storage_key=f"labs/{lab_a.id}/cases/case-1/{digest}_sample.bin",
        sha256=digest,
        size_bytes=len(sample_bytes),
        acquired_at=datetime.now(timezone.utc).isoformat(),
        collector_id="fixture-analyst",
    )
    custody_item = CustodyRecordItem(
        actor_id="fixture-analyst",
        action="acquired:unit_test",
        occurred_at=datetime.now(timezone.utc).isoformat(),
    )
    manifest = build_signed_evidence_manifest(
        case_id=uuid4(),
        lab_id=lab_a.id,
        evidence_items=[ev_item],
        custody_history=[custody_item],
    )
    assert len(manifest["manifest_root_sha256"]) == 64

    report_md = render_investigation_report_markdown(
        case_id="CASE-2026-0001",
        date_utc="2026-11-27T18:30:00Z",
        analyst="FIXTURE Analyst",
        lab_scope="Lab-Alpha",
        commit_sha="phase2-verified-sha",
        executive_summary="[FIXTURE] Verified privileged group addition.",
        alert_source="wazuh",
        rule_key="WIN-IAM-4728",
        event_ids=["evt-4728-01"],
        evidence_items=[ev_item],
        custody_history=[custody_item],
        timeline_notes=["2026-11-27T18:25:12Z: Event 4728 recorded"],
        attack_techniques=["T1098 (ATT&CK v15)"],
        limitations="Synthetic lab fixture",
        response_summary="Approved user disable and rollback verified.",
        lessons_learned="Enrich with ITSM ticket ID.",
    )
    assert "## Executive summary" in report_md
    assert "## Alert and evidence" in report_md
    assert "## Timeline and analysis" in report_md
    assert "## Response" in report_md
    assert "## Lessons" in report_md


def test_phase3_identity_network_correlation_and_cloud_drift(
    seeded_labs: dict[str, object],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    scope = ScopeManifest.model_validate(lab_a.scope_json)

    auditor = ActiveDirectoryLifecycleAuditor("lab.example.test")
    auditor.register_synthetic_user(
        "temp_contractor",
        groups={"Domain Users"},
        password_never_expires=True,
        last_logon=datetime.now(timezone.utc) - timedelta(days=60),
    )
    auditor.apply_lifecycle_change("temp_contractor", add_group="Domain Admins")
    ad_findings = auditor.audit_directory()
    categories = {f.category for f in ad_findings}
    assert "privileged_group_drift" in categories
    assert "password_hygiene" in categories
    assert "stale_account" in categories
    license_report = auditor.get_license_boundary_report()
    assert "Privileged Identity Management (PIM)" in license_report["entra_license_limitations"]

    now = datetime.now(timezone.utc)
    zeek_ev = parse_zeek_dns_record(
        {
            "ts": now.isoformat(),
            "id.orig_h": "10.77.30.15",
            "id.resp_h": "10.77.20.53",
            "query": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6.c2.lab.example.test",
            "query_count_1m": 150,
        }
    )
    suri_ev = parse_suricata_eve_alert(
        {
            "timestamp": (now + timedelta(seconds=12)).isoformat(),
            "src_ip": "10.77.30.15",
            "dest_ip": "10.77.20.10",
            "alert": {
                "signature": "ET LAB Suspicious Internal SMB Brute Force",
                "signature_id": 2026001,
                "severity": 1,
                "category": "Attempted Administrator Privilege Gain",
            },
        }
    )
    endpoint_alerts = [
        {
            "alert_id": "alert-win01-4104",
            "asset_ip": "10.77.30.15",
            "hostname": "win01.lab.example.test",
            "rule_key": "WIN-EXEC-4104",
            "occurred_at": now.isoformat(),
        }
    ]
    correlated = correlate_network_with_endpoint_alerts(
        [zeek_ev, suri_ev],
        endpoint_alerts,
        asset_ip_directory={"10.77.30.15": "win01.lab.example.test"},
    )
    assert len(correlated) == 2
    assert all(c.confidence == "high" for c in correlated)

    drift_findings = detect_cloud_iam_and_posture_drift(
        scope=scope,
        cloud_snapshot={
            "account_provenance": "aws:123456789012",
            "iam_policies": [
                {
                    "resource_id": "role/sandbox-drifted-role",
                    "statements": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                }
            ],
            "storage_resources": [
                {"resource_id": "s3://lab-public-drift-bucket", "public_access_enabled": True}
            ],
        },
    )
    assert len(drift_findings) == 2
    with pytest.raises(PermissionError):
        detect_cloud_iam_and_posture_drift(
            scope=scope,
            cloud_snapshot={"account_provenance": "aws:999999999999"},
        )


def test_phase4_action_executor_rollback_simulations_and_external_adapters(
    db_session: Any,
    seeded_labs: dict[str, object],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]
    scope = ScopeManifest.model_validate(lab_a.scope_json)

    with pytest.raises(PermissionError):
        run_benign_controlled_simulation(
            scope=scope,
            target_asset_id="wazuh-agent-win01",
            technique_id="T1098",
            human_approved=False,
        )
    sim_res = run_benign_controlled_simulation(
        scope=scope,
        target_asset_id="wazuh-agent-win01",
        technique_id="T1098",
        human_approved=True,
    )
    assert sim_res.rollback_verified is True
    assert sim_res.data_mode == "fixture"

    asset = Asset(
        id=uuid4(),
        lab_id=lab_a.id,
        external_id="wazuh-agent-win01",
        hostname="win01.lab.example.test",
        platform="windows",
        last_seen=datetime.now(timezone.utc),
        status="online",
    )
    case_obj = Case(
        id=uuid4(),
        lab_id=lab_a.id,
        title="FIXTURE Executor Case",
        severity="high",
        status="open",
        owner_id=users["analyst"].id,
    )
    db_session.add_all([asset, case_obj])
    db_session._sync.flush()

    params = {"vlan": 30}
    p_hash = compute_parameter_hash("isolate_host", str(asset.id), params)
    action = Action(
        id=uuid4(),
        lab_id=lab_a.id,
        case_id=case_obj.id,
        asset_id=asset.id,
        action_type="isolate_host",
        parameters=params,
        parameter_hash=p_hash,
        state=ActionState.APPROVED.value,
        requested_by=users["responder"].id,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        idempotency_key="idem-exec-worker-01",
    )
    approval = Approval(
        id=uuid4(),
        lab_id=lab_a.id,
        action_id=action.id,
        approver_id=users["approver"].id,
        decision=ApprovalDecision.APPROVED.value,
        parameter_hash=p_hash,
    )
    outbox = OutboxEntry(
        id=uuid4(),
        lab_id=lab_a.id,
        action_id=action.id,
        payload={"action_id": str(action.id)},
        state=OutboxState.PENDING.value,
        attempts=0,
    )
    db_session.add_all([action, approval, outbox])
    db_session._sync.commit()

    worker = LabActionExecutorWorker(emergency_stop_global=False)
    exec_outcome = run_coroutine_synchronously(
        worker.process_outbox_job(db_session, outbox.id)
    )
    assert exec_outcome.final_state == ActionState.COMPLETED
    assert exec_outcome.verified is True
    assert asset.status == "isolated"

    rollback_outcome = run_coroutine_synchronously(
        worker.rollback_action(
            db_session, action.id, actor_id=users["responder"].id
        )
    )
    assert rollback_outcome.final_state == ActionState.ROLLED_BACK
    assert rollback_outcome.verified is True
    assert asset.status == "online"

    registry = ExternalAdapterRegistry(scope=scope)
    origin_url = "https://10.77.20.10:55000/api"

    splunk_ev = registry.validate_and_build_splunk_query_result(
        origin_url,
        {
            "sourcetype": "XmlWinEventLog:Security",
            "index": "lab_win_security",
            "host": "win01.lab.example.test",
            "time_epoch": 1764268000.0,
            "event": {"EventCode": 4625},
        },
    )
    assert splunk_ev.data_mode == "fixture"

    sentinel_inc = registry.validate_and_build_sentinel_incident(
        origin_url,
        {
            "workspace_id": "11111111-2222-3333-4444-555555555555",
            "incident_number": 101,
            "title": "[FIXTURE] Privileged Group Drift",
            "severity": "High",
            "status": "Active",
            "alerts_count": 1,
        },
    )
    assert sentinel_inc.incident_number == 101

    thehive_case = registry.validate_and_build_thehive_case(
        origin_url,
        {
            "case_id": "~12345",
            "title": "[FIXTURE] Case Export",
            "severity": 3,
            "tlp": 2,
            "pap": 2,
            "tags": ["cyberrange", "fixture"],
        },
    )
    assert thehive_case.tlp == 2

    shuffle_trig = registry.validate_and_build_shuffle_trigger(
        origin_url,
        {
            "workflow_id": "wf-containment-01",
            "execution_argument": {"asset": "wazuh-agent-win01"},
            "idempotency_key": "idem-shuffle-001",
            "approved_by": "fixture-approver@lab.example.test",
            "parameter_hash": p_hash,
        },
    )
    assert shuffle_trig.parameter_hash == p_hash

    misp_attr = registry.validate_and_build_misp_attribute(
        origin_url,
        {
            "event_uuid": str(uuid4()),
            "category": "Network activity",
            "type": "ip-dst",
            "value": "10.77.30.99",
            "to_ids": False,
        },
    )
    assert misp_attr.type == "ip-dst"

    for svc in ("shielddesk", "cloudsentinel", "identitysentinel", "sentinel-iot"):
        contract = registry.validate_portfolio_contract(
            origin_url,
            {
                "service_name": svc,
                "authenticated_lab_id": str(lab_a.id),
                "payload": {"status": "verified"},
            },
        )
        assert contract.service_name == svc


def test_phase5_compliance_mappings_sbom_and_backup_restore(
    test_settings: Any,
    db_session: Any,
    tmp_path: Path,
) -> None:
    report = get_compliance_report()
    assert report["disclaimer"] == NON_CERTIFICATION_DISCLAIMER
    assert report["total_controls"] == 8
    iso_only = get_compliance_report("iso27001")
    assert iso_only["total_controls"] == 3

    sbom = generate_cyclonedx_sbom(REPO_ROOT)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    pkg_names = {c["name"] for c in sbom["components"]}
    assert "fastapi" in pkg_names
    assert "SQLAlchemy" in pkg_names
    assert "next" in pkg_names

    db_path_str = test_settings.database_url.replace("sqlite:///", "")
    source_db = Path(db_path_str)
    sample_manifest = build_signed_evidence_manifest(
        case_id=uuid4(),
        lab_id=uuid4(),
        evidence_items=[
            EvidenceManifestItem(
                evidence_id="ev-01",
                storage_key="labs/1/cases/1/abc",
                sha256="a" * 64,
                size_bytes=128,
                acquired_at=datetime.now(timezone.utc).isoformat(),
                collector_id="analyst-1",
            )
        ],
        custody_history=[],
    )
    restore_result = verify_database_and_evidence_backup_restore(
        source_sqlite_path=source_db,
        evidence_manifest=sample_manifest,
        work_dir=tmp_path / "backup_verify",
    )
    assert restore_result.restore_passed is True
    assert restore_result.tables_verified >= 19
    assert restore_result.evidence_manifests_verified == 1
    assert len(restore_result.backup_sha256) == 64

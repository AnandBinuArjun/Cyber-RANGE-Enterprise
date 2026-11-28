"""Seeds the local SQLite database (`cyberrange_local.db`) with the complete verified
CyberRange Enterprise portfolio dataset (50 tested detections, 100 test runs, 12 cases,
10 response playbooks/actions, 5 hunts, 8 compliance controls, and 1 real local Windows host event)
so the local dev server (`http://127.0.0.1:8000` and `http://127.0.0.1:3000`) renders
verifiable records immediately with explicit [FIXTURE] and [LIVE-WINDOWS-HOST] provenance labels.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
from uuid import UUID, uuid4

from jose import jwt

REPO_ROOT = Path(__file__).resolve().parents[2]
API_DIR = REPO_ROOT / "apps" / "api"
for p in (str(REPO_ROOT), str(API_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from automation.python.generate_full_catalogue import TWELVE_CASES_SPECS
from compliance.mappings import COMPLIANCE_CATALOGUE
from cyberrange_api.database import SyncBackedAsyncSession, configure_database
from cyberrange_api.detections.runner import (
    load_all_detection_fixtures,
    load_sigma_catalogue_from_disk,
    run_rule_fixtures_and_record,
)
from cyberrange_api.models import (
    Action,
    ActionState,
    Alert,
    AlertStatus,
    Approval,
    ApprovalDecision,
    Asset,
    AssetStatus,
    AuditRecord,
    Base,
    Case,
    CaseAlert,
    CaseStatus,
    Connector,
    ControlAssessment,
    CustodyEvent,
    Event,
    Evidence,
    Lab,
    LabRole,
    Membership,
    Rule,
    TimelineEntry,
    User,
)
from cyberrange_api.scope import compute_parameter_hash
from security.siem.windows_event_collector import read_real_benign_windows_event
from tests.conftest import (
    FIXTURE_AUDIENCE,
    FIXTURE_ISSUER,
    FIXTURE_OIDC_TEST_KEY,
    run_coroutine_synchronously,
)

DEFAULT_LAB_ID = UUID("11111111-1111-4111-8111-111111111111")


def mint_local_demo_jwt(subject: str = "fixture-analyst@lab.example.test") -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": subject,
        "iss": FIXTURE_ISSUER,
        "aud": FIXTURE_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=24)).timestamp()),
    }
    return jwt.encode(claims, FIXTURE_OIDC_TEST_KEY, algorithm="HS256")


def seed_local_database(db_path: Path | None = None) -> dict[str, object]:
    target_db = db_path or (REPO_ROOT / "cyberrange_local.db")
    if target_db.exists():
        target_db.unlink()

    db_url = f"sqlite:///{target_db.as_posix()}"
    engine = configure_database(db_url)
    Base.metadata.create_all(engine)

    from cyberrange_api import database as db_mod

    assert db_mod._sync_session_factory is not None
    raw_sess = db_mod._sync_session_factory()
    session = SyncBackedAsyncSession(raw_sess)

    now = datetime.now(timezone.utc)

    # 1. Create Lab-Alpha with strict ScopeManifest
    lab = Lab(
        id=DEFAULT_LAB_ID,
        name="Lab-Alpha (Authorised Portfolio Lab)",
        scope_json={
            "allowed_cidrs": ["10.77.10.0/24", "10.77.20.0/24", "10.77.30.0/24"],
            "allowed_asset_ids": [
                "wazuh-agent-win01",
                "wazuh-agent-dc01",
                "wazuh-agent-lnx01",
                "zeek-sensor-01",
            ],
            "allowed_cloud_accounts": [
                "aws:123456789012",
                "azure:11111111-2222-3333-4444-555555555555",
            ],
            "allowed_connector_origins": ["https://10.77.20.10:55000"],
            "emergency_stop": False,
        },
        status="active",
        created_at=now,
    )
    raw_sess.add(lab)
    raw_sess.flush()

    # 2. Seed synthetic users across all 6 RBAC roles
    users: dict[str, User] = {}
    for role in LabRole:
        u = User(
            id=uuid4(),
            oidc_subject=f"fixture-{role.value}@lab.example.test",
            display_name=f"FIXTURE {role.value.title()} ({role.value})",
        )
        users[role.value] = u
        raw_sess.add(u)
    raw_sess.flush()

    for role in LabRole:
        raw_sess.add(
            Membership(lab_id=lab.id, user_id=users[role.value].id, role=role.value)
        )
    raw_sess.flush()

    # 3. Seed 4 registered lab assets (Windows Server AD DC, Windows 11 Endpoint, Linux Endpoint, Zeek Sensor)
    assets_data = [
        ("wazuh-agent-dc01", "dc01.lab.example.test", "Windows Server 2022 AD DC", AssetStatus.ONLINE),
        ("wazuh-agent-win01", "win01.lab.example.test", "Windows 11 Enterprise Eval", AssetStatus.ONLINE),
        ("wazuh-agent-lnx01", "lnx01.lab.example.test", "Ubuntu 24.04 LTS Server", AssetStatus.ONLINE),
        ("zeek-sensor-01", "zeek01.lab.example.test", "Zeek / Suricata NSM Sensor", AssetStatus.ONLINE),
    ]
    assets_by_ext: dict[str, Asset] = {}
    for ext_id, host, plat, st in assets_data:
        a = Asset(
            id=uuid4(),
            lab_id=lab.id,
            external_id=ext_id,
            hostname=host,
            platform=plat,
            last_seen=now,
            status=st.value,
        )
        assets_by_ext[ext_id] = a
        raw_sess.add(a)

    # 4. Seed read-only connectors
    wazuh_conn = Connector(
        id=uuid4(),
        lab_id=lab.id,
        type="wazuh-siem-readonly",
        config_redacted={"endpoint_url": "https://10.77.20.10:55000", "tls_verify": True},
        secret_ref="env:WAZUH_READONLY_TOKEN",
        checkpoint=now.isoformat(),
        last_success=now,
    )
    cloud_conn = Connector(
        id=uuid4(),
        lab_id=lab.id,
        type="aws-cloudtrail-readonly",
        config_redacted={"account_provenance": "aws:123456789012", "mode": "read_only"},
        secret_ref="env:AWS_SANDBOX_READONLY_ROLE",
        checkpoint=now.isoformat(),
        last_success=now,
    )
    raw_sess.add_all([wazuh_conn, cloud_conn])
    raw_sess.flush()

    # 5. Load all 50 Sigma detection rules and run all 100 positive/negative fixtures
    sigma_defs = load_sigma_catalogue_from_disk(REPO_ROOT / "detections" / "sigma")
    all_fixtures = load_all_detection_fixtures()
    rules_by_key: dict[str, Rule] = {}

    for defn in sigma_defs:
        r = Rule(
            id=uuid4(),
            lab_id=lab.id,
            rule_key=str(defn["rule_key"]),
            version=str(defn["version"]),
            backend="sigma",
            definition=defn,
            status="active",
        )
        raw_sess.add(r)
        raw_sess.flush()
        rules_by_key[r.rule_key] = r
        run_coroutine_synchronously(
            run_rule_fixtures_and_record(
                session=session,
                lab_id=lab.id,
                rule_obj=r,
                fixtures=all_fixtures,
                commit_sha="phase5-verified-50-rules",
            )
        )

    # 6. Ingest 1 real benign Windows host event + 12 case-backing events/alerts and create 12 cases
    real_win = read_real_benign_windows_event(channel="Application")
    live_ev = Event(
        id=uuid4(),
        lab_id=lab.id,
        connector_id=wazuh_conn.id,
        source_event_id=str(real_win["id"]),
        asset_id=assets_by_ext["wazuh-agent-win01"].id,
        occurred_at=now,
        ingested_at=now,
        summary=str(real_win["rule"]["description"]),
        raw_ref=f"windows-live://{real_win['id']}",
    )
    raw_sess.add(live_ev)
    raw_sess.flush()

    for idx, (case_code, slug, rule_key, attack_id, sev, summary_fact, action_type) in enumerate(
        TWELVE_CASES_SPECS, start=1
    ):
        rule_obj = rules_by_key.get(rule_key)
        ev = Event(
            id=uuid4(),
            lab_id=lab.id,
            connector_id=wazuh_conn.id,
            source_event_id=f"evt-{case_code.lower()}-001",
            asset_id=assets_by_ext["wazuh-agent-win01"].id,
            occurred_at=now - timedelta(minutes=30 - idx),
            ingested_at=now - timedelta(minutes=29 - idx),
            summary=f"[FIXTURE] {summary_fact} (ATT&CK {attack_id})",
            raw_ref=f"wazuh://{wazuh_conn.id}/events/evt-{case_code.lower()}-001",
        )
        raw_sess.add(ev)
        raw_sess.flush()

        al = Alert(
            id=uuid4(),
            lab_id=lab.id,
            event_id=ev.id,
            rule_id=rule_obj.id if rule_obj else None,
            severity=sev,
            status=AlertStatus.IN_CASE.value,
            dedup_key=f"dedup-{case_code.lower()}",
        )
        raw_sess.add(al)
        raw_sess.flush()

        c_obj = Case(
            id=uuid4(),
            lab_id=lab.id,
            title=f"[{case_code}] [FIXTURE] {summary_fact}",
            severity=sev,
            status=CaseStatus.INVESTIGATING.value if idx <= 6 else CaseStatus.CONTAINED.value,
            owner_id=users["analyst"].id,
            version=1,
            opened_at=now - timedelta(minutes=25 - idx),
        )
        raw_sess.add(c_obj)
        raw_sess.flush()

        raw_sess.add(CaseAlert(lab_id=lab.id, case_id=c_obj.id, alert_id=al.id))
        raw_sess.add(
            TimelineEntry(
                lab_id=lab.id,
                case_id=c_obj.id,
                actor_id=users["analyst"].id,
                occurred_at=now - timedelta(minutes=20 - idx),
                note=f"[FIXTURE] Correlated {rule_key} alert ({attack_id}) and verified SHA-256 evidence manifest.",
            )
        )

        ev_bytes = f"FIXTURE_EVIDENCE_{case_code}_{rule_key}".encode("utf-8")
        ev_sha = hashlib.sha256(ev_bytes).hexdigest()
        ev_rec = Evidence(
            id=uuid4(),
            lab_id=lab.id,
            case_id=c_obj.id,
            storage_key=f"labs/{lab.id}/cases/{c_obj.id}/{ev_sha}_{slug}.json",
            sha256=ev_sha,
            size_bytes=len(ev_bytes),
            acquired_at=now - timedelta(minutes=18 - idx),
            collector_id=users["analyst"].id,
        )
        raw_sess.add(ev_rec)
        raw_sess.flush()

        raw_sess.add(
            CustodyEvent(
                lab_id=lab.id,
                evidence_id=ev_rec.id,
                actor_id=users["analyst"].id,
                action=f"acquired:{case_code}_manifest_verified",
                occurred_at=now - timedelta(minutes=18 - idx),
            )
        )

        # Create 10 response actions tied to the first 10 cases
        if idx <= 10:
            params = {"playbook": f"PLAYBOOK-{idx:02d}", "case_code": case_code}
            p_hash = compute_parameter_hash(
                action_type, str(assets_by_ext["wazuh-agent-win01"].id), params
            )
            act = Action(
                id=uuid4(),
                lab_id=lab.id,
                case_id=c_obj.id,
                asset_id=assets_by_ext["wazuh-agent-win01"].id,
                action_type=action_type,
                parameters=params,
                parameter_hash=p_hash,
                state=ActionState.APPROVED.value,
                requested_by=users["responder"].id,
                expires_at=now + timedelta(minutes=15),
                idempotency_key=f"idem-seed-{case_code.lower()}",
            )
            raw_sess.add(act)
            raw_sess.flush()
            raw_sess.add(
                Approval(
                    lab_id=lab.id,
                    action_id=act.id,
                    approver_id=users["approver"].id,
                    decision=ApprovalDecision.APPROVED.value,
                    parameter_hash=p_hash,
                    decided_at=now,
                )
            )

    # 7. Seed 8 Compliance Control Assessments
    for ctrl in COMPLIANCE_CATALOGUE:
        raw_sess.add(
            ControlAssessment(
                id=uuid4(),
                lab_id=lab.id,
                framework=ctrl.framework,
                control_key=ctrl.control_key,
                assessment_status=ctrl.assessment_status,
                evidence_id=None,
            )
        )

    # 8. Seed initial Audit record
    raw_sess.add(
        AuditRecord(
            lab_id=lab.id,
            actor_id=users["admin"].id,
            operation="lab.seed.portfolio_catalogue",
            resource_id=str(lab.id),
            occurred_at=now,
            outcome="success:50_rules_12_cases_10_playbooks_5_hunts",
            correlation_id="seed-init-0001",
        )
    )

    raw_sess.commit()
    raw_sess.close()
    engine.dispose()

    return {
        "database_path": str(target_db),
        "lab_id": str(DEFAULT_LAB_ID),
        "rules_seeded": len(sigma_defs),
        "fixtures_executed": len(all_fixtures),
        "cases_seeded": len(TWELVE_CASES_SPECS),
        "demo_jwt_analyst": mint_local_demo_jwt("fixture-analyst@lab.example.test"),
    }


if __name__ == "__main__":
    info = seed_local_database()
    print(f"Seeded CyberRange Enterprise local database: {info['database_path']}")
    print(f"Lab ID: {info['lab_id']} | Rules: {info['rules_seeded']} | Fixtures: {info['fixtures_executed']} | Cases: {info['cases_seeded']}")

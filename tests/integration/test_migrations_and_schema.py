"""Integration tests for Alembic upgrade/downgrade and all 19 DATABASE_SCHEMA.md tables."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from cyberrange_api.models import (
    Alert,
    Asset,
    Case,
    CaseAlert,
    Connector,
    Event,
    Lab,
)

EXPECTED_19_TABLES = {
    "labs",
    "users",
    "memberships",
    "assets",
    "connectors",
    "events",
    "rules",
    "alerts",
    "cases",
    "case_alerts",
    "timeline",
    "evidence",
    "custody",
    "actions",
    "approvals",
    "audit",
    "outbox",
    "controls",
    "detection_tests",
}


def test_alembic_upgrade_and_downgrade_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "alembic_migration_verify.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)

    api_dir = Path(__file__).resolve().parents[2] / "apps" / "api"
    alembic_cfg = Config(str(api_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(api_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    # 1. Upgrade head -> all 19 tables must exist
    command.upgrade(alembic_cfg, "head")
    engine = create_engine(db_url)
    inspector = inspect(engine)
    present_tables = set(inspector.get_table_names())
    assert EXPECTED_19_TABLES.issubset(present_tables)

    # 2. Downgrade base -> all 19 tables must be cleanly removed
    command.downgrade(alembic_cfg, "base")
    inspector_after_down = inspect(engine)
    remaining_tables = set(inspector_after_down.get_table_names())
    assert EXPECTED_19_TABLES.isdisjoint(remaining_tables)

    # 3. Re-upgrade head -> reproducible re-creation
    command.upgrade(alembic_cfg, "head")
    inspector_reup = inspect(engine)
    assert EXPECTED_19_TABLES.issubset(set(inspector_reup.get_table_names()))
    engine.dispose()


def test_composite_foreign_keys_block_cross_lab_references(tmp_path: Path) -> None:
    """Verify relational database composite FKs prevent linking Lab B alerts to a Lab A case."""
    db_path = tmp_path / "composite_fk_test.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _record):  # type: ignore[no-untyped-def]
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    from cyberrange_api.models import Base

    Base.metadata.create_all(engine)

    with Session(engine) as session:
        lab_1 = Lab(id=uuid4(), name="FIXTURE-Lab-1", scope_json={"allowed_cidrs": ["10.77.10.0/24"]})
        lab_2 = Lab(id=uuid4(), name="FIXTURE-Lab-2", scope_json={"allowed_cidrs": ["10.77.20.0/24"]})
        session.add_all([lab_1, lab_2])
        session.flush()

        conn_2 = Connector(
            id=uuid4(),
            lab_id=lab_2.id,
            type="wazuh",
            config_redacted={},
            secret_ref="env:WAZUH_SECRET",
        )
        asset_2 = Asset(
            id=uuid4(),
            lab_id=lab_2.id,
            external_id="agent-2",
            hostname="host2",
            platform="windows",
        )
        session.add_all([conn_2, asset_2])
        session.flush()

        from datetime import datetime, timezone

        ev_2 = Event(
            id=uuid4(),
            lab_id=lab_2.id,
            connector_id=conn_2.id,
            source_event_id="evt-100",
            asset_id=asset_2.id,
            occurred_at=datetime.now(timezone.utc),
            summary="FIXTURE benign event",
            raw_ref="wazuh://evt-100",
        )
        session.add(ev_2)
        session.flush()

        alert_in_lab_2 = Alert(
            id=uuid4(),
            lab_id=lab_2.id,
            event_id=ev_2.id,
            severity="high",
            status="new",
            dedup_key="dedup-100",
        )
        case_in_lab_1 = Case(
            id=uuid4(),
            lab_id=lab_1.id,
            title="FIXTURE Lab 1 Case",
            severity="high",
            status="open",
        )
        session.add_all([alert_in_lab_2, case_in_lab_1])
        session.commit()

        # Attempt to link Lab 2's alert into Lab 1's case -> must raise IntegrityError
        cross_lab_link = CaseAlert(
            lab_id=lab_1.id,
            case_id=case_in_lab_1.id,
            alert_id=alert_in_lab_2.id,
        )
        session.add(cross_lab_link)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    engine.dispose()

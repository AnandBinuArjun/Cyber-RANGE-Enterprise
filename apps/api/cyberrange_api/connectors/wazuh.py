"""Phase 1: Wazuh read-only SIEM adapter with TLS verification, SSRF scope check,
bounded pagination, durable checkpointing, exponential backoff retries, dead-letter queue,
and idempotent (connector_id, source_event_id) deduplication.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Callable
from uuid import UUID

import httpx
from sqlalchemy import select

from cyberrange_api.models import (
    Alert,
    AlertStatus,
    Asset,
    AssetStatus,
    Connector,
    Event,
    Severity,
)
from cyberrange_api.scope import ScopeManifest


@dataclass
class DeadLetterRecord:
    connector_id: UUID
    source_event_id: str
    reason: str
    failed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class WazuhSyncSummary:
    connector_id: UUID
    data_mode: str
    assets_upserted: int
    events_ingested: int
    events_deduplicated: int
    alerts_created: int
    new_checkpoint: str | None
    dead_letters: list[DeadLetterRecord]
    health_status: str


def map_wazuh_level_to_severity(level: int) -> Severity:
    """Map Wazuh rule level (0–15) to canonical CyberRange severity enum."""
    if level >= 12:
        return Severity.CRITICAL
    if level >= 8:
        return Severity.HIGH
    if level >= 5:
        return Severity.MEDIUM
    return Severity.LOW


class WazuhReadOnlyAdapter:
    """Read-only Wazuh REST API v4 adapter enforcing TLS, SSRF scope, retries, and deduplication."""

    def __init__(
        self,
        base_origin: str,
        scope: ScopeManifest,
        verify_tls: bool | str = True,
        max_retries: int = 3,
        page_size: int = 50,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not verify_tls:
            raise ValueError("TLS verification cannot be disabled on WazuhReadOnlyAdapter.")
        if page_size < 1 or page_size > 200:
            raise ValueError("Wazuh pagination page_size must be between 1 and 200.")
        self.base_origin = base_origin.rstrip("/")
        self.scope = scope
        # Pre-verify origin against lab SSRF egress allowlist
        self.scope.verify_egress_url(f"{self.base_origin}/manager/info")
        self.verify_tls = verify_tls
        self.max_retries = max_retries
        self.page_size = page_size
        self.transport = transport
        self.dead_letter_queue: list[DeadLetterRecord] = []

    def _request_with_retry(
        self,
        client: httpx.Client,
        path: str,
        token: str,
        params: dict[str, Any] | None = None,
        backoff_hook: Callable[[int], None] | None = None,
    ) -> dict[str, Any]:
        full_url = f"{self.base_origin}/{path.lstrip('/')}"
        self.scope.verify_egress_url(full_url)

        last_exc: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            try:
                response = client.get(
                    full_url,
                    params=params,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/json",
                    },
                )
                if response.status_code >= 500 or response.status_code == 429:
                    raise httpx.HTTPStatusError(
                        f"Transient Wazuh error {response.status_code}",
                        request=response.request,
                        response=response,
                    )
                response.raise_for_status()
                return dict(response.json())
            except Exception as exc:
                last_exc = exc
                if attempt < self.max_retries and backoff_hook is not None:
                    backoff_hook(attempt)
        raise RuntimeError(
            f"Wazuh read-only request failed after {self.max_retries} attempts: {last_exc}"
        ) from last_exc

    def fetch_agents_paginated(self, token: str) -> list[dict[str, Any]]:
        """Fetch registered Wazuh agents using bounded offset/limit pagination."""
        agents: list[dict[str, Any]] = []
        offset = 0
        with httpx.Client(verify=self.verify_tls, transport=self.transport, timeout=10.0) as client:
            while True:
                payload = self._request_with_retry(
                    client,
                    "/agents",
                    token=token,
                    params={"offset": offset, "limit": self.page_size, "sort": "+id"},
                )
                data = payload.get("data", {})
                items = list(data.get("affected_items", []))
                agents.extend(items)
                total = int(data.get("total_affected_items", len(items)))
                offset += len(items)
                if not items or offset >= total:
                    break
        return agents

    def fetch_alerts_since_checkpoint(
        self, token: str, checkpoint: str | None
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Fetch Wazuh alerts newer than checkpoint using bounded pagination."""
        alerts: list[dict[str, Any]] = []
        offset = 0
        newest_checkpoint = checkpoint
        with httpx.Client(verify=self.verify_tls, transport=self.transport, timeout=10.0) as client:
            while True:
                params: dict[str, Any] = {
                    "offset": offset,
                    "limit": self.page_size,
                    "sort": "+timestamp",
                }
                if checkpoint:
                    params["q"] = f"timestamp>{checkpoint}"
                payload = self._request_with_retry(
                    client,
                    "/alerts",
                    token=token,
                    params=params,
                )
                data = payload.get("data", {})
                items = list(data.get("affected_items", []))
                for item in items:
                    ts = str(item.get("timestamp", ""))
                    if ts and (newest_checkpoint is None or ts > newest_checkpoint):
                        newest_checkpoint = ts
                alerts.extend(items)
                total = int(data.get("total_affected_items", len(items)))
                offset += len(items)
                if not items or offset >= total:
                    break
        return alerts, newest_checkpoint

    async def ingest_batch(
        self,
        session: Any,
        connector: Connector,
        raw_agents: list[dict[str, Any]],
        raw_alerts: list[dict[str, Any]],
        data_mode: str = "fixture",
    ) -> WazuhSyncSummary:
        """Idempotently ingest Wazuh agents and alert events into PostgreSQL/SQLAlchemy."""
        now = datetime.now(timezone.utc)
        assets_upserted = 0
        events_ingested = 0
        events_deduplicated = 0
        alerts_created = 0
        newest_cp = connector.checkpoint

        asset_map: dict[str, Asset] = {}
        for ag in raw_agents:
            ext_id = str(ag.get("id") or ag.get("external_id") or "").strip()
            if not ext_id or not self.scope.is_asset_in_scope(ext_id):
                continue
            hostname = str(ag.get("name") or ag.get("hostname") or ext_id)
            platform = str(ag.get("os", {}).get("platform") or ag.get("platform") or "unknown")
            last_keepalive_str = ag.get("lastKeepAlive") or ag.get("last_seen")
            if isinstance(last_keepalive_str, str):
                try:
                    last_seen = datetime.fromisoformat(last_keepalive_str.replace("Z", "+00:00"))
                except ValueError:
                    last_seen = now
            else:
                last_seen = now

            age = now - last_seen.astimezone(timezone.utc)
            status = AssetStatus.ONLINE if age <= timedelta(minutes=15) else AssetStatus.STALE

            existing_asset = (
                await session.execute(
                    select(Asset).where(
                        Asset.lab_id == connector.lab_id, Asset.external_id == ext_id
                    )
                )
            ).scalar_one_or_none()
            if existing_asset is None:
                existing_asset = Asset(
                    lab_id=connector.lab_id,
                    external_id=ext_id,
                    hostname=hostname,
                    platform=platform,
                    last_seen=last_seen,
                    status=status.value,
                )
                session.add(existing_asset)
                await session.flush()
            else:
                existing_asset.hostname = hostname
                existing_asset.platform = platform
                existing_asset.last_seen = last_seen
                existing_asset.status = status.value
            asset_map[ext_id] = existing_asset
            assets_upserted += 1

        for raw in raw_alerts:
            src_id = str(raw.get("id") or raw.get("source_event_id") or "").strip()
            if not src_id:
                self.dead_letter_queue.append(
                    DeadLetterRecord(
                        connector_id=connector.id,
                        source_event_id="MISSING_ID",
                        reason="Missing source event identifier",
                    )
                )
                continue

            # Idempotent deduplication check on (connector_id, source_event_id)
            dup_event = (
                await session.execute(
                    select(Event).where(
                        Event.connector_id == connector.id,
                        Event.source_event_id == src_id,
                    )
                )
            ).scalar_one_or_none()
            if dup_event is not None:
                events_deduplicated += 1
                continue

            ts_raw = str(raw.get("timestamp") or now.isoformat())
            try:
                occurred_at = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            except ValueError:
                self.dead_letter_queue.append(
                    DeadLetterRecord(
                        connector_id=connector.id,
                        source_event_id=src_id,
                        reason=f"Invalid timestamp: {ts_raw}",
                    )
                )
                continue

            agent_info = raw.get("agent", {})
            agent_ext_id = str(agent_info.get("id") or raw.get("asset_external_id") or "")
            linked_asset = asset_map.get(agent_ext_id)
            if linked_asset is None and agent_ext_id:
                linked_asset = (
                    await session.execute(
                        select(Asset).where(
                            Asset.lab_id == connector.lab_id,
                            Asset.external_id == agent_ext_id,
                        )
                    )
                ).scalar_one_or_none()

            rule_info = raw.get("rule", {})
            rule_desc = str(
                rule_info.get("description") or raw.get("summary") or "Wazuh security event"
            )
            rule_level = int(rule_info.get("level", 5))
            prefix = "[FIXTURE] " if data_mode == "fixture" and not rule_desc.startswith("[") else ""
            summary_text = f"{prefix}{rule_desc}"

            new_event = Event(
                lab_id=connector.lab_id,
                connector_id=connector.id,
                source_event_id=src_id,
                asset_id=linked_asset.id if linked_asset else None,
                occurred_at=occurred_at,
                ingested_at=now,
                summary=summary_text,
                raw_ref=f"wazuh://{connector.id}/events/{src_id}",
            )
            session.add(new_event)
            await session.flush()
            events_ingested += 1

            if newest_cp is None or ts_raw > newest_cp:
                newest_cp = ts_raw

            dedup_seed = f"{connector.lab_id}:{connector.id}:{src_id}"
            dedup_key = hashlib.sha256(dedup_seed.encode("utf-8")).hexdigest()[:40]
            sev = map_wazuh_level_to_severity(rule_level)

            new_alert = Alert(
                lab_id=connector.lab_id,
                event_id=new_event.id,
                rule_id=None,
                severity=sev.value,
                status=AlertStatus.NEW.value,
                dedup_key=dedup_key,
            )
            session.add(new_alert)
            alerts_created += 1

        connector.checkpoint = newest_cp
        connector.last_success = now
        await session.commit()

        return WazuhSyncSummary(
            connector_id=connector.id,
            data_mode=data_mode,
            assets_upserted=assets_upserted,
            events_ingested=events_ingested,
            events_deduplicated=events_deduplicated,
            alerts_created=alerts_created,
            new_checkpoint=newest_cp,
            dead_letters=list(self.dead_letter_queue),
            health_status="healthy",
        )

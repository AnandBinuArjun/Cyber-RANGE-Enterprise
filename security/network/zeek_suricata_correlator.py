"""Phase 3: Zeek & Suricata Network Telemetry Parser and Endpoint Alert Correlator.

Correlates Zeek DNS/conn events and Suricata EVE JSON alerts with registered endpoint assets
and host alerts by private lab IP (`10.77.30.0/24`) and UTC time window (`+-5 minutes`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any


@dataclass(frozen=True)
class NetworkTelemetryEvent:
    sensor: str  # "zeek" or "suricata"
    event_type: str  # "dns", "conn", "alert"
    src_ip: str
    dest_ip: str
    occurred_at: datetime
    signature_or_query: str
    severity: str
    raw_metadata: dict[str, Any]


@dataclass(frozen=True)
class CorrelatedIncidentFinding:
    correlation_id: str
    asset_hostname: str
    asset_ip: str
    endpoint_alert_id: str
    endpoint_rule_key: str
    network_sensor: str
    network_indicator: str
    time_delta_seconds: float
    confidence: str


def parse_zeek_dns_record(record: dict[str, Any]) -> NetworkTelemetryEvent:
    ts_str = str(record["ts"])
    occurred = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    query = str(record.get("query", ""))
    q_count = int(record.get("query_count_1m", 1))
    first_label_len = len(query.split(".")[0]) if query else 0
    sev = "high" if (q_count >= 120 and first_label_len >= 45) else "low"
    return NetworkTelemetryEvent(
        sensor="zeek",
        event_type="dns",
        src_ip=str(record["id.orig_h"]),
        dest_ip=str(record.get("id.resp_h", "10.77.20.53")),
        occurred_at=occurred,
        signature_or_query=query,
        severity=sev,
        raw_metadata={"query_count_1m": q_count, "max_label_len": first_label_len},
    )


def parse_suricata_eve_alert(record: dict[str, Any]) -> NetworkTelemetryEvent:
    ts_str = str(record["timestamp"])
    occurred = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    alert_block = record.get("alert", {})
    suri_sev = int(alert_block.get("severity", 3))
    sev = "critical" if suri_sev == 1 else ("high" if suri_sev == 2 else "medium")
    return NetworkTelemetryEvent(
        sensor="suricata",
        event_type="alert",
        src_ip=str(record["src_ip"]),
        dest_ip=str(record["dest_ip"]),
        occurred_at=occurred,
        signature_or_query=str(alert_block.get("signature", "Suricata alert")),
        severity=sev,
        raw_metadata={"signature_id": alert_block.get("signature_id"), "category": alert_block.get("category")},
    )


def correlate_network_with_endpoint_alerts(
    network_events: list[NetworkTelemetryEvent],
    endpoint_alerts: list[dict[str, Any]],
    asset_ip_directory: dict[str, str],
    max_window: timedelta = timedelta(minutes=5),
) -> list[CorrelatedIncidentFinding]:
    """Correlate network events (`src_ip` or `dest_ip`) with endpoint alerts within `max_window`."""
    correlations: list[CorrelatedIncidentFinding] = []
    for net_ev in network_events:
        for ep in endpoint_alerts:
            ep_ip = str(ep.get("asset_ip", ""))
            if ep_ip not in (net_ev.src_ip, net_ev.dest_ip):
                continue
            ep_time = ep["occurred_at"]
            if isinstance(ep_time, str):
                ep_time = datetime.fromisoformat(ep_time.replace("Z", "+00:00"))
            delta = abs((net_ev.occurred_at - ep_time).total_seconds())
            if delta <= max_window.total_seconds():
                hostname = asset_ip_directory.get(ep_ip, ep.get("hostname", ep_ip))
                correlations.append(
                    CorrelatedIncidentFinding(
                        correlation_id=f"CORR-{ep['alert_id']}-{net_ev.sensor}",
                        asset_hostname=hostname,
                        asset_ip=ep_ip,
                        endpoint_alert_id=str(ep["alert_id"]),
                        endpoint_rule_key=str(ep.get("rule_key", "UNKNOWN")),
                        network_sensor=net_ev.sensor,
                        network_indicator=net_ev.signature_or_query,
                        time_delta_seconds=round(delta, 2),
                        confidence="high" if delta <= 60.0 else "medium",
                    )
                )
    return correlations

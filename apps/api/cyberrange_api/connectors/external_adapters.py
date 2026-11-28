"""Phase 4: Contract-Tested External Adapters (Splunk, Sentinel, TheHive, Shuffle, MISP)
and Portfolio Integration Contracts (ShieldDesk, CloudSentinel, IdentitySentinel, Sentinel-IoT).

Per ARCHITECTURE.md, PRD.md (R12), and ANTIGRAVITY_PROMPT.md:
- All adapters validate egress origins against the lab ScopeManifest (SSRF control).
- No assumed compatibility; every adapter enforces an explicit Pydantic payload contract.
- Default to offline/fixture verification with clear provenance labels.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from cyberrange_api.scope import ScopeManifest


class SplunkEventContract(BaseModel):
    sourcetype: str
    index: str
    host: str
    time_epoch: float
    event: dict[str, Any]
    data_mode: Literal["live", "fixture"] = "fixture"


class SentinelIncidentContract(BaseModel):
    workspace_id: str
    incident_number: int
    title: str
    severity: Literal["Low", "Medium", "High", "Informational"]
    status: Literal["New", "Active", "Closed"]
    alerts_count: int = Field(ge=0)
    data_mode: Literal["live", "fixture"] = "fixture"


class TheHiveCaseContract(BaseModel):
    case_id: str
    title: str
    severity: int = Field(ge=1, le=4)
    tlp: int = Field(ge=0, le=3)
    pap: int = Field(ge=0, le=3)
    tags: list[str]
    data_mode: Literal["live", "fixture"] = "fixture"


class ShuffleWorkflowTriggerContract(BaseModel):
    workflow_id: str
    execution_argument: dict[str, Any]
    idempotency_key: str = Field(min_length=8)
    approved_by: str
    parameter_hash: str = Field(min_length=64, max_length=64)
    data_mode: Literal["live", "fixture"] = "fixture"


class MISPAttributeContract(BaseModel):
    event_uuid: str
    category: str
    type: Literal["ip-dst", "ip-src", "domain", "sha256", "hostname"]
    value: str
    to_ids: bool = False
    distribution: int = Field(default=0, ge=0, le=3)
    data_mode: Literal["live", "fixture"] = "fixture"


class PortfolioServiceContract(BaseModel):
    service_name: Literal["shielddesk", "cloudsentinel", "identitysentinel", "sentinel-iot"]
    api_version: str = "v1"
    authenticated_lab_id: str
    payload: dict[str, Any]
    verified_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    data_mode: Literal["live", "fixture"] = "fixture"


class ExternalAdapterRegistry:
    """Validates egress URLs and payload contracts for all R12 & portfolio adapters."""

    def __init__(self, scope: ScopeManifest) -> None:
        self.scope = scope

    def validate_and_build_splunk_query_result(
        self, endpoint_url: str, raw: dict[str, Any]
    ) -> SplunkEventContract:
        self.scope.verify_egress_url(endpoint_url)
        return SplunkEventContract.model_validate(raw)

    def validate_and_build_sentinel_incident(
        self, endpoint_url: str, raw: dict[str, Any]
    ) -> SentinelIncidentContract:
        self.scope.verify_egress_url(endpoint_url)
        return SentinelIncidentContract.model_validate(raw)

    def validate_and_build_thehive_case(
        self, endpoint_url: str, raw: dict[str, Any]
    ) -> TheHiveCaseContract:
        self.scope.verify_egress_url(endpoint_url)
        return TheHiveCaseContract.model_validate(raw)

    def validate_and_build_shuffle_trigger(
        self, endpoint_url: str, raw: dict[str, Any]
    ) -> ShuffleWorkflowTriggerContract:
        self.scope.verify_egress_url(endpoint_url)
        return ShuffleWorkflowTriggerContract.model_validate(raw)

    def validate_and_build_misp_attribute(
        self, endpoint_url: str, raw: dict[str, Any]
    ) -> MISPAttributeContract:
        self.scope.verify_egress_url(endpoint_url)
        return MISPAttributeContract.model_validate(raw)

    def validate_portfolio_contract(
        self, endpoint_url: str, raw: dict[str, Any]
    ) -> PortfolioServiceContract:
        self.scope.verify_egress_url(endpoint_url)
        return PortfolioServiceContract.model_validate(raw)

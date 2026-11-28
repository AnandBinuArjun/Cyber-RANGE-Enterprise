"""Scope manifest validator, SSRF egress allowlist, and action parameter hashing."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

from cyberrange_api.errors import ProblemException

CLOUD_ACCOUNT_RE = re.compile(r"^(aws:\d{12}|azure:[0-9a-fA-F-]{36})$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

METADATA_BLOCKLIST_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("127.0.0.1"),
    ipaddress.ip_address("::1"),
}


class ScopeManifest(BaseModel):
    """Strict default-deny authorisation boundary for an isolated lab."""

    allowed_cidrs: list[str] = Field(
        default_factory=lambda: ["10.77.10.0/24", "10.77.20.0/24", "10.77.30.0/24"],
        min_length=1,
    )
    allowed_asset_ids: list[str] = Field(default_factory=list)
    allowed_cloud_accounts: list[str] = Field(default_factory=list)
    allowed_connector_origins: list[str] = Field(default_factory=list)
    emergency_stop: bool = False

    @field_validator("allowed_cidrs")
    @classmethod
    def validate_private_cidrs(cls, cidrs: list[str]) -> list[str]:
        if not cidrs:
            raise ValueError("At least one private lab CIDR must be defined.")
        normalized: list[str] = []
        for raw_cidr in cidrs:
            try:
                net = ipaddress.ip_network(raw_cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR format: {raw_cidr}") from exc
            if net.prefixlen == 0:
                raise ValueError(f"Wildcard CIDR '{raw_cidr}' is forbidden.")
            if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
                raise ValueError(f"Non-routable/loopback/link-local CIDR '{raw_cidr}' is forbidden.")
            if not net.is_private:
                raise ValueError(
                    f"Public CIDR '{raw_cidr}' is forbidden; only private RFC1918/lab networks allowed."
                )
            if net.version == 4 and net.prefixlen < 16:
                raise ValueError(
                    f"IPv4 CIDR '{raw_cidr}' is overly broad (prefix must be /16 to /32)."
                )
            normalized.append(str(net))
        return normalized

    @field_validator("allowed_asset_ids")
    @classmethod
    def validate_asset_ids(cls, asset_ids: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in asset_ids:
            val = item.strip()
            if not val or "*" in val:
                raise ValueError("Wildcard or empty asset IDs are forbidden in scope manifest.")
            cleaned.append(val)
        return cleaned

    @field_validator("allowed_cloud_accounts")
    @classmethod
    def validate_cloud_accounts(cls, accounts: list[str]) -> list[str]:
        for acc in accounts:
            if not CLOUD_ACCOUNT_RE.match(acc):
                raise ValueError(
                    f"Invalid sandbox cloud account '{acc}'. Expected 'aws:<12-digits>' or 'azure:<uuid>'."
                )
        return accounts

    @field_validator("allowed_connector_origins")
    @classmethod
    def validate_connector_origins(cls, origins: list[str]) -> list[str]:
        normalized: list[str] = []
        for origin in origins:
            parsed = urlparse(origin)
            if parsed.scheme != "https":
                raise ValueError(f"Connector origin '{origin}' must use HTTPS.")
            if not parsed.hostname:
                raise ValueError(f"Connector origin '{origin}' is missing a valid hostname.")
            if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                raise ValueError(
                    f"Connector origin '{origin}' must be an origin (scheme://host[:port]) without path/query."
                )
            if parsed.username or parsed.password:
                raise ValueError("Connector origin must not embed credentials.")
            try:
                ip_val = ipaddress.ip_address(parsed.hostname)
                if ip_val in METADATA_BLOCKLIST_IPS or ip_val.is_loopback or ip_val.is_link_local:
                    raise ValueError(
                        f"Connector origin '{origin}' points to a forbidden loopback or metadata IP."
                    )
                if not ip_val.is_private:
                    raise ValueError(
                        f"Connector origin '{origin}' points to a public IP outside the lab."
                    )
            except ValueError as exc:
                if "forbidden" in str(exc) or "public IP" in str(exc):
                    raise
                # Hostname rather than literal IP: must end with .lab.example.test
                if not parsed.hostname.endswith(".lab.example.test"):
                    raise ValueError(
                        f"Connector hostname '{parsed.hostname}' must reside under '.lab.example.test' or be a private lab IP."
                    ) from exc
            normalized.append(f"{parsed.scheme}://{parsed.netloc}")
        return normalized

    def is_ip_in_scope(self, ip_str: str) -> bool:
        try:
            ip_val = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if ip_val in METADATA_BLOCKLIST_IPS or ip_val.is_loopback or ip_val.is_link_local:
            return False
        for cidr in self.allowed_cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip_val in net:
                return True
        return False

    def is_asset_in_scope(self, external_id: str, asset_uuid_str: str | None = None) -> bool:
        if external_id in self.allowed_asset_ids:
            return True
        if asset_uuid_str and asset_uuid_str in self.allowed_asset_ids:
            return True
        return False

    def verify_egress_url(self, target_url: str) -> str:
        """SSRF control: verify target_url strictly matches an allowlisted connector origin."""
        parsed = urlparse(target_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ProblemException(
                status=403,
                title="Egress Forbidden (SSRF Protection)",
                detail="Only HTTPS requests to explicitly allowlisted lab connector origins are permitted.",
            )
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise ProblemException(
                status=403,
                title="Egress Forbidden (SSRF Protection)",
                detail="Embedded credentials or @-redirection in URLs are prohibited.",
            )
        if ".." in parsed.path:
            raise ProblemException(
                status=403,
                title="Egress Forbidden (SSRF Protection)",
                detail="Path traversal segments in connector URLs are prohibited.",
            )
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in self.allowed_connector_origins:
            raise ProblemException(
                status=403,
                title="Egress Forbidden (SSRF Protection)",
                detail=f"Origin '{origin}' is not in the lab's allowed_connector_origins.",
            )
        if parsed.hostname:
            try:
                ip_val = ipaddress.ip_address(parsed.hostname)
                if not self.is_ip_in_scope(str(ip_val)):
                    raise ProblemException(
                        status=403,
                        title="Egress Forbidden (SSRF Protection)",
                        detail=f"Target IP '{ip_val}' is outside the lab's allowed_cidrs.",
                    )
            except ValueError:
                pass
        return target_url


def compute_parameter_hash(action_type: str, asset_id: str, parameters: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest binding action_type, asset_id, and parameters."""
    canonical = json.dumps(
        {
            "action_type": action_type,
            "asset_id": str(asset_id),
            "parameters": parameters,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

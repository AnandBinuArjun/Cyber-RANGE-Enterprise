"""Unit tests for ScopeManifest validation, SSRF origin rules, and parameter hashing."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from cyberrange_api.errors import ProblemException
from cyberrange_api.scope import ScopeManifest, compute_parameter_hash


def test_valid_lab_scope_manifest() -> None:
    manifest = ScopeManifest(
        allowed_cidrs=["10.77.10.0/24", "10.77.20.0/24", "10.77.30.0/24"],
        allowed_asset_ids=["wazuh-agent-001", "wazuh-agent-002"],
        allowed_cloud_accounts=["aws:123456789012", "azure:11111111-2222-3333-4444-555555555555"],
        allowed_connector_origins=["https://10.77.20.10:55000", "https://siem.lab.example.test:55000"],
        emergency_stop=False,
    )
    assert manifest.is_ip_in_scope("10.77.20.10") is True
    assert manifest.is_ip_in_scope("8.8.8.8") is False
    assert manifest.is_ip_in_scope("169.254.169.254") is False
    assert manifest.is_asset_in_scope("wazuh-agent-001") is True
    assert manifest.is_asset_in_scope("unauthorised-host") is False


@pytest.mark.parametrize(
    "invalid_cidr",
    [
        "0.0.0.0/0",
        "::/0",
        "8.8.8.0/24",
        "1.1.1.1/32",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "10.0.0.0/8",  # Overly broad (/8 < /16 minimum requirement)
    ],
)
def test_scope_manifest_rejects_public_or_broad_cidrs(invalid_cidr: str) -> None:
    with pytest.raises(ValidationError):
        ScopeManifest(allowed_cidrs=[invalid_cidr])


def test_scope_manifest_rejects_wildcard_asset_ids_and_bad_cloud_accounts() -> None:
    with pytest.raises(ValidationError):
        ScopeManifest(allowed_asset_ids=["*"])
    with pytest.raises(ValidationError):
        ScopeManifest(allowed_cloud_accounts=["aws:not-a-12-digit-id"])


@pytest.mark.parametrize(
    "bad_origin",
    [
        "http://10.77.20.10:55000",  # HTTP instead of HTTPS
        "https://169.254.169.254",  # Cloud metadata service IP
        "https://127.0.0.1:8000",  # Loopback
        "https://8.8.8.8:443",  # Public IP
        "https://evil.example.com",  # External domain outside .lab.example.test
        "https://user:pass@10.77.20.10:55000",  # Embedded credentials
        "https://10.77.20.10:55000/api/v1?foo=bar",  # Path/query in origin
    ],
)
def test_scope_manifest_rejects_unsafe_connector_origins(bad_origin: str) -> None:
    with pytest.raises(ValidationError):
        ScopeManifest(allowed_connector_origins=[bad_origin])


def test_verify_egress_url_ssrf_enforcement() -> None:
    manifest = ScopeManifest(
        allowed_cidrs=["10.77.20.0/24"],
        allowed_connector_origins=["https://10.77.20.10:55000"],
    )
    valid_url = "https://10.77.20.10:55000/agents?limit=50"
    assert manifest.verify_egress_url(valid_url) == valid_url

    for malicious_url in [
        "http://10.77.20.10:55000/agents",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.77.20.10:55000/../../etc/passwd",
        "https://10.77.20.10:55000@evil.com/pwn",
        "https://10.77.20.99:55000/agents",
    ]:
        with pytest.raises(ProblemException) as exc_info:
            manifest.verify_egress_url(malicious_url)
        assert exc_info.value.status == 403


def test_compute_parameter_hash_is_deterministic_and_canonical() -> None:
    h1 = compute_parameter_hash(
        "isolate_host",
        "11111111-1111-4111-8111-111111111111",
        {"reason": "containment", "vlan": 30},
    )
    h2 = compute_parameter_hash(
        "isolate_host",
        "11111111-1111-4111-8111-111111111111",
        {"vlan": 30, "reason": "containment"},
    )
    h3 = compute_parameter_hash(
        "isolate_host",
        "11111111-1111-4111-8111-111111111111",
        {"vlan": 99, "reason": "containment"},
    )
    assert len(h1) == 64
    assert h1 == h2
    assert h1 != h3

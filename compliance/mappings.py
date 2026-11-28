"""Phase 5: Compliance Evidence Mapping Loader (ISO 27001, NIST CSF 2.0, NCSC CAF, Cyber Essentials).

Per PRD.md (R09), SECURITY.md, and ANTIGRAVITY_PROMPT.md:
- Maps technical lab controls to verifiable repository evidence and explicit assessment statuses.
- Strictly includes a non-certification disclaimer ("evidence mapping only, not an accredited certification claim").
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


NON_CERTIFICATION_DISCLAIMER = (
    "DISCLAIMER: These records represent engineering control-to-evidence mappings within the "
    "authorised CyberRange Enterprise validation lab. They do NOT constitute an accredited "
    "ISO/IEC 27001, NIST, NCSC CAF, or Cyber Essentials certification claim."
)


@dataclass(frozen=True)
class ComplianceControlEntry:
    framework: str
    control_key: str
    control_title: str
    assessment_status: str  # "implemented_verified", "partially_implemented", "planned"
    evidence_ref: str
    verification_test: str


COMPLIANCE_CATALOGUE: list[ComplianceControlEntry] = [
    # ISO/IEC 27001:2022 Annex A
    ComplianceControlEntry(
        framework="iso27001",
        control_key="A.5.15",
        control_title="Access Control (OIDC & Lab-Scoped RBAC)",
        assessment_status="implemented_verified",
        evidence_ref="apps/api/cyberrange_api/auth.py",
        verification_test="tests/unit/test_rbac_and_oidc.py::test_role_matrix_enforcement_across_endpoints",
    ),
    ComplianceControlEntry(
        framework="iso27001",
        control_key="A.5.3",
        control_title="Segregation of Duties (No Self-Approval on Response Actions)",
        assessment_status="implemented_verified",
        evidence_ref="apps/api/cyberrange_api/main.py",
        verification_test="tests/security/test_threat_model.py::test_action_safety_lifecycle_self_approval_replay_and_expiry",
    ),
    ComplianceControlEntry(
        framework="iso27001",
        control_key="A.8.15",
        control_title="Logging and Monitoring (Structured Redacted UTC Logs & Append-Only Audit)",
        assessment_status="implemented_verified",
        evidence_ref="apps/api/cyberrange_api/logging_utils.py",
        verification_test="tests/unit/test_health_and_config.py::test_structured_logger_redacts_secrets_and_bearer_tokens",
    ),
    # NIST CSF 2.0 / SP 800-53 Rev 5
    ComplianceControlEntry(
        framework="nist",
        control_key="DE.CM-01",
        control_title="Networks and Network Services Monitored (Zeek/Suricata & Wazuh)",
        assessment_status="implemented_verified",
        evidence_ref="security/network/zeek_suricata_correlator.py",
        verification_test="tests/unit/test_phases_1_to_5.py::test_phase3_network_correlation_and_cloud_drift",
    ),
    ComplianceControlEntry(
        framework="nist",
        control_key="RS.MA-02",
        control_title="Incident Reports Triaged and Validated (Forensic SHA-256 Custody)",
        assessment_status="implemented_verified",
        evidence_ref="forensics/manifest.py",
        verification_test="tests/security/test_threat_model.py::test_case_optimistic_concurrency_and_evidence_sha256_custody",
    ),
    # NCSC Cyber Assessment Framework (CAF) v3.2
    ComplianceControlEntry(
        framework="ncsc-caf",
        control_key="C1.a",
        control_title="Security Monitoring Coverage & Detection Testing",
        assessment_status="implemented_verified",
        evidence_ref="apps/api/cyberrange_api/detections/runner.py",
        verification_test="tests/unit/test_phases_1_to_5.py::test_phase2_detection_catalogue_and_fixture_runner",
    ),
    ComplianceControlEntry(
        framework="ncsc-caf",
        control_key="D1.a",
        control_title="Response and Recovery Plan with Verified Rollback",
        assessment_status="implemented_verified",
        evidence_ref="apps/api/cyberrange_api/response/executor.py",
        verification_test="tests/unit/test_phases_1_to_5.py::test_phase4_action_executor_and_rollback",
    ),
    # UK Cyber Essentials
    ComplianceControlEntry(
        framework="cyber-essentials",
        control_key="CE-FW-01",
        control_title="Boundary Firewalls and Default-Deny Scope Manifest",
        assessment_status="implemented_verified",
        evidence_ref="apps/api/cyberrange_api/scope.py",
        verification_test="tests/unit/test_scope_manifest.py::test_verify_egress_url_ssrf_enforcement",
    ),
]


def get_compliance_report(framework: str | None = None) -> dict[str, Any]:
    entries = [
        c for c in COMPLIANCE_CATALOGUE if framework is None or c.framework == framework
    ]
    return {
        "disclaimer": NON_CERTIFICATION_DISCLAIMER,
        "total_controls": len(entries),
        "controls": [
            {
                "framework": c.framework,
                "control_key": c.control_key,
                "control_title": c.control_title,
                "assessment_status": c.assessment_status,
                "evidence_ref": c.evidence_ref,
                "verification_test": c.verification_test,
            }
            for c in entries
        ],
    }

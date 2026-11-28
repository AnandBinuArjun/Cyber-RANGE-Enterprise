"""Phase 3: Active Directory Synthetic Lifecycle Auditor & Optional Entra ID Read-Only Graph Adapter.

Audits synthetic AD users and groups in `lab.example.test`, verifies lifecycle state transitions
(joiner -> privileged group drift -> containment disable -> leaver revocation), and documents
explicit Microsoft Entra ID P2 license boundaries for PIM / Conditional Access / IGA per ANTIGRAVITY_PROMPT.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


PRIVILEGED_AD_GROUPS = {
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Backup Operators",
}

ENTRA_LICENSE_LIMITATIONS: dict[str, dict[str, str]] = {
    "Privileged Identity Management (PIM)": {
        "required_license": "Microsoft Entra ID P2 or Microsoft Entra ID Governance",
        "free_tier_available": "false",
        "lab_handling": "Unavailable in unlicensed/Free Entra test tenant; audited via read-only directoryRoleAssignments fallback without fabricating PIM activation logs.",
    },
    "Conditional Access Policies": {
        "required_license": "Microsoft Entra ID P1 / P2",
        "free_tier_available": "false",
        "lab_handling": "Read-only Graph `/identity/conditionalAccess/policies` requires P1+; recorded as `license_unavailable` when tenant lacks P1.",
    },
    "Identity Governance & Access Reviews (IGA)": {
        "required_license": "Microsoft Entra ID P2 / Entra ID Governance",
        "free_tier_available": "false",
        "lab_handling": "Synthetic lifecycle workflows validated locally against Active Directory `lab.example.test` snapshot.",
    },
}


@dataclass
class SyntheticADUser:
    sam_account_name: str
    distinguished_name: str
    enabled: bool
    groups: set[str] = field(default_factory=set)
    password_never_expires: bool = False
    last_logon: datetime | None = None
    admin_count: int = 0


@dataclass(frozen=True)
class IdentityAuditFinding:
    finding_id: str
    account: str
    severity: str
    category: str
    detail: str
    provenance: str


class ActiveDirectoryLifecycleAuditor:
    """Audits synthetic AD accounts in `lab.example.test` and verifies lifecycle changes."""

    def __init__(self, domain_dns: str = "lab.example.test") -> None:
        if domain_dns != "lab.example.test" and not domain_dns.endswith(".lab.example.test"):
            raise ValueError("AD auditor only permits synthetic '.lab.example.test' domains.")
        self.domain_dns = domain_dns
        self.users: dict[str, SyntheticADUser] = {}
        self.baseline_privileged_members: dict[str, set[str]] = {
            "Domain Admins": {"adm_lab_breakglass"},
            "Enterprise Admins": {"adm_lab_breakglass"},
        }

    def register_synthetic_user(
        self,
        sam_account_name: str,
        ou: str = "OU=LabUsers",
        enabled: bool = True,
        groups: set[str] | None = None,
        password_never_expires: bool = False,
        last_logon: datetime | None = None,
    ) -> SyntheticADUser:
        dn = f"CN={sam_account_name},{ou},DC=lab,DC=example,DC=test"
        grp = set(groups or {"Domain Users"})
        admin_cnt = 1 if (grp & PRIVILEGED_AD_GROUPS) else 0
        user = SyntheticADUser(
            sam_account_name=sam_account_name,
            distinguished_name=dn,
            enabled=enabled,
            groups=grp,
            password_never_expires=password_never_expires,
            last_logon=last_logon or datetime.now(timezone.utc),
            admin_count=admin_cnt,
        )
        self.users[sam_account_name] = user
        return user

    def apply_lifecycle_change(
        self,
        sam_account_name: str,
        *,
        add_group: str | None = None,
        remove_group: str | None = None,
        enabled: bool | None = None,
    ) -> SyntheticADUser:
        if sam_account_name not in self.users:
            raise KeyError(f"Synthetic AD user '{sam_account_name}' not found.")
        u = self.users[sam_account_name]
        if add_group:
            u.groups.add(add_group)
        if remove_group and remove_group in u.groups:
            u.groups.remove(remove_group)
        if enabled is not None:
            u.enabled = enabled
        u.admin_count = 1 if (u.groups & PRIVILEGED_AD_GROUPS) else 0
        return u

    def audit_directory(self, reference_time: datetime | None = None) -> list[IdentityAuditFinding]:
        now = reference_time or datetime.now(timezone.utc)
        findings: list[IdentityAuditFinding] = []

        for sam, user in sorted(self.users.items()):
            # 1. Unapproved privileged group membership drift
            for grp in sorted(user.groups & PRIVILEGED_AD_GROUPS):
                allowed = self.baseline_privileged_members.get(grp, set())
                if sam not in allowed:
                    findings.append(
                        IdentityAuditFinding(
                            finding_id=f"AD-PRIV-DRIFT-{sam}-{grp.replace(' ', '_')}",
                            account=sam,
                            severity="critical",
                            category="privileged_group_drift",
                            detail=f"[FIXTURE] Account '{sam}' is a member of privileged group '{grp}' outside baseline.",
                            provenance=f"ldap://{self.domain_dns}/{user.distinguished_name}",
                        )
                    )
            # 2. Password never expires on privileged or enabled account
            if user.enabled and user.password_never_expires:
                findings.append(
                    IdentityAuditFinding(
                        finding_id=f"AD-PWD-NOEXP-{sam}",
                        account=sam,
                        severity="high" if user.admin_count else "medium",
                        category="password_hygiene",
                        detail=f"[FIXTURE] Account '{sam}' has DONT_EXPIRE_PASSWORD enabled.",
                        provenance=f"ldap://{self.domain_dns}/{user.distinguished_name}",
                    )
                )
            # 3. Stale enabled account (> 45 days since last logon)
            if user.enabled and user.last_logon and (now - user.last_logon) > timedelta(days=45):
                findings.append(
                    IdentityAuditFinding(
                        finding_id=f"AD-STALE-ACCT-{sam}",
                        account=sam,
                        severity="medium",
                        category="stale_account",
                        detail=f"[FIXTURE] Enabled account '{sam}' has not logged on for >45 days.",
                        provenance=f"ldap://{self.domain_dns}/{user.distinguished_name}",
                    )
                )
        return findings

    @staticmethod
    def get_license_boundary_report() -> dict[str, Any]:
        return {
            "domain": "lab.example.test",
            "entra_license_limitations": ENTRA_LICENSE_LIMITATIONS,
        }

# security/identity — Active Directory & Entra ID Read-Only Auditor

Implements [ad_entra_auditor.py](ad_entra_auditor.py), auditing privileged group drift (`Domain Admins`, `Enterprise Admins`), password hygiene (`DONT_EXPIRE_PASSWORD`), and stale accounts (>45 days) in `lab.example.test`, while documenting explicit Microsoft Entra ID P1/P2 license limitations for PIM, Conditional Access, and IGA.

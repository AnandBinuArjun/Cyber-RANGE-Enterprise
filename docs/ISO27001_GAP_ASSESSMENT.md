# ISO/IEC 27001:2022 Sample Gap Assessment

> **This is a sample worksheet for the CyberRange Enterprise lab only.** It is an engineering self-assessment
> against a selected subset of Annex A controls. It is not an audit, a Statement of Applicability, or a
> certification claim.

Scope: the repository and its local fixture environment. Production systems and organisational processes are out of scope.

Rating key: **Implemented (lab)** = implemented and tested in the lab; **Partial** = some evidence, material limits; **Gap** = no operating evidence.

| Control | Title | Rating | Evidence | Gap or limitation |
|---|---|---|---|---|
| A.5.15 | Access control | Implemented (lab) | OIDC validation and six-role RBAC; tests/unit/test_rbac_and_oidc.py | Fixture HS256 key only; no real identity provider |
| A.5.3 | Segregation of duties | Implemented (lab) | No self-approval enforced at API and worker; tests/security | Fixture users only |
| A.8.15 | Logging | Implemented (lab) | Redacted structured UTC logs; append-only audit table | Append-only not enforced by DB permissions |
| A.8.16 | Monitoring activities | Partial | Detection catalogue and Wazuh adapter | No live telemetry; mock transport only |
| A.5.24 | Incident management planning | Partial | 12 case reports, 10 playbooks, approval gate | No exercised incident process |
| A.8.13 | Information backup | Partial | SQLite backup and restore test in tests/unit | PostgreSQL and evidence store restore untested |
| A.8.8 | Management of technical vulnerabilities | Gap | Dependabot and SBOM configured | No scan has been executed |
| A.8.28 | Secure coding | Partial | Typed models, parameterised SQL, redaction tests | No SAST run |
| A.8.32 | Change management | Partial | CONTRIBUTING.md, ADRs, PR template | No enforced branch protection |
| A.5.30 | ICT readiness for continuity | Gap | Rollback commands documented | No recovery exercise |

## Summary

- Controls reviewed: 10
- Implemented (lab): 3
- Partial: 5
- Gap: 2

## Next actions

1. Run dependency, container and secret scans and record results (A.8.8).
2. Execute and record a restore exercise on PostgreSQL (A.8.13, A.5.30).
3. Replace the fixture identity provider with a real OIDC provider (A.5.15).
4. Enforce branch protection and required reviews (A.8.32).

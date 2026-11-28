"""Generate publication documents from repository evidence.

Outputs:
- docs/ATTACK_COVERAGE.md        (derived from the 50 Sigma rules; fixture-tested only)
- docs/portfolio_readiness.json  (honest status per publication target, summary computed)
- docs/ISO27001_GAP_ASSESSMENT.md
- docs/ARCHITECTURE_DIAGRAMS.md
- docs/DEMO_WALKTHROUGH.md
"""

from __future__ import annotations

from collections import defaultdict
import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"

STATUS_LABEL = {
    "complete": "Complete",
    "fixture": "Fixture-validated",
    "partial": "Partial",
    "not_started": "Not started",
}


def attack_coverage() -> str:
    by_tactic: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    techniques: set[str] = set()
    for f in sorted((ROOT / "detections/sigma").glob("*.yml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        tags = [str(t) for t in d.get("tags", [])]
        tech = next((t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d", t)), "n/a")
        tactic = next(
            (t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not re.match(r"attack\.(t\d|v\d)", t)),
            "unmapped",
        )
        by_tactic[tactic.replace("_", " ").title()].append((d["rule_key"], tech, d["title"]))
        techniques.add(tech)
    lines = [
        "# MITRE ATT&CK Coverage Matrix",
        "",
        "Derived mechanically from `detections/sigma/*.yml` tags (ATT&CK Enterprise v15 labels).",
        "",
        "> **Scope of this claim.** A technique is listed only because a rule is tagged with it and passes its own",
        "> synthetic positive and negative fixtures. This is **not** validated detection coverage against real",
        "> telemetry. Coverage by rule count is not coverage of a technique (see `DETECTION_ENGINEERING.md`).",
        "",
        f"Rules: {sum(len(v) for v in by_tactic.values())} | Distinct technique IDs: {len(techniques)} | Tactics: {len(by_tactic)}",
        "",
        "| Tactic | Rules | Technique IDs |",
        "|---|---|---|",
    ]
    for tactic in sorted(by_tactic):
        rows = by_tactic[tactic]
        lines.append(f"| {tactic} | {len(rows)} | {', '.join(sorted({r[1] for r in rows}))} |")
    lines += ["", "## Rule detail", ""]
    for tactic in sorted(by_tactic):
        lines += [f"### {tactic}", "", "| Rule | Technique | Title |", "|---|---|---|"]
        lines += [f"| `{k}` | {t} | {title} |" for k, t, title in by_tactic[tactic]]
        lines.append("")
    lines += [
        "## Known gaps",
        "",
        "- Live validation against real endpoint telemetry has not been performed.",
        "- Required telemetry sources (Sysmon, auditd, CloudTrail, Zeek, Suricata) were not deployed in this build.",
        "- Rule logic uses a simplified selector evaluator, not a full Sigma engine.",
        "",
    ]
    return "\n".join(lines)


ITEMS = [
    ("Deploy a reproducible enterprise lab", "partial", "Compose, Ansible, firewall and AD manifests are authored. Nothing has been deployed; host resources are below LAB_SETUP.md guidance and Docker is not installed on the build host."),
    ("Integrate real SIEM and endpoint telemetry", "not_started", "Wazuh adapter is tested against a mock transport only. No manager or enrolled endpoint exists."),
    ("Publish 50 validated detection rules", "fixture", "50 Sigma rules with SPL and KQL translations; validated on 100 self-authored synthetic fixtures only."),
    ("Document 12 incident investigation scenarios", "fixture", "12 sanitised reports in investigations/, all labelled [FIXTURE]."),
    ("Create 10 incident response playbooks", "fixture", "10 allow-listed playbooks in automation/soar/; execution changes fixture state only."),
    ("Publish 5 threat hunting reports", "fixture", "5 hunt reports in investigations/ using synthetic fixtures."),
    ("Demonstrate AWS and Azure security controls", "partial", "Read-only drift detector tested on fixtures; Terraform is plan-only. No cloud account was used."),
    ("Demonstrate AD and Entra ID security controls", "partial", "Synthetic AD auditor and licence-boundary notes tested on fixtures. No directory or tenant was used."),
    ("Publish a MITRE ATT&CK coverage matrix", "complete", "docs/ATTACK_COVERAGE.md, generated from rule tags with explicit scope caveats."),
    ("Complete a sample ISO 27001 gap assessment", "complete", "docs/ISO27001_GAP_ASSESSMENT.md, a sample worksheet. It is not an audit or certification."),
    ("Publish infrastructure and architecture diagrams", "complete", "docs/ARCHITECTURE_DIAGRAMS.md (Mermaid), consistent with ARCHITECTURE.md and LAB_SETUP.md."),
    ("Record technical demonstration videos", "not_started", "No video recorded. A scripted walkthrough is ready in docs/DEMO_WALKTHROUGH.md."),
    ("Publish sanitised investigation evidence", "fixture", "SHA-256 manifests and custody records are for synthetic artefacts only."),
    ("Implement automated security testing", "partial", "36 local tests (RBAC, IDOR, SSRF, replay, self-approval). CI, Semgrep, Trivy and Gitleaks have not run."),
]


def readiness() -> dict:
    items = [
        {"id": i + 1, "title": t, "status": s, "evidence": e}
        for i, (t, s, e) in enumerate(ITEMS)
    ]
    counts = {k: sum(1 for x in items if x["status"] == k) for k in STATUS_LABEL}
    total = len(items)
    return {
        "note": "Percent counts only 'complete' items. Fixture-validated items are reported separately and are not counted as complete.",
        "total": total,
        "summary": counts,
        "percent_complete": round(100 * counts["complete"] / total),
        "items": items,
    }


ISO_ROWS = [
    ("A.5.15", "Access control", "Implemented (lab)", "OIDC validation and six-role RBAC; tests/unit/test_rbac_and_oidc.py", "Fixture HS256 key only; no real identity provider"),
    ("A.5.3", "Segregation of duties", "Implemented (lab)", "No self-approval enforced at API and worker; tests/security", "Fixture users only"),
    ("A.8.15", "Logging", "Implemented (lab)", "Redacted structured UTC logs; append-only audit table", "Append-only not enforced by DB permissions"),
    ("A.8.16", "Monitoring activities", "Partial", "Detection catalogue and Wazuh adapter", "No live telemetry; mock transport only"),
    ("A.5.24", "Incident management planning", "Partial", "12 case reports, 10 playbooks, approval gate", "No exercised incident process"),
    ("A.8.13", "Information backup", "Partial", "SQLite backup and restore test in tests/unit", "PostgreSQL and evidence store restore untested"),
    ("A.8.8", "Management of technical vulnerabilities", "Gap", "Dependabot and SBOM configured", "No scan has been executed"),
    ("A.8.28", "Secure coding", "Partial", "Typed models, parameterised SQL, redaction tests", "No SAST run"),
    ("A.8.32", "Change management", "Partial", "CONTRIBUTING.md, ADRs, PR template", "No enforced branch protection"),
    ("A.5.30", "ICT readiness for continuity", "Gap", "Rollback commands documented", "No recovery exercise"),
]


def iso_doc() -> str:
    rows = "\n".join(f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in ISO_ROWS)
    return f"""# ISO/IEC 27001:2022 Sample Gap Assessment

> **This is a sample worksheet for the CyberRange Enterprise lab only.** It is an engineering self-assessment
> against a selected subset of Annex A controls. It is not an audit, a Statement of Applicability, or a
> certification claim.

Scope: the repository and its local fixture environment. Production systems and organisational processes are out of scope.

Rating key: **Implemented (lab)** = implemented and tested in the lab; **Partial** = some evidence, material limits; **Gap** = no operating evidence.

| Control | Title | Rating | Evidence | Gap or limitation |
|---|---|---|---|---|
{rows}

## Summary

- Controls reviewed: {len(ISO_ROWS)}
- Implemented (lab): {sum(1 for r in ISO_ROWS if r[2].startswith('Implemented'))}
- Partial: {sum(1 for r in ISO_ROWS if r[2] == 'Partial')}
- Gap: {sum(1 for r in ISO_ROWS if r[2] == 'Gap')}

## Next actions

1. Run dependency, container and secret scans and record results (A.8.8).
2. Execute and record a restore exercise on PostgreSQL (A.8.13, A.5.30).
3. Replace the fixture identity provider with a real OIDC provider (A.5.15).
4. Enforce branch protection and required reviews (A.8.32).
"""


DIAGRAMS = """# Architecture Diagrams

Diagrams reflect `ARCHITECTURE.md` and `LAB_SETUP.md`. Components marked *planned* are not deployed in this build.

## System context

```mermaid
flowchart LR
  subgraph Targets["Target network 10.77.30.0/24 (planned)"]
    E[Windows / Linux / AD endpoints]
  end
  subgraph Monitoring["Monitoring network 10.77.20.0/24 (planned)"]
    W[Wazuh manager]
    N[Zeek / Suricata]
  end
  subgraph Mgmt["Management network 10.77.10.0/24"]
    A[FastAPI service]
    D[(PostgreSQL / SQLite)]
    U[Dashboard]
    G[Approval gate]
    X[Lab action executor]
  end
  E --> W
  N --> W
  W -->|read-only, TLS| A
  A --> D
  U --> A
  A --> G --> X
```

## Response safety sequence

```mermaid
sequenceDiagram
  participant R as Responder
  participant API as API
  participant AP as Approver
  participant W as Worker
  R->>API: POST /actions (Idempotency-Key)
  API-->>R: 201 pending, parameter_hash
  AP->>API: POST /approve (hash)
  API-->>AP: 200 approved (self-approval rejected 403)
  R->>API: POST /execute
  API->>W: outbox job
  W->>W: recheck scope, expiry, heartbeat, emergency stop
  W-->>API: completed or fail-closed
```

## Data model (lab-scoped core)

```mermaid
erDiagram
  LABS ||--o{ MEMBERSHIPS : has
  LABS ||--o{ ASSETS : scopes
  LABS ||--o{ CASES : scopes
  CASES ||--o{ EVIDENCE : holds
  EVIDENCE ||--o{ CUSTODY : logs
  CASES ||--o{ ACTIONS : requests
  ACTIONS ||--o| APPROVALS : receives
  ACTIONS ||--o{ OUTBOX : queues
```

## Delivery pipeline

```mermaid
flowchart LR
  C[Commit] --> L[Lint and tests]
  L --> M[Alembic up/down]
  M --> S[Secret and vulnerability scan]
  S --> B[SBOM]
```
"""

DEMO = """# Demonstration Walkthrough (script)

Status: **scripted, not recorded.** Record only after the release gates in `RELEASE_STATUS.md` are satisfied, and state on screen that data is fixture data.

Prerequisites: seeded database and both local servers running (see README).

| Step | Action | Expected on screen | Spec |
|---|---|---|---|
| 1 | Open `http://127.0.0.1:3000` | Overview, `[FIXTURE]` badge, readiness panel | DESIGN.md |
| 2 | Open Detections, filter by platform | Sigma rule list; open one rule | DETECTION_ENGINEERING.md |
| 3 | Open a case, copy SHA-256 | 64-hex digest and custody entries | SECURITY.md |
| 4 | As `viewer`, create a case | 403 problem response with correlation ID | API_CONTRACTS.md |
| 5 | Playbooks: request, then approve, then execute | Pending, approved, queued | SECURITY.md |
| 6 | Set UI state to stale and disconnected | State banners | DESIGN.md |
| 7 | Narrow the window to phone width | Card-style tables, drawer navigation | DESIGN.md |

Disclose limitations from `RELEASE_STATUS.md` in the narration.
"""


def main() -> None:
    DOCS.mkdir(exist_ok=True)
    (DOCS / "ATTACK_COVERAGE.md").write_text(attack_coverage(), encoding="utf-8")
    (DOCS / "portfolio_readiness.json").write_text(json.dumps(readiness(), indent=2), encoding="utf-8")
    (DOCS / "ISO27001_GAP_ASSESSMENT.md").write_text(iso_doc(), encoding="utf-8")
    (DOCS / "ARCHITECTURE_DIAGRAMS.md").write_text(DIAGRAMS, encoding="utf-8")
    (DOCS / "DEMO_WALKTHROUGH.md").write_text(DEMO, encoding="utf-8")
    r = readiness()
    print("READINESS:", r["summary"], f"{r['percent_complete']}%")


if __name__ == "__main__":
    main()

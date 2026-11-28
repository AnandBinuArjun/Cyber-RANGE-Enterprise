# Product requirements
## Objective
Demonstrate enterprise cybersecurity engineering through real telemetry, detection, investigation, identity controls, cloud security and verified remediation.
## Personas
SOC analyst, detection engineer, incident responder, identity engineer, cloud engineer, auditor and lab administrator.
## Requirements
| ID | Capability | Acceptance criterion | Priority |
|---|---|---|---|
| R01 | Asset inventory | Registered Windows and Linux assets report heartbeat and source provenance | P0 |
| R02 | SIEM | Real Wazuh events searchable by asset, time and severity | P0 |
| R03 | Detection | Versioned rules tested against positive and negative fixtures | P0 |
| R04 | Cases | Analyst creates case from alert, records timeline and exports evidence manifest | P0 |
| R05 | Identity | AD test users and groups audited; lifecycle changes verified | P1 |
| R06 | Cloud | Read-only AWS/Azure inventory and findings with account provenance | P1 |
| R07 | Response | Approved lab-only action with precheck, audit, verification and rollback | P1 |
| R08 | Forensics | Hash-verified evidence and chain of custody | P1 |
| R09 | Governance | Control mapping with evidence and explicit assessment status | P2 |
| R10 | DevSecOps | CI scans code, dependencies, containers and IaC | P0 |
| R11 | Network | Zeek/Suricata events correlated with endpoint alerts | P1 |
| R12 | Integrations | Splunk, Sentinel, TheHive, Shuffle and MISP adapters tested independently | P2 |
## Non-goals
Production MDR, autonomous offensive operations, replacing SIEM storage, certification claims, real personal data.
## Success measures
Target 50 tested detections, 12 documented cases, 10 response playbooks and five hunts. Measure detection latency, false positives on labelled fixtures, evidence completeness and reproducibility; report sample size and limitations. Never invent metrics.
## Delivery gates
Weeks 1–2 local lab; 3–4 ingestion and detection; 5–6 identity/cloud; 7–8 investigations; 9–10 automation and CI; 11–12 reporting and publication. Schedule is indicative. Release only after acceptance tests pass.

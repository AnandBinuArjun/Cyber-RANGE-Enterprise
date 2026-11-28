# Detection engineering
## Lifecycle
Hypothesis -> telemetry prerequisites -> rule -> positive/negative fixtures -> backend translation -> live lab validation -> tuning -> review -> versioned release. Track ATT&CK technique IDs and version; do not infer coverage from rule count alone.
## Initial backlog
| Rule | Source | Validation |
|---|---|---|
| Repeated failed logons | Windows 4625 | Synthetic failed logins vs normal login |
| New privileged group member | Windows 4728/4732 | Approved synthetic group change vs ordinary group change |
| Suspicious script execution | Sysmon/PowerShell logs | Benign labelled script fixture vs normal administration |
| Audit policy change | Windows 4719 | Approved lab policy change vs baseline |
| Cloud IAM policy drift | CloudTrail/Azure activity | Read-only comparison of synthetic policy versions |
| Unusual DNS volume | Zeek | Generated internal DNS fixture vs baseline |
## Rule contract
ID, title, owner, version, severity, ATT&CK references, required fields, query, backend, false positives, test fixtures, status, last validation timestamp. Store Sigma YAML, SPL/KQL translations and YARA rules separately. Translation is not proof of equivalence; test each backend.
## Metrics
Precision and recall on labelled fixtures; detection latency from source event to alert; coverage only for tested techniques with required telemetry. Record missing sources and sample sizes. No fabricated results.
## Hunts
Document hypothesis, time window, query, data sources, results, limitations and follow-up. Use synthetic evidence and benign simulations only.

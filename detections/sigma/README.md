# detections/sigma — Versioned Sigma Detection Rules (50 Rules)

Contains **50 Sigma detection rules** covering Windows Event Logs, Sysmon, Active Directory, Linux `auditd`/`syslog`, AWS CloudTrail/IAM, Azure/Entra ID, Zeek, and Suricata.

Each rule follows the contract in [DETECTION_ENGINEERING.md](../../DETECTION_ENGINEERING.md) and is paired with positive and negative test fixtures in `../fixtures_catalogue_100.json`, evaluated by `apps/api/cyberrange_api/detections/runner.py`.

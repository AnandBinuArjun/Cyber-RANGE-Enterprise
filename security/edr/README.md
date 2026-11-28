# security/edr — Endpoint Detection & Sysmon Telemetry Profiles

Sysmon (EventIDs 1, 3, 7, 8, 10, 11, 13, 15, 22), Windows Defender (EventID 5001), PowerShell Script Block Logging (EventID 4104), and Linux `auditd` telemetry rules are versioned in [../../detections/sigma/](../../detections/sigma/) and ingested via [../../apps/api/cyberrange_api/connectors/wazuh.py](../../apps/api/cyberrange_api/connectors/wazuh.py).

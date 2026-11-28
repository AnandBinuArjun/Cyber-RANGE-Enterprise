# investigations — Sanitised Investigation Reports (12) & Threat Hunts (5)

All 12 case reports strictly follow [../INVESTIGATION_TEMPLATE.md](../INVESTIGATION_TEMPLATE.md) with 64-character hex SHA-256 manifests, append-only custody histories, and ATT&CK v15 mappings.

## Published Investigation Cases (12 / 12)
- [CASE-2026-0001-privileged-group-change.md](CASE-2026-0001-privileged-group-change.md): Rule `WIN-IAM-4728` (T1098) — Synthetic user temp_contractor added to Domain Admins on dc01.lab.example.test
- [CASE-2026-0002-repeated-failed-logons-spray.md](CASE-2026-0002-repeated-failed-logons-spray.md): Rule `WIN-AUTH-4625` (T1110.001) — Password spray (8 failed logons in 2m) against svc_sql_test from 10.77.30.15
- [CASE-2026-0003-encoded-powershell-execution.md](CASE-2026-0003-encoded-powershell-execution.md): Rule `WIN-EXEC-4104` (T1059.001) — Benign labelled encoded PowerShell script block executed on win01.lab.example.test
- [CASE-2026-0004-system-audit-policy-tampering.md](CASE-2026-0004-system-audit-policy-tampering.md): Rule `WIN-AUDIT-4719` (T1562.002) — Windows Security audit policy failure logging removed on win01.lab.example.test
- [CASE-2026-0005-aws-iam-wildcard-policy-drift.md](CASE-2026-0005-aws-iam-wildcard-policy-drift.md): Rule `CLOUD-IAM-DRIFT` (T1098.001) — Wildcard Action:* IAM role policy attached in sandbox account aws:123456789012
- [CASE-2026-0006-zeek-high-entropy-dns-tunnel.md](CASE-2026-0006-zeek-high-entropy-dns-tunnel.md): Rule `NET-ZEEK-DNS` (T1071.004) — 185 queries/min with 52-char subdomain label from 10.77.30.22 to internal DNS
- [CASE-2026-0007-kerberoasting-rc4-ticket-burst.md](CASE-2026-0007-kerberoasting-rc4-ticket-burst.md): Rule `WIN-KRB-4769` (T1558.003) — 24 RC4-encrypted TGS ticket requests for SPN accounts within 3 minutes
- [CASE-2026-0008-sysmon-lsass-handle-access.md](CASE-2026-0008-sysmon-lsass-handle-access.md): Rule `WIN-SYSMON-10-LSASS` (T1003.001) — Non-system process requested VM_READ handle on lsass.exe on win01.lab.example.test
- [CASE-2026-0009-linux-auditd-shadow-access.md](CASE-2026-0009-linux-auditd-shadow-access.md): Rule `LNX-AUDITD-SHADOW` (T1003.008) — Unprivileged UID 1005 read /etc/shadow on lnx01.lab.example.test
- [CASE-2026-0010-aws-cloudtrail-logging-stopped.md](CASE-2026-0010-aws-cloudtrail-logging-stopped.md): Rule `CLOUD-AWS-CLOUDTRAIL-STOP` (T1562.008) — StopLogging call detected in sandbox CloudTrail snapshot for aws:123456789012
- [CASE-2026-0011-azure-subscription-owner-drift.md](CASE-2026-0011-azure-subscription-owner-drift.md): Rule `CLOUD-AZURE-OWNER-ASSIGN` (T1098.003) — Unapproved Owner role assignment detected in sandbox subscription snapshot
- [CASE-2026-0012-suricata-east-west-smb-sweep.md](CASE-2026-0012-suricata-east-west-smb-sweep.md): Rule `NET-SURICATA-SMB-SCAN` (T1046) — Internal host 10.77.30.15 scanned 18 hosts on TCP/445 across 10.77.30.0/24

## Published Threat Hunts (5 / 5)
- [HUNT-2026-01-active_directory_privileged_group_and_acl_drift.md](HUNT-2026-01-active_directory_privileged_group_and_acl_drift.md): ATT&CK `T1098 / T1484.001` — Lead Rule `WIN-IAM-4728`
- [HUNT-2026-02-kerberos_encryption_downgrade_and_spn_ticket_anomalies.md](HUNT-2026-02-kerberos_encryption_downgrade_and_spn_ticket_anomalies.md): ATT&CK `T1558.001 / T1558.003` — Lead Rule `WIN-KRB-4769`
- [HUNT-2026-03-encoded_powershell_and_lolbin_proxy_execution.md](HUNT-2026-03-encoded_powershell_and_lolbin_proxy_execution.md): ATT&CK `T1059.001 / T1218` — Lead Rule `WIN-EXEC-4104`
- [HUNT-2026-04-cloud_sandbox_iam_wildcard_and_logging_tampering.md](HUNT-2026-04-cloud_sandbox_iam_wildcard_and_logging_tampering.md): ATT&CK `T1098.001 / T1562.008` — Lead Rule `CLOUD-IAM-DRIFT`
- [HUNT-2026-05-east_west_dns_beaconing_and_smb_lateral_recon.md](HUNT-2026-05-east_west_dns_beaconing_and_smb_lateral_recon.md): ATT&CK `T1071.004 / T1021.002` — Lead Rule `NET-ZEEK-DNS`

# Splunk SPL Translations for All 50 Validated Detection Rules (v1.0.0)

> **Verification Note (`DETECTION_ENGINEERING.md`)**: Translation is not proof of equivalence; each backend is tested independently against the 100 labelled positive and negative fixtures in `detections/fixtures_catalogue_100.json`.

## 01. `WIN-AUTH-4625` — Repeated Failed Windows Logons (Brute Force / Password Spraying)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-AUTH-4625` (Expected: Match) / `FIXTURE-NEG-WIN-AUTH-4625` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4625
| where FailedCount >= 5
| table _time, host, EventID, FailedCount
```

## 02. `WIN-IAM-4728` — New Member Added to Privileged Active Directory Global Group
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1098` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4728` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4728` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4728
| where PrivilegedGroupMatch >= 1
| table _time, host, EventID, PrivilegedGroupMatch
```

## 03. `WIN-EXEC-4104` — Suspicious PowerShell Script Block Execution (EventID 4104)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1059.001` | **Source**: `windows:powershell`
- **Fixtures**: `FIXTURE-POS-WIN-EXEC-4104` (Expected: Match) / `FIXTURE-NEG-WIN-EXEC-4104` (Expected: No Match)
```spl
index="lab_windows_powershell" EventID=4104
| where EncodedScore >= 1
| table _time, host, EventID, EncodedScore
```

## 04. `WIN-AUDIT-4719` — Windows System Audit Policy Changed (EventID 4719)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1562.002` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-AUDIT-4719` (Expected: Match) / `FIXTURE-NEG-WIN-AUDIT-4719` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4719
| where PolicyRemovedFlag >= 1
| table _time, host, EventID, PolicyRemovedFlag
```

## 05. `CLOUD-IAM-DRIFT` — Cloud IAM Policy Wildcard Privilege Drift
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1098.001` | **Source**: `aws:cloudtrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-IAM-DRIFT` (Expected: Match) / `FIXTURE-NEG-CLOUD-IAM-DRIFT` (Expected: No Match)
```spl
index="lab_aws_cloudtrail" EventCode=9001
| where WildcardActionCount >= 1
| table _time, host, EventCode, WildcardActionCount
```

## 06. `NET-ZEEK-DNS` — Unusual Internal DNS Query Volume or High-Entropy Subdomain (Zeek)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1071.004` | **Source**: `zeek:dns`
- **Fixtures**: `FIXTURE-POS-NET-ZEEK-DNS` (Expected: Match) / `FIXTURE-NEG-NET-ZEEK-DNS` (Expected: No Match)
```spl
index="lab_zeek_dns" EventCode=9002
| where query_count_1m >= 120
| table _time, host, EventCode, query_count_1m
```

## 07. `WIN-IAM-4732` — Account Added to Local Administrators Group (EventID 4732)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1098` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4732` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4732` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4732
| where IsAdminGroup >= 1
| table _time, host, EventID, IsAdminGroup
```

## 08. `WIN-IAM-4720` — Unapproved Local or Domain User Account Created (EventID 4720)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1136.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4720` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4720` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4720
| where OutsideChangeWindow >= 1
| table _time, host, EventID, OutsideChangeWindow
```

## 09. `WIN-IAM-4726` — User Account Deleted After Short Lifespan (EventID 4726)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1531` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4726` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4726` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4726
| where RapidDeleteFlag >= 1
| table _time, host, EventID, RapidDeleteFlag
```

## 10. `WIN-IAM-4740` — Multiple Active Directory Account Lockouts (EventID 4740)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110.003` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4740` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4740` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4740
| where LockoutCount5m >= 3
| table _time, host, EventID, LockoutCount5m
```

## 11. `WIN-KRB-4768` — Kerberos TGT Requested with Weak RC4 Encryption (EventID 4768)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1558.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-KRB-4768` (Expected: Match) / `FIXTURE-NEG-WIN-KRB-4768` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4768
| where WeakEncTypeFlag >= 1
| table _time, host, EventID, WeakEncTypeFlag
```

## 12. `WIN-KRB-4769` — Anomalous Volume of RC4 Kerberos TGS Service Ticket Requests (EventID 4769)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1558.003` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-KRB-4769` (Expected: Match) / `FIXTURE-NEG-WIN-KRB-4769` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4769
| where Rc4TicketCount5m >= 10
| table _time, host, EventID, Rc4TicketCount5m
```

## 13. `WIN-KRB-4771` — Kerberos Pre-Authentication Failures Burst (EventID 4771)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1110.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-KRB-4771` (Expected: Match) / `FIXTURE-NEG-WIN-KRB-4771` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4771
| where FailureCount5m >= 6
| table _time, host, EventID, FailureCount5m
```

## 14. `WIN-AUTH-4776` — High-Rate NTLM Credential Validation Failures on Domain Controller (EventID 4776)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-AUTH-4776` (Expected: Match) / `FIXTURE-NEG-WIN-AUTH-4776` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4776
| where NtlmFailures5m >= 8
| table _time, host, EventID, NtlmFailures5m
```

## 15. `WIN-LOG-1102` — Windows Security Audit Log Cleared (EventID 1102)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1070.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-LOG-1102` (Expected: Match) / `FIXTURE-NEG-WIN-LOG-1102` (Expected: No Match)
```spl
index="lab_windows_security" EventID=1102
| where LogClearedFlag >= 1
| table _time, host, EventID, LogClearedFlag
```

## 16. `WIN-LOG-104` — Windows System Event Log Cleared (EventID 104)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1070.001` | **Source**: `windows:system`
- **Fixtures**: `FIXTURE-POS-WIN-LOG-104` (Expected: Match) / `FIXTURE-NEG-WIN-LOG-104` (Expected: No Match)
```spl
index="lab_windows_system" EventID=104
| where LogClearedFlag >= 1
| table _time, host, EventID, LogClearedFlag
```

## 17. `WIN-SVC-7045` — Suspicious Windows Service Installed from Non-Standard Path (EventID 7045)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1543.003` | **Source**: `windows:system`
- **Fixtures**: `FIXTURE-POS-WIN-SVC-7045` (Expected: Match) / `FIXTURE-NEG-WIN-SVC-7045` (Expected: No Match)
```spl
index="lab_windows_system" EventID=7045
| where UntrustedServicePath >= 1
| table _time, host, EventID, UntrustedServicePath
```

## 18. `WIN-SVC-4697` — Service Installed in Security Context with User-Writable Binary (EventID 4697)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1543.003` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-SVC-4697` (Expected: Match) / `FIXTURE-NEG-WIN-SVC-4697` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4697
| where WritablePathFlag >= 1
| table _time, host, EventID, WritablePathFlag
```

## 19. `WIN-TASK-4698` — Scheduled Task Created Executing Script Interpreter (EventID 4698)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1053.005` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-TASK-4698` (Expected: Match) / `FIXTURE-NEG-WIN-TASK-4698` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4698
| where ScriptInterpreterFlag >= 1
| table _time, host, EventID, ScriptInterpreterFlag
```

## 20. `WIN-TASK-4702` — Scheduled Task Modified to Run as SYSTEM (EventID 4702)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1053.005` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-TASK-4702` (Expected: Match) / `FIXTURE-NEG-WIN-TASK-4702` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4702
| where EscalatedToSystemFlag >= 1
| table _time, host, EventID, EscalatedToSystemFlag
```

## 21. `WIN-PROC-4688` — Rapid Identity and Network Discovery Command Sequence (EventID 4688)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1033` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-PROC-4688` (Expected: Match) / `FIXTURE-NEG-WIN-PROC-4688` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4688
| where ReconBurstCount >= 4
| table _time, host, EventID, ReconBurstCount
```

## 22. `WIN-SYSMON-01-LOLBIN` — Sysmon Process Creation of Proxy Execution LOLBin (Sysmon EventID 1)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1218` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-01-LOLBIN` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-01-LOLBIN` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=1
| where LolbinArgFlag >= 1
| table _time, host, EventID, LolbinArgFlag
```

## 23. `WIN-SYSMON-03-EGRESS` — Script Interpreter Initiating Outbound Network Connection (Sysmon EventID 3)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1071.001` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-03-EGRESS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-03-EGRESS` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=3
| where InterpreterSocketFlag >= 1
| table _time, host, EventID, InterpreterSocketFlag
```

## 24. `WIN-SYSMON-07-UNSIGNED-DLL` — Unsigned DLL Loaded by System Binary from User Directory (Sysmon EventID 7)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1574.002` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-07-UNSIGNED-DLL` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-07-UNSIGNED-DLL` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=7
| where UnsignedUserDirDll >= 1
| table _time, host, EventID, UnsignedUserDirDll
```

## 25. `WIN-SYSMON-08-CREATETHREAD` — CreateRemoteThread Detected into System Process (Sysmon EventID 8)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1055` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-08-CREATETHREAD` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-08-CREATETHREAD` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=8
| where UntrustedSourceProcess >= 1
| table _time, host, EventID, UntrustedSourceProcess
```

## 26. `WIN-SYSMON-10-LSASS` — Suspicious Process Handle Access to LSASS Memory (Sysmon EventID 10)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1003.001` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-10-LSASS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-10-LSASS` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=10
| where LsassReadAccessFlag >= 1
| table _time, host, EventID, LsassReadAccessFlag
```

## 27. `WIN-SYSMON-11-STARTUP` — Executable or Script Dropped in Windows Startup Folder (Sysmon EventID 11)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1547.001` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-11-STARTUP` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-11-STARTUP` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=11
| where StartupFolderDropFlag >= 1
| table _time, host, EventID, StartupFolderDropFlag
```

## 28. `WIN-SYSMON-13-RUNKEY` — Registry Run/RunOnce Persistence Value Modified (Sysmon EventID 13)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1547.001` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-13-RUNKEY` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-13-RUNKEY` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=13
| where RunKeyModifiedFlag >= 1
| table _time, host, EventID, RunKeyModifiedFlag
```

## 29. `WIN-SYSMON-15-ADS` — NTFS Alternate Data Stream Created Containing Script Content (Sysmon EventID 15)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1564.004` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-15-ADS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-15-ADS` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=15
| where ExecutableAdsFlag >= 1
| table _time, host, EventID, ExecutableAdsFlag
```

## 30. `WIN-SYSMON-22-DNS` — Process Querying Known Lab Sinkhole or High-Entropy Domain (Sysmon EventID 22)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1071.004` | **Source**: `windows:sysmon`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-22-DNS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-22-DNS` (Expected: No Match)
```spl
index="lab_windows_sysmon" EventID=22
| where SinkholeQueryFlag >= 1
| table _time, host, EventID, SinkholeQueryFlag
```

## 31. `WIN-SMB-5140` — Remote Administrative Share (ADMIN$/C$) Access by Non-Admin Account (EventID 5140)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1021.002` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-SMB-5140` (Expected: Match) / `FIXTURE-NEG-WIN-SMB-5140` (Expected: No Match)
```spl
index="lab_windows_security" EventID=5140
| where AdminShareAnomalyFlag >= 1
| table _time, host, EventID, AdminShareAnomalyFlag
```

## 32. `WIN-AD-4662-DCSYNC` — Active Directory Directory Replication Rights Abused (DCSync EventID 4662)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1003.006` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-AD-4662-DCSYNC` (Expected: Match) / `FIXTURE-NEG-WIN-AD-4662-DCSYNC` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4662
| where NonDcReplicationFlag >= 1
| table _time, host, EventID, NonDcReplicationFlag
```

## 33. `WIN-GPO-5136` — Unapproved Active Directory Group Policy Object Modified (EventID 5136)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1484.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-GPO-5136` (Expected: Match) / `FIXTURE-NEG-WIN-GPO-5136` (Expected: No Match)
```spl
index="lab_windows_security" EventID=5136
| where UnapprovedGpoEditFlag >= 1
| table _time, host, EventID, UnapprovedGpoEditFlag
```

## 34. `WIN-DEFENDER-5001` — Windows Defender Real-Time Protection Disabled (EventID 5001)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1562.001` | **Source**: `windows:windefend`
- **Fixtures**: `FIXTURE-POS-WIN-DEFENDER-5001` (Expected: Match) / `FIXTURE-NEG-WIN-DEFENDER-5001` (Expected: No Match)
```spl
index="lab_windows_windefend" EventID=5001
| where RealtimeDisabledFlag >= 1
| table _time, host, EventID, RealtimeDisabledFlag
```

## 35. `WIN-FIREWALL-4950` — Windows Firewall Profile Setting Modified to Allow Inbound All (EventID 4950)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1562.004` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-FIREWALL-4950` (Expected: Match) / `FIXTURE-NEG-WIN-FIREWALL-4950` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4950
| where PermissiveRuleFlag >= 1
| table _time, host, EventID, PermissiveRuleFlag
```

## 36. `WIN-WMI-5861` — Permanent WMI Event Consumer Subscription Created (EventID 5861)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1546.003` | **Source**: `windows:wmi`
- **Fixtures**: `FIXTURE-POS-WIN-WMI-5861` (Expected: Match) / `FIXTURE-NEG-WIN-WMI-5861` (Expected: No Match)
```spl
index="lab_windows_wmi" EventID=5861
| where CommandLineConsumerFlag >= 1
| table _time, host, EventID, CommandLineConsumerFlag
```

## 37. `WIN-RDP-4624-TYPE10` — Anomalous Internal RDP Logon Type 10 from Workstation Subnet (EventID 4624)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1021.001` | **Source**: `windows:security`
- **Fixtures**: `FIXTURE-POS-WIN-RDP-4624-TYPE10` (Expected: Match) / `FIXTURE-NEG-WIN-RDP-4624-TYPE10` (Expected: No Match)
```spl
index="lab_windows_security" EventID=4624
| where WorkstationToServerRdpFlag >= 1
| table _time, host, EventID, WorkstationToServerRdpFlag
```

## 38. `LNX-SSH-BRUTE` — Linux SSH Repeated Authentication Failures (sshd)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110.001` | **Source**: `linux:sshd`
- **Fixtures**: `FIXTURE-POS-LNX-SSH-BRUTE` (Expected: Match) / `FIXTURE-NEG-LNX-SSH-BRUTE` (Expected: No Match)
```spl
index="lab_linux_sshd" EventCode=8001
| where SshFailedCount5m >= 6
| table _time, host, EventCode, SshFailedCount5m
```

## 39. `LNX-SUDO-ESC` — Linux Unauthorized Sudoers Modification or Failed Sudo Burst
- **Severity**: `HIGH` | **ATT&CK v15**: `T1548.003` | **Source**: `linux:sudo`
- **Fixtures**: `FIXTURE-POS-LNX-SUDO-ESC` (Expected: Match) / `FIXTURE-NEG-LNX-SUDO-ESC` (Expected: No Match)
```spl
index="lab_linux_sudo" EventCode=8002
| where SudoViolationCount >= 3
| table _time, host, EventCode, SudoViolationCount
```

## 40. `LNX-AUDITD-SHADOW` — Linux Non-Root Process Reading /etc/shadow (auditd)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1003.008` | **Source**: `linux:auditd`
- **Fixtures**: `FIXTURE-POS-LNX-AUDITD-SHADOW` (Expected: Match) / `FIXTURE-NEG-LNX-AUDITD-SHADOW` (Expected: No Match)
```spl
index="lab_linux_auditd" EventCode=8003
| where ShadowReadAnomalyFlag >= 1
| table _time, host, EventCode, ShadowReadAnomalyFlag
```

## 41. `LNX-CRON-PERSIST` — Linux Crontab or /etc/cron.d Modified with Network Fetch Command
- **Severity**: `HIGH` | **ATT&CK v15**: `T1053.003` | **Source**: `linux:cron`
- **Fixtures**: `FIXTURE-POS-LNX-CRON-PERSIST` (Expected: Match) / `FIXTURE-NEG-LNX-CRON-PERSIST` (Expected: No Match)
```spl
index="lab_linux_cron" EventCode=8004
| where SuspiciousCronEntryFlag >= 1
| table _time, host, EventCode, SuspiciousCronEntryFlag
```

## 42. `LNX-KERNEL-INSMOD` — Linux Unsigned Kernel Module Loaded via insmod/modprobe
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1547.006` | **Source**: `linux:auditd`
- **Fixtures**: `FIXTURE-POS-LNX-KERNEL-INSMOD` (Expected: Match) / `FIXTURE-NEG-LNX-KERNEL-INSMOD` (Expected: No Match)
```spl
index="lab_linux_auditd" EventCode=8005
| where UnsignedLkmFlag >= 1
| table _time, host, EventCode, UnsignedLkmFlag
```

## 43. `CLOUD-AWS-CLOUDTRAIL-STOP` — AWS CloudTrail StopLogging or DeleteTrail Invoked
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1562.008` | **Source**: `aws:cloudtrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-CLOUDTRAIL-STOP` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-CLOUDTRAIL-STOP` (Expected: No Match)
```spl
index="lab_aws_cloudtrail" EventCode=9003
| where TrailStoppedFlag >= 1
| table _time, host, EventCode, TrailStoppedFlag
```

## 44. `CLOUD-AWS-S3-PUBLIC` — AWS S3 Bucket Public Access Block Disabled or Public Policy Attached
- **Severity**: `HIGH` | **ATT&CK v15**: `T1530` | **Source**: `aws:cloudtrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-S3-PUBLIC` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-S3-PUBLIC` (Expected: No Match)
```spl
index="lab_aws_cloudtrail" EventCode=9004
| where PublicBucketExposureFlag >= 1
| table _time, host, EventCode, PublicBucketExposureFlag
```

## 45. `CLOUD-AWS-ROOT-CONSOLE` — AWS Root Account Console Login or Access Key Creation
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1078.004` | **Source**: `aws:cloudtrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-ROOT-CONSOLE` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-ROOT-CONSOLE` (Expected: No Match)
```spl
index="lab_aws_cloudtrail" EventCode=9005
| where RootIdentityActivityFlag >= 1
| table _time, host, EventCode, RootIdentityActivityFlag
```

## 46. `CLOUD-AWS-SG-INGRESS` — AWS Security Group Ingress Opened to 0.0.0.0/0 on Port 22 or 3389
- **Severity**: `HIGH` | **ATT&CK v15**: `T1562.007` | **Source**: `aws:cloudtrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-SG-INGRESS` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-SG-INGRESS` (Expected: No Match)
```spl
index="lab_aws_cloudtrail" EventCode=9006
| where WorldOpenManagementPortFlag >= 1
| table _time, host, EventCode, WorldOpenManagementPortFlag
```

## 47. `CLOUD-AZURE-OWNER-ASSIGN` — Azure Subscription Owner or User Access Administrator Role Assigned
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1098.003` | **Source**: `azure:activitylogs`
- **Fixtures**: `FIXTURE-POS-CLOUD-AZURE-OWNER-ASSIGN` (Expected: Match) / `FIXTURE-NEG-CLOUD-AZURE-OWNER-ASSIGN` (Expected: No Match)
```spl
index="lab_azure_activitylogs" EventCode=9007
| where UnapprovedOwnerAssignmentFlag >= 1
| table _time, host, EventCode, UnapprovedOwnerAssignmentFlag
```

## 48. `CLOUD-ENTRA-APP-SECRET` — Microsoft Entra Service Principal New Client Secret or Certificate Added
- **Severity**: `HIGH` | **ATT&CK v15**: `T1098.001` | **Source**: `azure:auditlogs`
- **Fixtures**: `FIXTURE-POS-CLOUD-ENTRA-APP-SECRET` (Expected: Match) / `FIXTURE-NEG-CLOUD-ENTRA-APP-SECRET` (Expected: No Match)
```spl
index="lab_azure_auditlogs" EventCode=9008
| where CredentialAddedToHighPrivAppFlag >= 1
| table _time, host, EventCode, CredentialAddedToHighPrivAppFlag
```

## 49. `NET-ZEEK-BEACON` — Zeek Periodic Outbound Connection Beaconing Pattern Detected
- **Severity**: `HIGH` | **ATT&CK v15**: `T1071.001` | **Source**: `zeek:conn`
- **Fixtures**: `FIXTURE-POS-NET-ZEEK-BEACON` (Expected: Match) / `FIXTURE-NEG-NET-ZEEK-BEACON` (Expected: No Match)
```spl
index="lab_zeek_conn" EventCode=9009
| where PeriodicBeaconConfidencePct >= 85
| table _time, host, EventCode, PeriodicBeaconConfidencePct
```

## 50. `NET-SURICATA-SMB-SCAN` — Suricata Internal East-West SMB Port 445 Sweep Across Target Subnet
- **Severity**: `HIGH` | **ATT&CK v15**: `T1046` | **Source**: `suricata:eve`
- **Fixtures**: `FIXTURE-POS-NET-SURICATA-SMB-SCAN` (Expected: Match) / `FIXTURE-NEG-NET-SURICATA-SMB-SCAN` (Expected: No Match)
```spl
index="lab_suricata_eve" EventCode=9010
| where UniqueInternalTargets1m >= 10
| table _time, host, EventCode, UniqueInternalTargets1m
```

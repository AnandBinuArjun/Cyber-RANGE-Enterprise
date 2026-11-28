# Microsoft Sentinel KQL Translations for All 50 Validated Detection Rules (v1.0.0)

> **Verification Note (`DETECTION_ENGINEERING.md`)**: Translation is not proof of equivalence; each backend is tested independently against the 100 labelled positive and negative fixtures in `detections/fixtures_catalogue_100.json`.

## 01. `WIN-AUTH-4625` — Repeated Failed Windows Logons (Brute Force / Password Spraying)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-AUTH-4625` (Expected: Match) / `FIXTURE-NEG-WIN-AUTH-4625` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4625 and FailedCount >= 5
| project TimeGenerated, Computer, EventID, FailedCount
```

## 02. `WIN-IAM-4728` — New Member Added to Privileged Active Directory Global Group
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1098` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4728` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4728` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4728 and PrivilegedGroupMatch >= 1
| project TimeGenerated, Computer, EventID, PrivilegedGroupMatch
```

## 03. `WIN-EXEC-4104` — Suspicious PowerShell Script Block Execution (EventID 4104)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1059.001` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-WIN-EXEC-4104` (Expected: Match) / `FIXTURE-NEG-WIN-EXEC-4104` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventID == 4104 and EncodedScore >= 1
| project TimeGenerated, Computer, EventID, EncodedScore
```

## 04. `WIN-AUDIT-4719` — Windows System Audit Policy Changed (EventID 4719)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1562.002` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-AUDIT-4719` (Expected: Match) / `FIXTURE-NEG-WIN-AUDIT-4719` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4719 and PolicyRemovedFlag >= 1
| project TimeGenerated, Computer, EventID, PolicyRemovedFlag
```

## 05. `CLOUD-IAM-DRIFT` — Cloud IAM Policy Wildcard Privilege Drift
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1098.001` | **Table**: `AWSCloudTrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-IAM-DRIFT` (Expected: Match) / `FIXTURE-NEG-CLOUD-IAM-DRIFT` (Expected: No Match)
```kql
AWSCloudTrail
| where EventCode == 9001 and WildcardActionCount >= 1
| project TimeGenerated, Computer, EventCode, WildcardActionCount
```

## 06. `NET-ZEEK-DNS` — Unusual Internal DNS Query Volume or High-Entropy Subdomain (Zeek)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1071.004` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-NET-ZEEK-DNS` (Expected: Match) / `FIXTURE-NEG-NET-ZEEK-DNS` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventCode == 9002 and query_count_1m >= 120
| project TimeGenerated, Computer, EventCode, query_count_1m
```

## 07. `WIN-IAM-4732` — Account Added to Local Administrators Group (EventID 4732)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1098` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4732` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4732` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4732 and IsAdminGroup >= 1
| project TimeGenerated, Computer, EventID, IsAdminGroup
```

## 08. `WIN-IAM-4720` — Unapproved Local or Domain User Account Created (EventID 4720)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1136.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4720` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4720` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4720 and OutsideChangeWindow >= 1
| project TimeGenerated, Computer, EventID, OutsideChangeWindow
```

## 09. `WIN-IAM-4726` — User Account Deleted After Short Lifespan (EventID 4726)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1531` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4726` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4726` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4726 and RapidDeleteFlag >= 1
| project TimeGenerated, Computer, EventID, RapidDeleteFlag
```

## 10. `WIN-IAM-4740` — Multiple Active Directory Account Lockouts (EventID 4740)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110.003` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-IAM-4740` (Expected: Match) / `FIXTURE-NEG-WIN-IAM-4740` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4740 and LockoutCount5m >= 3
| project TimeGenerated, Computer, EventID, LockoutCount5m
```

## 11. `WIN-KRB-4768` — Kerberos TGT Requested with Weak RC4 Encryption (EventID 4768)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1558.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-KRB-4768` (Expected: Match) / `FIXTURE-NEG-WIN-KRB-4768` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4768 and WeakEncTypeFlag >= 1
| project TimeGenerated, Computer, EventID, WeakEncTypeFlag
```

## 12. `WIN-KRB-4769` — Anomalous Volume of RC4 Kerberos TGS Service Ticket Requests (EventID 4769)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1558.003` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-KRB-4769` (Expected: Match) / `FIXTURE-NEG-WIN-KRB-4769` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4769 and Rc4TicketCount5m >= 10
| project TimeGenerated, Computer, EventID, Rc4TicketCount5m
```

## 13. `WIN-KRB-4771` — Kerberos Pre-Authentication Failures Burst (EventID 4771)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1110.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-KRB-4771` (Expected: Match) / `FIXTURE-NEG-WIN-KRB-4771` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4771 and FailureCount5m >= 6
| project TimeGenerated, Computer, EventID, FailureCount5m
```

## 14. `WIN-AUTH-4776` — High-Rate NTLM Credential Validation Failures on Domain Controller (EventID 4776)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-AUTH-4776` (Expected: Match) / `FIXTURE-NEG-WIN-AUTH-4776` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4776 and NtlmFailures5m >= 8
| project TimeGenerated, Computer, EventID, NtlmFailures5m
```

## 15. `WIN-LOG-1102` — Windows Security Audit Log Cleared (EventID 1102)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1070.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-LOG-1102` (Expected: Match) / `FIXTURE-NEG-WIN-LOG-1102` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 1102 and LogClearedFlag >= 1
| project TimeGenerated, Computer, EventID, LogClearedFlag
```

## 16. `WIN-LOG-104` — Windows System Event Log Cleared (EventID 104)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1070.001` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-WIN-LOG-104` (Expected: Match) / `FIXTURE-NEG-WIN-LOG-104` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventID == 104 and LogClearedFlag >= 1
| project TimeGenerated, Computer, EventID, LogClearedFlag
```

## 17. `WIN-SVC-7045` — Suspicious Windows Service Installed from Non-Standard Path (EventID 7045)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1543.003` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SVC-7045` (Expected: Match) / `FIXTURE-NEG-WIN-SVC-7045` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventID == 7045 and UntrustedServicePath >= 1
| project TimeGenerated, Computer, EventID, UntrustedServicePath
```

## 18. `WIN-SVC-4697` — Service Installed in Security Context with User-Writable Binary (EventID 4697)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1543.003` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-SVC-4697` (Expected: Match) / `FIXTURE-NEG-WIN-SVC-4697` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4697 and WritablePathFlag >= 1
| project TimeGenerated, Computer, EventID, WritablePathFlag
```

## 19. `WIN-TASK-4698` — Scheduled Task Created Executing Script Interpreter (EventID 4698)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1053.005` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-TASK-4698` (Expected: Match) / `FIXTURE-NEG-WIN-TASK-4698` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4698 and ScriptInterpreterFlag >= 1
| project TimeGenerated, Computer, EventID, ScriptInterpreterFlag
```

## 20. `WIN-TASK-4702` — Scheduled Task Modified to Run as SYSTEM (EventID 4702)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1053.005` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-TASK-4702` (Expected: Match) / `FIXTURE-NEG-WIN-TASK-4702` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4702 and EscalatedToSystemFlag >= 1
| project TimeGenerated, Computer, EventID, EscalatedToSystemFlag
```

## 21. `WIN-PROC-4688` — Rapid Identity and Network Discovery Command Sequence (EventID 4688)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1033` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-PROC-4688` (Expected: Match) / `FIXTURE-NEG-WIN-PROC-4688` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4688 and ReconBurstCount >= 4
| project TimeGenerated, Computer, EventID, ReconBurstCount
```

## 22. `WIN-SYSMON-01-LOLBIN` — Sysmon Process Creation of Proxy Execution LOLBin (Sysmon EventID 1)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1218` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-01-LOLBIN` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-01-LOLBIN` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 1 and LolbinArgFlag >= 1
| project TimeGenerated, Computer, EventID, LolbinArgFlag
```

## 23. `WIN-SYSMON-03-EGRESS` — Script Interpreter Initiating Outbound Network Connection (Sysmon EventID 3)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1071.001` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-03-EGRESS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-03-EGRESS` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 3 and InterpreterSocketFlag >= 1
| project TimeGenerated, Computer, EventID, InterpreterSocketFlag
```

## 24. `WIN-SYSMON-07-UNSIGNED-DLL` — Unsigned DLL Loaded by System Binary from User Directory (Sysmon EventID 7)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1574.002` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-07-UNSIGNED-DLL` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-07-UNSIGNED-DLL` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 7 and UnsignedUserDirDll >= 1
| project TimeGenerated, Computer, EventID, UnsignedUserDirDll
```

## 25. `WIN-SYSMON-08-CREATETHREAD` — CreateRemoteThread Detected into System Process (Sysmon EventID 8)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1055` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-08-CREATETHREAD` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-08-CREATETHREAD` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 8 and UntrustedSourceProcess >= 1
| project TimeGenerated, Computer, EventID, UntrustedSourceProcess
```

## 26. `WIN-SYSMON-10-LSASS` — Suspicious Process Handle Access to LSASS Memory (Sysmon EventID 10)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1003.001` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-10-LSASS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-10-LSASS` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 10 and LsassReadAccessFlag >= 1
| project TimeGenerated, Computer, EventID, LsassReadAccessFlag
```

## 27. `WIN-SYSMON-11-STARTUP` — Executable or Script Dropped in Windows Startup Folder (Sysmon EventID 11)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1547.001` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-11-STARTUP` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-11-STARTUP` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 11 and StartupFolderDropFlag >= 1
| project TimeGenerated, Computer, EventID, StartupFolderDropFlag
```

## 28. `WIN-SYSMON-13-RUNKEY` — Registry Run/RunOnce Persistence Value Modified (Sysmon EventID 13)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1547.001` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-13-RUNKEY` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-13-RUNKEY` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 13 and RunKeyModifiedFlag >= 1
| project TimeGenerated, Computer, EventID, RunKeyModifiedFlag
```

## 29. `WIN-SYSMON-15-ADS` — NTFS Alternate Data Stream Created Containing Script Content (Sysmon EventID 15)
- **Severity**: `MEDIUM` | **ATT&CK v15**: `T1564.004` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-15-ADS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-15-ADS` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 15 and ExecutableAdsFlag >= 1
| project TimeGenerated, Computer, EventID, ExecutableAdsFlag
```

## 30. `WIN-SYSMON-22-DNS` — Process Querying Known Lab Sinkhole or High-Entropy Domain (Sysmon EventID 22)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1071.004` | **Table**: `SysmonEvent_CL`
- **Fixtures**: `FIXTURE-POS-WIN-SYSMON-22-DNS` (Expected: Match) / `FIXTURE-NEG-WIN-SYSMON-22-DNS` (Expected: No Match)
```kql
SysmonEvent_CL
| where EventID == 22 and SinkholeQueryFlag >= 1
| project TimeGenerated, Computer, EventID, SinkholeQueryFlag
```

## 31. `WIN-SMB-5140` — Remote Administrative Share (ADMIN$/C$) Access by Non-Admin Account (EventID 5140)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1021.002` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-SMB-5140` (Expected: Match) / `FIXTURE-NEG-WIN-SMB-5140` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 5140 and AdminShareAnomalyFlag >= 1
| project TimeGenerated, Computer, EventID, AdminShareAnomalyFlag
```

## 32. `WIN-AD-4662-DCSYNC` — Active Directory Directory Replication Rights Abused (DCSync EventID 4662)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1003.006` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-AD-4662-DCSYNC` (Expected: Match) / `FIXTURE-NEG-WIN-AD-4662-DCSYNC` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4662 and NonDcReplicationFlag >= 1
| project TimeGenerated, Computer, EventID, NonDcReplicationFlag
```

## 33. `WIN-GPO-5136` — Unapproved Active Directory Group Policy Object Modified (EventID 5136)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1484.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-GPO-5136` (Expected: Match) / `FIXTURE-NEG-WIN-GPO-5136` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 5136 and UnapprovedGpoEditFlag >= 1
| project TimeGenerated, Computer, EventID, UnapprovedGpoEditFlag
```

## 34. `WIN-DEFENDER-5001` — Windows Defender Real-Time Protection Disabled (EventID 5001)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1562.001` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-WIN-DEFENDER-5001` (Expected: Match) / `FIXTURE-NEG-WIN-DEFENDER-5001` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventID == 5001 and RealtimeDisabledFlag >= 1
| project TimeGenerated, Computer, EventID, RealtimeDisabledFlag
```

## 35. `WIN-FIREWALL-4950` — Windows Firewall Profile Setting Modified to Allow Inbound All (EventID 4950)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1562.004` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-FIREWALL-4950` (Expected: Match) / `FIXTURE-NEG-WIN-FIREWALL-4950` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4950 and PermissiveRuleFlag >= 1
| project TimeGenerated, Computer, EventID, PermissiveRuleFlag
```

## 36. `WIN-WMI-5861` — Permanent WMI Event Consumer Subscription Created (EventID 5861)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1546.003` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-WIN-WMI-5861` (Expected: Match) / `FIXTURE-NEG-WIN-WMI-5861` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventID == 5861 and CommandLineConsumerFlag >= 1
| project TimeGenerated, Computer, EventID, CommandLineConsumerFlag
```

## 37. `WIN-RDP-4624-TYPE10` — Anomalous Internal RDP Logon Type 10 from Workstation Subnet (EventID 4624)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1021.001` | **Table**: `SecurityEvent`
- **Fixtures**: `FIXTURE-POS-WIN-RDP-4624-TYPE10` (Expected: Match) / `FIXTURE-NEG-WIN-RDP-4624-TYPE10` (Expected: No Match)
```kql
SecurityEvent
| where EventID == 4624 and WorkstationToServerRdpFlag >= 1
| project TimeGenerated, Computer, EventID, WorkstationToServerRdpFlag
```

## 38. `LNX-SSH-BRUTE` — Linux SSH Repeated Authentication Failures (sshd)
- **Severity**: `HIGH` | **ATT&CK v15**: `T1110.001` | **Table**: `Syslog`
- **Fixtures**: `FIXTURE-POS-LNX-SSH-BRUTE` (Expected: Match) / `FIXTURE-NEG-LNX-SSH-BRUTE` (Expected: No Match)
```kql
Syslog
| where EventCode == 8001 and SshFailedCount5m >= 6
| project TimeGenerated, Computer, EventCode, SshFailedCount5m
```

## 39. `LNX-SUDO-ESC` — Linux Unauthorized Sudoers Modification or Failed Sudo Burst
- **Severity**: `HIGH` | **ATT&CK v15**: `T1548.003` | **Table**: `Syslog`
- **Fixtures**: `FIXTURE-POS-LNX-SUDO-ESC` (Expected: Match) / `FIXTURE-NEG-LNX-SUDO-ESC` (Expected: No Match)
```kql
Syslog
| where EventCode == 8002 and SudoViolationCount >= 3
| project TimeGenerated, Computer, EventCode, SudoViolationCount
```

## 40. `LNX-AUDITD-SHADOW` — Linux Non-Root Process Reading /etc/shadow (auditd)
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1003.008` | **Table**: `Syslog`
- **Fixtures**: `FIXTURE-POS-LNX-AUDITD-SHADOW` (Expected: Match) / `FIXTURE-NEG-LNX-AUDITD-SHADOW` (Expected: No Match)
```kql
Syslog
| where EventCode == 8003 and ShadowReadAnomalyFlag >= 1
| project TimeGenerated, Computer, EventCode, ShadowReadAnomalyFlag
```

## 41. `LNX-CRON-PERSIST` — Linux Crontab or /etc/cron.d Modified with Network Fetch Command
- **Severity**: `HIGH` | **ATT&CK v15**: `T1053.003` | **Table**: `Syslog`
- **Fixtures**: `FIXTURE-POS-LNX-CRON-PERSIST` (Expected: Match) / `FIXTURE-NEG-LNX-CRON-PERSIST` (Expected: No Match)
```kql
Syslog
| where EventCode == 8004 and SuspiciousCronEntryFlag >= 1
| project TimeGenerated, Computer, EventCode, SuspiciousCronEntryFlag
```

## 42. `LNX-KERNEL-INSMOD` — Linux Unsigned Kernel Module Loaded via insmod/modprobe
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1547.006` | **Table**: `Syslog`
- **Fixtures**: `FIXTURE-POS-LNX-KERNEL-INSMOD` (Expected: Match) / `FIXTURE-NEG-LNX-KERNEL-INSMOD` (Expected: No Match)
```kql
Syslog
| where EventCode == 8005 and UnsignedLkmFlag >= 1
| project TimeGenerated, Computer, EventCode, UnsignedLkmFlag
```

## 43. `CLOUD-AWS-CLOUDTRAIL-STOP` — AWS CloudTrail StopLogging or DeleteTrail Invoked
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1562.008` | **Table**: `AWSCloudTrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-CLOUDTRAIL-STOP` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-CLOUDTRAIL-STOP` (Expected: No Match)
```kql
AWSCloudTrail
| where EventCode == 9003 and TrailStoppedFlag >= 1
| project TimeGenerated, Computer, EventCode, TrailStoppedFlag
```

## 44. `CLOUD-AWS-S3-PUBLIC` — AWS S3 Bucket Public Access Block Disabled or Public Policy Attached
- **Severity**: `HIGH` | **ATT&CK v15**: `T1530` | **Table**: `AWSCloudTrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-S3-PUBLIC` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-S3-PUBLIC` (Expected: No Match)
```kql
AWSCloudTrail
| where EventCode == 9004 and PublicBucketExposureFlag >= 1
| project TimeGenerated, Computer, EventCode, PublicBucketExposureFlag
```

## 45. `CLOUD-AWS-ROOT-CONSOLE` — AWS Root Account Console Login or Access Key Creation
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1078.004` | **Table**: `AWSCloudTrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-ROOT-CONSOLE` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-ROOT-CONSOLE` (Expected: No Match)
```kql
AWSCloudTrail
| where EventCode == 9005 and RootIdentityActivityFlag >= 1
| project TimeGenerated, Computer, EventCode, RootIdentityActivityFlag
```

## 46. `CLOUD-AWS-SG-INGRESS` — AWS Security Group Ingress Opened to 0.0.0.0/0 on Port 22 or 3389
- **Severity**: `HIGH` | **ATT&CK v15**: `T1562.007` | **Table**: `AWSCloudTrail`
- **Fixtures**: `FIXTURE-POS-CLOUD-AWS-SG-INGRESS` (Expected: Match) / `FIXTURE-NEG-CLOUD-AWS-SG-INGRESS` (Expected: No Match)
```kql
AWSCloudTrail
| where EventCode == 9006 and WorldOpenManagementPortFlag >= 1
| project TimeGenerated, Computer, EventCode, WorldOpenManagementPortFlag
```

## 47. `CLOUD-AZURE-OWNER-ASSIGN` — Azure Subscription Owner or User Access Administrator Role Assigned
- **Severity**: `CRITICAL` | **ATT&CK v15**: `T1098.003` | **Table**: `AzureActivity`
- **Fixtures**: `FIXTURE-POS-CLOUD-AZURE-OWNER-ASSIGN` (Expected: Match) / `FIXTURE-NEG-CLOUD-AZURE-OWNER-ASSIGN` (Expected: No Match)
```kql
AzureActivity
| where EventCode == 9007 and UnapprovedOwnerAssignmentFlag >= 1
| project TimeGenerated, Computer, EventCode, UnapprovedOwnerAssignmentFlag
```

## 48. `CLOUD-ENTRA-APP-SECRET` — Microsoft Entra Service Principal New Client Secret or Certificate Added
- **Severity**: `HIGH` | **ATT&CK v15**: `T1098.001` | **Table**: `AzureActivity`
- **Fixtures**: `FIXTURE-POS-CLOUD-ENTRA-APP-SECRET` (Expected: Match) / `FIXTURE-NEG-CLOUD-ENTRA-APP-SECRET` (Expected: No Match)
```kql
AzureActivity
| where EventCode == 9008 and CredentialAddedToHighPrivAppFlag >= 1
| project TimeGenerated, Computer, EventCode, CredentialAddedToHighPrivAppFlag
```

## 49. `NET-ZEEK-BEACON` — Zeek Periodic Outbound Connection Beaconing Pattern Detected
- **Severity**: `HIGH` | **ATT&CK v15**: `T1071.001` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-NET-ZEEK-BEACON` (Expected: Match) / `FIXTURE-NEG-NET-ZEEK-BEACON` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventCode == 9009 and PeriodicBeaconConfidencePct >= 85
| project TimeGenerated, Computer, EventCode, PeriodicBeaconConfidencePct
```

## 50. `NET-SURICATA-SMB-SCAN` — Suricata Internal East-West SMB Port 445 Sweep Across Target Subnet
- **Severity**: `HIGH` | **ATT&CK v15**: `T1046` | **Table**: `ZeekSuricata_CL`
- **Fixtures**: `FIXTURE-POS-NET-SURICATA-SMB-SCAN` (Expected: Match) / `FIXTURE-NEG-NET-SURICATA-SMB-SCAN` (Expected: No Match)
```kql
ZeekSuricata_CL
| where EventCode == 9010 and UniqueInternalTargets1m >= 10
| project TimeGenerated, Computer, EventCode, UniqueInternalTargets1m
```

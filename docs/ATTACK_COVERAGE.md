# MITRE ATT&CK Coverage Matrix

Derived mechanically from `detections/sigma/*.yml` tags (ATT&CK Enterprise v15 labels).

> **Scope of this claim.** A technique is listed only because a rule is tagged with it and passes its own
> synthetic positive and negative fixtures. This is **not** validated detection coverage against real
> telemetry. Coverage by rule count is not coverage of a technique (see `DETECTION_ENGINEERING.md`).

Rules: 50 | Distinct technique IDs: 40 | Tactics: 10

| Tactic | Rules | Technique IDs |
|---|---|---|
| Command And Control | 4 | T1071.001, T1071.004 |
| Credential Access | 10 | T1003.001, T1003.006, T1003.008, T1110, T1110.001, T1110.003, T1558.001, T1558.003 |
| Defense Evasion | 11 | T1070.001, T1218, T1484.001, T1562.001, T1562.002, T1562.004, T1562.007, T1562.008, T1564.004, T1574.002 |
| Discovery | 2 | T1033, T1046 |
| Execution | 1 | T1059.001 |
| Exfiltration | 1 | T1530 |
| Impact | 1 | T1531 |
| Lateral Movement | 2 | T1021.001, T1021.002 |
| Persistence | 14 | T1053.003, T1053.005, T1098, T1098.001, T1098.003, T1136.001, T1543.003, T1546.003, T1547.001, T1547.006 |
| Privilege Escalation | 4 | T1053.005, T1055, T1078.004, T1548.003 |

## Rule detail

### Command And Control

| Rule | Technique | Title |
|---|---|---|
| `WIN-SYSMON-03-EGRESS` | T1071.001 | Script Interpreter Initiating Outbound Network Connection (Sysmon EventID 3) |
| `WIN-SYSMON-22-DNS` | T1071.004 | Process Querying Known Lab Sinkhole or High-Entropy Domain (Sysmon EventID 22) |
| `NET-ZEEK-BEACON` | T1071.001 | Zeek Periodic Outbound Connection Beaconing Pattern Detected |
| `NET-ZEEK-DNS` | T1071.004 | Unusual Internal DNS Query Volume or High-Entropy Subdomain (Zeek) |

### Credential Access

| Rule | Technique | Title |
|---|---|---|
| `WIN-IAM-4740` | T1110.003 | Multiple Active Directory Account Lockouts (EventID 4740) |
| `WIN-KRB-4768` | T1558.001 | Kerberos TGT Requested with Weak RC4 Encryption (EventID 4768) |
| `WIN-KRB-4769` | T1558.003 | Anomalous Volume of RC4 Kerberos TGS Service Ticket Requests (EventID 4769) |
| `WIN-KRB-4771` | T1110.001 | Kerberos Pre-Authentication Failures Burst (EventID 4771) |
| `WIN-AUTH-4776` | T1110 | High-Rate NTLM Credential Validation Failures on Domain Controller (EventID 4776) |
| `WIN-SYSMON-10-LSASS` | T1003.001 | Suspicious Process Handle Access to LSASS Memory (Sysmon EventID 10) |
| `WIN-AD-4662-DCSYNC` | T1003.006 | Active Directory Directory Replication Rights Abused (DCSync EventID 4662) |
| `LNX-SSH-BRUTE` | T1110.001 | Linux SSH Repeated Authentication Failures (sshd) |
| `LNX-AUDITD-SHADOW` | T1003.008 | Linux Non-Root Process Reading /etc/shadow (auditd) |
| `WIN-AUTH-4625` | T1110.001 | Repeated Failed Windows Logons (Brute Force / Password Spraying) |

### Defense Evasion

| Rule | Technique | Title |
|---|---|---|
| `WIN-LOG-1102` | T1070.001 | Windows Security Audit Log Cleared (EventID 1102) |
| `WIN-LOG-104` | T1070.001 | Windows System Event Log Cleared (EventID 104) |
| `WIN-SYSMON-01-LOLBIN` | T1218 | Sysmon Process Creation of Proxy Execution LOLBin (Sysmon EventID 1) |
| `WIN-SYSMON-07-UNSIGNED-DLL` | T1574.002 | Unsigned DLL Loaded by System Binary from User Directory (Sysmon EventID 7) |
| `WIN-SYSMON-15-ADS` | T1564.004 | NTFS Alternate Data Stream Created Containing Script Content (Sysmon EventID 15) |
| `WIN-GPO-5136` | T1484.001 | Unapproved Active Directory Group Policy Object Modified (EventID 5136) |
| `WIN-DEFENDER-5001` | T1562.001 | Windows Defender Real-Time Protection Disabled (EventID 5001) |
| `WIN-FIREWALL-4950` | T1562.004 | Windows Firewall Profile Setting Modified to Allow Inbound All (EventID 4950) |
| `CLOUD-AWS-CLOUDTRAIL-STOP` | T1562.008 | AWS CloudTrail StopLogging or DeleteTrail Invoked |
| `CLOUD-AWS-SG-INGRESS` | T1562.007 | AWS Security Group Ingress Opened to 0.0.0.0/0 on Port 22 or 3389 |
| `WIN-AUDIT-4719` | T1562.002 | Windows System Audit Policy Changed (EventID 4719) |

### Discovery

| Rule | Technique | Title |
|---|---|---|
| `WIN-PROC-4688` | T1033 | Rapid Identity and Network Discovery Command Sequence (EventID 4688) |
| `NET-SURICATA-SMB-SCAN` | T1046 | Suricata Internal East-West SMB Port 445 Sweep Across Target Subnet |

### Execution

| Rule | Technique | Title |
|---|---|---|
| `WIN-EXEC-4104` | T1059.001 | Suspicious PowerShell Script Block Execution (EventID 4104) |

### Exfiltration

| Rule | Technique | Title |
|---|---|---|
| `CLOUD-AWS-S3-PUBLIC` | T1530 | AWS S3 Bucket Public Access Block Disabled or Public Policy Attached |

### Impact

| Rule | Technique | Title |
|---|---|---|
| `WIN-IAM-4726` | T1531 | User Account Deleted After Short Lifespan (EventID 4726) |

### Lateral Movement

| Rule | Technique | Title |
|---|---|---|
| `WIN-SMB-5140` | T1021.002 | Remote Administrative Share (ADMIN$/C$) Access by Non-Admin Account (EventID 5140) |
| `WIN-RDP-4624-TYPE10` | T1021.001 | Anomalous Internal RDP Logon Type 10 from Workstation Subnet (EventID 4624) |

### Persistence

| Rule | Technique | Title |
|---|---|---|
| `CLOUD-IAM-DRIFT` | T1098.001 | Cloud IAM Policy Wildcard Privilege Drift |
| `WIN-IAM-4732` | T1098 | Account Added to Local Administrators Group (EventID 4732) |
| `WIN-IAM-4720` | T1136.001 | Unapproved Local or Domain User Account Created (EventID 4720) |
| `WIN-SVC-7045` | T1543.003 | Suspicious Windows Service Installed from Non-Standard Path (EventID 7045) |
| `WIN-SVC-4697` | T1543.003 | Service Installed in Security Context with User-Writable Binary (EventID 4697) |
| `WIN-TASK-4698` | T1053.005 | Scheduled Task Created Executing Script Interpreter (EventID 4698) |
| `WIN-SYSMON-11-STARTUP` | T1547.001 | Executable or Script Dropped in Windows Startup Folder (Sysmon EventID 11) |
| `WIN-SYSMON-13-RUNKEY` | T1547.001 | Registry Run/RunOnce Persistence Value Modified (Sysmon EventID 13) |
| `WIN-WMI-5861` | T1546.003 | Permanent WMI Event Consumer Subscription Created (EventID 5861) |
| `LNX-CRON-PERSIST` | T1053.003 | Linux Crontab or /etc/cron.d Modified with Network Fetch Command |
| `LNX-KERNEL-INSMOD` | T1547.006 | Linux Unsigned Kernel Module Loaded via insmod/modprobe |
| `CLOUD-AZURE-OWNER-ASSIGN` | T1098.003 | Azure Subscription Owner or User Access Administrator Role Assigned |
| `CLOUD-ENTRA-APP-SECRET` | T1098.001 | Microsoft Entra Service Principal New Client Secret or Certificate Added |
| `WIN-IAM-4728` | T1098 | New Member Added to Privileged Active Directory Global Group |

### Privilege Escalation

| Rule | Technique | Title |
|---|---|---|
| `WIN-TASK-4702` | T1053.005 | Scheduled Task Modified to Run as SYSTEM (EventID 4702) |
| `WIN-SYSMON-08-CREATETHREAD` | T1055 | CreateRemoteThread Detected into System Process (Sysmon EventID 8) |
| `LNX-SUDO-ESC` | T1548.003 | Linux Unauthorized Sudoers Modification or Failed Sudo Burst |
| `CLOUD-AWS-ROOT-CONSOLE` | T1078.004 | AWS Root Account Console Login or Access Key Creation |

## Known gaps

- Live validation against real endpoint telemetry has not been performed.
- Required telemetry sources (Sysmon, auditd, CloudTrail, Zeek, Suricata) were not deployed in this build.
- Rule logic uses a simplified selector evaluator, not a full Sigma engine.

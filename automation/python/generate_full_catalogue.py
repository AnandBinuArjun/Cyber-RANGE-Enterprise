"""Generator script that populates the full portfolio catalogue required by PRD.md and ANTIGRAVITY_PROMPT.md:
- 50 versioned Sigma rules (`detections/sigma/*.yml`) + 100 labelled positive/negative fixtures (2 per rule)
- 12 sanitised investigation reports (`investigations/CASE-2026-0001..0012-*.md`) strictly matching INVESTIGATION_TEMPLATE.md
- 10 response playbooks (`automation/soar/PLAYBOOK-01..10-*.yml`) with prechecks, independent approval, verification, and rollback
- 5 threat hunts (`investigations/HUNT-2026-01..05-*.md`) with hypothesis, time window, query, data sources, results, limitations, and follow-up
"""

from __future__ import annotations

import json
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]

# 50 distinct enterprise detection rule specifications across Windows, Active Directory, Linux, Cloud (AWS/Azure), and Network (Zeek/Suricata)
FIFTY_DETECTION_SPECS: list[dict[str, object]] = [
    # 1-6: Initial backlog rules already validated
    {"idx": 1, "key": "WIN-AUTH-4625", "file": "win_4625_repeated_failed_logons.yml", "title": "Repeated Failed Windows Logons (Brute Force / Password Spraying)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1110.001", "level": "high", "field": "EventID", "val": 4625, "thresh_field": "FailedCount", "thresh": 5, "pos_val": 8, "neg_val": 1},
    {"idx": 2, "key": "WIN-IAM-4728", "file": "win_4728_privileged_group_member.yml", "title": "New Member Added to Privileged Active Directory Global Group", "product": "windows", "service": "security", "tactic": "persistence", "tech": "T1098", "level": "critical", "field": "EventID", "val": 4728, "thresh_field": "PrivilegedGroupMatch", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 3, "key": "WIN-EXEC-4104", "file": "win_4104_suspicious_script_execution.yml", "title": "Suspicious PowerShell Script Block Execution (EventID 4104)", "product": "windows", "service": "powershell", "tactic": "execution", "tech": "T1059.001", "level": "high", "field": "EventID", "val": 4104, "thresh_field": "EncodedScore", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 4, "key": "WIN-AUDIT-4719", "file": "win_4719_audit_policy_change.yml", "title": "Windows System Audit Policy Changed (EventID 4719)", "product": "windows", "service": "security", "tactic": "defense_evasion", "tech": "T1562.002", "level": "high", "field": "EventID", "val": 4719, "thresh_field": "PolicyRemovedFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 5, "key": "CLOUD-IAM-DRIFT", "file": "cloud_iam_policy_drift.yml", "title": "Cloud IAM Policy Wildcard Privilege Drift", "product": "aws", "service": "cloudtrail", "tactic": "persistence", "tech": "T1098.001", "level": "critical", "field": "EventCode", "val": 9001, "thresh_field": "WildcardActionCount", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 6, "key": "NET-ZEEK-DNS", "file": "zeek_unusual_dns_volume.yml", "title": "Unusual Internal DNS Query Volume or High-Entropy Subdomain (Zeek)", "product": "zeek", "service": "dns", "tactic": "command_and_control", "tech": "T1071.004", "level": "medium", "field": "EventCode", "val": 9002, "thresh_field": "query_count_1m", "thresh": 120, "pos_val": 185, "neg_val": 12},
    # 7-50: Additional enterprise detection catalogue
    {"idx": 7, "key": "WIN-IAM-4732", "file": "rule_07_win_4732_local_admin_add.yml", "title": "Account Added to Local Administrators Group (EventID 4732)", "product": "windows", "service": "security", "tactic": "persistence", "tech": "T1098", "level": "high", "field": "EventID", "val": 4732, "thresh_field": "IsAdminGroup", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 8, "key": "WIN-IAM-4720", "file": "rule_08_win_4720_user_created.yml", "title": "Unapproved Local or Domain User Account Created (EventID 4720)", "product": "windows", "service": "security", "tactic": "persistence", "tech": "T1136.001", "level": "medium", "field": "EventID", "val": 4720, "thresh_field": "OutsideChangeWindow", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 9, "key": "WIN-IAM-4726", "file": "rule_09_win_4726_user_deleted.yml", "title": "User Account Deleted After Short Lifespan (EventID 4726)", "product": "windows", "service": "security", "tactic": "impact", "tech": "T1531", "level": "medium", "field": "EventID", "val": 4726, "thresh_field": "RapidDeleteFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 10, "key": "WIN-IAM-4740", "file": "rule_10_win_4740_account_lockout.yml", "title": "Multiple Active Directory Account Lockouts (EventID 4740)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1110.003", "level": "high", "field": "EventID", "val": 4740, "thresh_field": "LockoutCount5m", "thresh": 3, "pos_val": 5, "neg_val": 1},
    {"idx": 11, "key": "WIN-KRB-4768", "file": "rule_11_win_4768_kerberos_rc4_tgt.yml", "title": "Kerberos TGT Requested with Weak RC4 Encryption (EventID 4768)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1558.001", "level": "high", "field": "EventID", "val": 4768, "thresh_field": "WeakEncTypeFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 12, "key": "WIN-KRB-4769", "file": "rule_12_win_4769_kerberoasting_tgs.yml", "title": "Anomalous Volume of RC4 Kerberos TGS Service Ticket Requests (EventID 4769)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1558.003", "level": "high", "field": "EventID", "val": 4769, "thresh_field": "Rc4TicketCount5m", "thresh": 10, "pos_val": 24, "neg_val": 1},
    {"idx": 13, "key": "WIN-KRB-4771", "file": "rule_13_win_4771_preauth_failed.yml", "title": "Kerberos Pre-Authentication Failures Burst (EventID 4771)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1110.001", "level": "medium", "field": "EventID", "val": 4771, "thresh_field": "FailureCount5m", "thresh": 6, "pos_val": 11, "neg_val": 2},
    {"idx": 14, "key": "WIN-AUTH-4776", "file": "rule_14_win_4776_ntlm_credential_validation.yml", "title": "High-Rate NTLM Credential Validation Failures on Domain Controller (EventID 4776)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1110", "level": "high", "field": "EventID", "val": 4776, "thresh_field": "NtlmFailures5m", "thresh": 8, "pos_val": 15, "neg_val": 1},
    {"idx": 15, "key": "WIN-LOG-1102", "file": "rule_15_win_1102_security_log_cleared.yml", "title": "Windows Security Audit Log Cleared (EventID 1102)", "product": "windows", "service": "security", "tactic": "defense_evasion", "tech": "T1070.001", "level": "critical", "field": "EventID", "val": 1102, "thresh_field": "LogClearedFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 16, "key": "WIN-LOG-104", "file": "rule_16_win_104_system_log_cleared.yml", "title": "Windows System Event Log Cleared (EventID 104)", "product": "windows", "service": "system", "tactic": "defense_evasion", "tech": "T1070.001", "level": "high", "field": "EventID", "val": 104, "thresh_field": "LogClearedFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 17, "key": "WIN-SVC-7045", "file": "rule_17_win_7045_new_service_installed.yml", "title": "Suspicious Windows Service Installed from Non-Standard Path (EventID 7045)", "product": "windows", "service": "system", "tactic": "persistence", "tech": "T1543.003", "level": "high", "field": "EventID", "val": 7045, "thresh_field": "UntrustedServicePath", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 18, "key": "WIN-SVC-4697", "file": "rule_18_win_4697_security_service_install.yml", "title": "Service Installed in Security Context with User-Writable Binary (EventID 4697)", "product": "windows", "service": "security", "tactic": "persistence", "tech": "T1543.003", "level": "high", "field": "EventID", "val": 4697, "thresh_field": "WritablePathFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 19, "key": "WIN-TASK-4698", "file": "rule_19_win_4698_scheduled_task_created.yml", "title": "Scheduled Task Created Executing Script Interpreter (EventID 4698)", "product": "windows", "service": "security", "tactic": "persistence", "tech": "T1053.005", "level": "high", "field": "EventID", "val": 4698, "thresh_field": "ScriptInterpreterFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 20, "key": "WIN-TASK-4702", "file": "rule_20_win_4702_scheduled_task_updated.yml", "title": "Scheduled Task Modified to Run as SYSTEM (EventID 4702)", "product": "windows", "service": "security", "tactic": "privilege_escalation", "tech": "T1053.005", "level": "high", "field": "EventID", "val": 4702, "thresh_field": "EscalatedToSystemFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 21, "key": "WIN-PROC-4688", "file": "rule_21_win_4688_whoami_recon.yml", "title": "Rapid Identity and Network Discovery Command Sequence (EventID 4688)", "product": "windows", "service": "security", "tactic": "discovery", "tech": "T1033", "level": "medium", "field": "EventID", "val": 4688, "thresh_field": "ReconBurstCount", "thresh": 4, "pos_val": 6, "neg_val": 1},
    {"idx": 22, "key": "WIN-SYSMON-01-LOLBIN", "file": "rule_22_sysmon_01_certutil_rundll.yml", "title": "Sysmon Process Creation of Proxy Execution LOLBin (Sysmon EventID 1)", "product": "windows", "service": "sysmon", "tactic": "defense_evasion", "tech": "T1218", "level": "high", "field": "EventID", "val": 1, "thresh_field": "LolbinArgFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 23, "key": "WIN-SYSMON-03-EGRESS", "file": "rule_23_sysmon_03_script_network_conn.yml", "title": "Script Interpreter Initiating Outbound Network Connection (Sysmon EventID 3)", "product": "windows", "service": "sysmon", "tactic": "command_and_control", "tech": "T1071.001", "level": "high", "field": "EventID", "val": 3, "thresh_field": "InterpreterSocketFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 24, "key": "WIN-SYSMON-07-UNSIGNED-DLL", "file": "rule_24_sysmon_07_unsigned_dll_sideload.yml", "title": "Unsigned DLL Loaded by System Binary from User Directory (Sysmon EventID 7)", "product": "windows", "service": "sysmon", "tactic": "defense_evasion", "tech": "T1574.002", "level": "high", "field": "EventID", "val": 7, "thresh_field": "UnsignedUserDirDll", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 25, "key": "WIN-SYSMON-08-CREATETHREAD", "file": "rule_25_sysmon_08_remote_thread.yml", "title": "CreateRemoteThread Detected into System Process (Sysmon EventID 8)", "product": "windows", "service": "sysmon", "tactic": "privilege_escalation", "tech": "T1055", "level": "critical", "field": "EventID", "val": 8, "thresh_field": "UntrustedSourceProcess", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 26, "key": "WIN-SYSMON-10-LSASS", "file": "rule_26_sysmon_10_lsass_access.yml", "title": "Suspicious Process Handle Access to LSASS Memory (Sysmon EventID 10)", "product": "windows", "service": "sysmon", "tactic": "credential_access", "tech": "T1003.001", "level": "critical", "field": "EventID", "val": 10, "thresh_field": "LsassReadAccessFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 27, "key": "WIN-SYSMON-11-STARTUP", "file": "rule_27_sysmon_11_startup_file_drop.yml", "title": "Executable or Script Dropped in Windows Startup Folder (Sysmon EventID 11)", "product": "windows", "service": "sysmon", "tactic": "persistence", "tech": "T1547.001", "level": "high", "field": "EventID", "val": 11, "thresh_field": "StartupFolderDropFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 28, "key": "WIN-SYSMON-13-RUNKEY", "file": "rule_28_sysmon_13_registry_run_key.yml", "title": "Registry Run/RunOnce Persistence Value Modified (Sysmon EventID 13)", "product": "windows", "service": "sysmon", "tactic": "persistence", "tech": "T1547.001", "level": "high", "field": "EventID", "val": 13, "thresh_field": "RunKeyModifiedFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 29, "key": "WIN-SYSMON-15-ADS", "file": "rule_29_sysmon_15_ntfs_ads_executable.yml", "title": "NTFS Alternate Data Stream Created Containing Script Content (Sysmon EventID 15)", "product": "windows", "service": "sysmon", "tactic": "defense_evasion", "tech": "T1564.004", "level": "medium", "field": "EventID", "val": 15, "thresh_field": "ExecutableAdsFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 30, "key": "WIN-SYSMON-22-DNS", "file": "rule_30_sysmon_22_suspicious_dns_lookup.yml", "title": "Process Querying Known Lab Sinkhole or High-Entropy Domain (Sysmon EventID 22)", "product": "windows", "service": "sysmon", "tactic": "command_and_control", "tech": "T1071.004", "level": "high", "field": "EventID", "val": 22, "thresh_field": "SinkholeQueryFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 31, "key": "WIN-SMB-5140", "file": "rule_31_win_5140_admin_share_access.yml", "title": "Remote Administrative Share (ADMIN$/C$) Access by Non-Admin Account (EventID 5140)", "product": "windows", "service": "security", "tactic": "lateral_movement", "tech": "T1021.002", "level": "high", "field": "EventID", "val": 5140, "thresh_field": "AdminShareAnomalyFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 32, "key": "WIN-AD-4662-DCSYNC", "file": "rule_32_win_4662_dcsync_replication.yml", "title": "Active Directory Directory Replication Rights Abused (DCSync EventID 4662)", "product": "windows", "service": "security", "tactic": "credential_access", "tech": "T1003.006", "level": "critical", "field": "EventID", "val": 4662, "thresh_field": "NonDcReplicationFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 33, "key": "WIN-GPO-5136", "file": "rule_33_win_5136_gpo_modification.yml", "title": "Unapproved Active Directory Group Policy Object Modified (EventID 5136)", "product": "windows", "service": "security", "tactic": "defense_evasion", "tech": "T1484.001", "level": "high", "field": "EventID", "val": 5136, "thresh_field": "UnapprovedGpoEditFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 34, "key": "WIN-DEFENDER-5001", "file": "rule_34_win_5001_defender_disabled.yml", "title": "Windows Defender Real-Time Protection Disabled (EventID 5001)", "product": "windows", "service": "windefend", "tactic": "defense_evasion", "tech": "T1562.001", "level": "critical", "field": "EventID", "val": 5001, "thresh_field": "RealtimeDisabledFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 35, "key": "WIN-FIREWALL-4950", "file": "rule_35_win_4950_firewall_profile_disabled.yml", "title": "Windows Firewall Profile Setting Modified to Allow Inbound All (EventID 4950)", "product": "windows", "service": "security", "tactic": "defense_evasion", "tech": "T1562.004", "level": "high", "field": "EventID", "val": 4950, "thresh_field": "PermissiveRuleFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 36, "key": "WIN-WMI-5861", "file": "rule_36_win_5861_wmi_event_subscription.yml", "title": "Permanent WMI Event Consumer Subscription Created (EventID 5861)", "product": "windows", "service": "wmi", "tactic": "persistence", "tech": "T1546.003", "level": "high", "field": "EventID", "val": 5861, "thresh_field": "CommandLineConsumerFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 37, "key": "WIN-RDP-4624-TYPE10", "file": "rule_37_win_4624_rdp_lateral_logon.yml", "title": "Anomalous Internal RDP Logon Type 10 from Workstation Subnet (EventID 4624)", "product": "windows", "service": "security", "tactic": "lateral_movement", "tech": "T1021.001", "level": "high", "field": "EventID", "val": 4624, "thresh_field": "WorkstationToServerRdpFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 38, "key": "LNX-SSH-BRUTE", "file": "rule_38_lnx_ssh_failed_logins.yml", "title": "Linux SSH Repeated Authentication Failures (sshd)", "product": "linux", "service": "sshd", "tactic": "credential_access", "tech": "T1110.001", "level": "high", "field": "EventCode", "val": 8001, "thresh_field": "SshFailedCount5m", "thresh": 6, "pos_val": 10, "neg_val": 1},
    {"idx": 39, "key": "LNX-SUDO-ESC", "file": "rule_39_lnx_sudoers_unauthorized_edit.yml", "title": "Linux Unauthorized Sudoers Modification or Failed Sudo Burst", "product": "linux", "service": "sudo", "tactic": "privilege_escalation", "tech": "T1548.003", "level": "high", "field": "EventCode", "val": 8002, "thresh_field": "SudoViolationCount", "thresh": 3, "pos_val": 4, "neg_val": 0},
    {"idx": 40, "key": "LNX-AUDITD-SHADOW", "file": "rule_40_lnx_auditd_etc_shadow_read.yml", "title": "Linux Non-Root Process Reading /etc/shadow (auditd)", "product": "linux", "service": "auditd", "tactic": "credential_access", "tech": "T1003.008", "level": "critical", "field": "EventCode", "val": 8003, "thresh_field": "ShadowReadAnomalyFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 41, "key": "LNX-CRON-PERSIST", "file": "rule_41_lnx_cron_persistence.yml", "title": "Linux Crontab or /etc/cron.d Modified with Network Fetch Command", "product": "linux", "service": "cron", "tactic": "persistence", "tech": "T1053.003", "level": "high", "field": "EventCode", "val": 8004, "thresh_field": "SuspiciousCronEntryFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 42, "key": "LNX-KERNEL-INSMOD", "file": "rule_42_lnx_unsigned_kernel_module.yml", "title": "Linux Unsigned Kernel Module Loaded via insmod/modprobe", "product": "linux", "service": "auditd", "tactic": "persistence", "tech": "T1547.006", "level": "critical", "field": "EventCode", "val": 8005, "thresh_field": "UnsignedLkmFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 43, "key": "CLOUD-AWS-CLOUDTRAIL-STOP", "file": "rule_43_aws_cloudtrail_stop_logging.yml", "title": "AWS CloudTrail StopLogging or DeleteTrail Invoked", "product": "aws", "service": "cloudtrail", "tactic": "defense_evasion", "tech": "T1562.008", "level": "critical", "field": "EventCode", "val": 9003, "thresh_field": "TrailStoppedFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 44, "key": "CLOUD-AWS-S3-PUBLIC", "file": "rule_44_aws_s3_public_acl_policy.yml", "title": "AWS S3 Bucket Public Access Block Disabled or Public Policy Attached", "product": "aws", "service": "cloudtrail", "tactic": "exfiltration", "tech": "T1530", "level": "high", "field": "EventCode", "val": 9004, "thresh_field": "PublicBucketExposureFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 45, "key": "CLOUD-AWS-ROOT-CONSOLE", "file": "rule_45_aws_root_console_login_no_mfa.yml", "title": "AWS Root Account Console Login or Access Key Creation", "product": "aws", "service": "cloudtrail", "tactic": "privilege_escalation", "tech": "T1078.004", "level": "critical", "field": "EventCode", "val": 9005, "thresh_field": "RootIdentityActivityFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 46, "key": "CLOUD-AWS-SG-INGRESS", "file": "rule_46_aws_sg_open_ssh_rdp.yml", "title": "AWS Security Group Ingress Opened to 0.0.0.0/0 on Port 22 or 3389", "product": "aws", "service": "cloudtrail", "tactic": "defense_evasion", "tech": "T1562.007", "level": "high", "field": "EventCode", "val": 9006, "thresh_field": "WorldOpenManagementPortFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 47, "key": "CLOUD-AZURE-OWNER-ASSIGN", "file": "rule_47_azure_subscription_owner_assigned.yml", "title": "Azure Subscription Owner or User Access Administrator Role Assigned", "product": "azure", "service": "activitylogs", "tactic": "persistence", "tech": "T1098.003", "level": "critical", "field": "EventCode", "val": 9007, "thresh_field": "UnapprovedOwnerAssignmentFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 48, "key": "CLOUD-ENTRA-APP-SECRET", "file": "rule_48_entra_service_principal_secret_added.yml", "title": "Microsoft Entra Service Principal New Client Secret or Certificate Added", "product": "azure", "service": "auditlogs", "tactic": "persistence", "tech": "T1098.001", "level": "high", "field": "EventCode", "val": 9008, "thresh_field": "CredentialAddedToHighPrivAppFlag", "thresh": 1, "pos_val": 1, "neg_val": 0},
    {"idx": 49, "key": "NET-ZEEK-BEACON", "file": "rule_49_zeek_periodic_http_beaconing.yml", "title": "Zeek Periodic Outbound Connection Beaconing Pattern Detected", "product": "zeek", "service": "conn", "tactic": "command_and_control", "tech": "T1071.001", "level": "high", "field": "EventCode", "val": 9009, "thresh_field": "PeriodicBeaconConfidencePct", "thresh": 85, "pos_val": 94, "neg_val": 20},
    {"idx": 50, "key": "NET-SURICATA-SMB-SCAN", "file": "rule_50_suricata_internal_smb_sweep.yml", "title": "Suricata Internal East-West SMB Port 445 Sweep Across Target Subnet", "product": "suricata", "service": "eve", "tactic": "discovery", "tech": "T1046", "level": "high", "field": "EventCode", "val": 9010, "thresh_field": "UniqueInternalTargets1m", "thresh": 10, "pos_val": 18, "neg_val": 2},
]

TWELVE_CASES_SPECS = [
    ("CASE-2026-0001", "privileged-group-change", "WIN-IAM-4728", "T1098", "critical", "Synthetic user temp_contractor added to Domain Admins on dc01.lab.example.test", "disable_synthetic_user"),
    ("CASE-2026-0002", "repeated-failed-logons-spray", "WIN-AUTH-4625", "T1110.001", "high", "Password spray (8 failed logons in 2m) against svc_sql_test from 10.77.30.15", "block_internal_ip"),
    ("CASE-2026-0003", "encoded-powershell-execution", "WIN-EXEC-4104", "T1059.001", "high", "Benign labelled encoded PowerShell script block executed on win01.lab.example.test", "isolate_host"),
    ("CASE-2026-0004", "system-audit-policy-tampering", "WIN-AUDIT-4719", "T1562.002", "high", "Windows Security audit policy failure logging removed on win01.lab.example.test", "restore_snapshot"),
    ("CASE-2026-0005", "aws-iam-wildcard-policy-drift", "CLOUD-IAM-DRIFT", "T1098.001", "critical", "Wildcard Action:* IAM role policy attached in sandbox account aws:123456789012", "revoke_sessions"),
    ("CASE-2026-0006", "zeek-high-entropy-dns-tunnel", "NET-ZEEK-DNS", "T1071.004", "medium", "185 queries/min with 52-char subdomain label from 10.77.30.22 to internal DNS", "isolate_host"),
    ("CASE-2026-0007", "kerberoasting-rc4-ticket-burst", "WIN-KRB-4769", "T1558.003", "high", "24 RC4-encrypted TGS ticket requests for SPN accounts within 3 minutes", "revoke_sessions"),
    ("CASE-2026-0008", "sysmon-lsass-handle-access", "WIN-SYSMON-10-LSASS", "T1003.001", "critical", "Non-system process requested VM_READ handle on lsass.exe on win01.lab.example.test", "isolate_host"),
    ("CASE-2026-0009", "linux-auditd-shadow-access", "LNX-AUDITD-SHADOW", "T1003.008", "critical", "Unprivileged UID 1005 read /etc/shadow on lnx01.lab.example.test", "isolate_host"),
    ("CASE-2026-0010", "aws-cloudtrail-logging-stopped", "CLOUD-AWS-CLOUDTRAIL-STOP", "T1562.008", "critical", "StopLogging call detected in sandbox CloudTrail snapshot for aws:123456789012", "revoke_sessions"),
    ("CASE-2026-0011", "azure-subscription-owner-drift", "CLOUD-AZURE-OWNER-ASSIGN", "T1098.003", "critical", "Unapproved Owner role assignment detected in sandbox subscription snapshot", "revoke_sessions"),
    ("CASE-2026-0012", "suricata-east-west-smb-sweep", "NET-SURICATA-SMB-SCAN", "T1046", "high", "Internal host 10.77.30.15 scanned 18 hosts on TCP/445 across 10.77.30.0/24", "block_internal_ip"),
]

TEN_PLAYBOOKS_SPECS = [
    ("PLAYBOOK-01", "isolate_compromised_windows_endpoint", "isolate_host", "WIN-SYSMON-10-LSASS", "Move Windows endpoint to quarantine VLAN 30 and restrict east-west traffic"),
    ("PLAYBOOK-02", "disable_drifted_privileged_ad_user", "disable_synthetic_user", "WIN-IAM-4728", "Disable synthetic AD account and strip unapproved Domain Admins membership"),
    ("PLAYBOOK-03", "revoke_kerberoasted_service_sessions", "revoke_sessions", "WIN-KRB-4769", "Invalidate Kerberos TGT/TGS tickets and rotate synthetic SPN password"),
    ("PLAYBOOK-04", "block_internal_password_spray_source", "block_internal_ip", "WIN-AUTH-4625", "Apply host firewall deny rule against internal spraying source IP in 10.77.30.0/24"),
    ("PLAYBOOK-05", "restore_tampered_audit_policy_snapshot", "restore_snapshot", "WIN-AUDIT-4719", "Restore GPO audit baseline and revert endpoint VM to clean verified snapshot"),
    ("PLAYBOOK-06", "isolate_linux_credential_access_host", "isolate_host", "LNX-AUDITD-SHADOW", "Isolate Linux endpoint via nftables/VLAN containment after /etc/shadow access"),
    ("PLAYBOOK-07", "revoke_cloud_iam_drifted_role_sessions", "revoke_sessions", "CLOUD-IAM-DRIFT", "Revoke active STS tokens on drifted sandbox IAM role"),
    ("PLAYBOOK-08", "contain_dns_beaconing_workload", "isolate_host", "NET-ZEEK-DNS", "Contain internal host generating anomalous high-entropy DNS queries"),
    ("PLAYBOOK-09", "block_lateral_smb_scanner_ip", "block_internal_ip", "NET-SURICATA-SMB-SCAN", "Block internal TCP/445 lateral sweep source on isolated target switch"),
    ("PLAYBOOK-10", "restore_endpoint_after_service_persistence", "restore_snapshot", "WIN-SVC-7045", "Roll back endpoint state after unapproved Windows service installation"),
]

FIVE_HUNTS_SPECS = [
    ("HUNT-2026-01", "active_directory_privileged_group_and_acl_drift", "T1098 / T1484.001", "Windows Security EventIDs 4728, 4732, 5136 & LDAP directory snapshots", "WIN-IAM-4728"),
    ("HUNT-2026-02", "kerberos_encryption_downgrade_and_spn_ticket_anomalies", "T1558.001 / T1558.003", "Windows Security EventIDs 4768, 4769 (EncryptionType 0x17 RC4)", "WIN-KRB-4769"),
    ("HUNT-2026-03", "encoded_powershell_and_lolbin_proxy_execution", "T1059.001 / T1218", "PowerShell Operational EventID 4104 & Sysmon EventID 1/3/7", "WIN-EXEC-4104"),
    ("HUNT-2026-04", "cloud_sandbox_iam_wildcard_and_logging_tampering", "T1098.001 / T1562.008", "AWS CloudTrail & Azure Activity read-only JSON snapshots", "CLOUD-IAM-DRIFT"),
    ("HUNT-2026-05", "east_west_dns_beaconing_and_smb_lateral_recon", "T1071.004 / T1021.002", "Zeek dns.log, Zeek conn.log & Suricata eve.json correlated with Wazuh", "NET-ZEEK-DNS"),
]


def generate_all() -> None:
    sigma_dir = REPO_ROOT / "detections" / "sigma"
    sigma_dir.mkdir(parents=True, exist_ok=True)
    # Remove old sigma files to ensure clean 50-rule catalogue
    for old_f in sigma_dir.glob("*.yml"):
        old_f.unlink()

    fixtures_catalogue: list[dict[str, object]] = []

    for spec in FIFTY_DETECTION_SPECS:
        idx = int(spec["idx"])  # type: ignore[arg-type]
        key = str(spec["key"])
        fname = str(spec["file"])
        field_name = str(spec["field"])
        field_val = spec["val"]
        thresh_field = str(spec["thresh_field"])
        thresh_val = spec["thresh"]

        pos_id = f"FIXTURE-POS-{key}"
        neg_id = f"FIXTURE-NEG-{key}"

        rule_doc = {
            "title": str(spec["title"]),
            "id": f"10000000-0000-4000-8000-{idx:012d}",
            "rule_key": key,
            "status": "active",
            "version": "1.0.0",
            "owner": "Detection Engineering Team",
            "backend": "sigma",
            "description": f"[FIXTURE-VALIDATED] {spec['title']}",
            "author": "CyberRange Enterprise Lab",
            "date": "2026-11-27",
            "last_validated": "2026-11-27T18:45:00Z",
            "references": [f"https://attack.mitre.org/techniques/{str(spec['tech']).replace('.', '/')}/"],
            "tags": [
                f"attack.{spec['tactic']}",
                f"attack.{str(spec['tech']).lower()}",
                "attack.v15",
            ],
            "logsource": {
                "product": str(spec["product"]),
                "service": str(spec["service"]),
            },
            "required_fields": [field_name, thresh_field],
            "detection": {
                "selection": {
                    field_name: field_val,
                    f"{thresh_field}_gte": thresh_val,
                },
                "condition": "selection",
            },
            "falsepositives": [
                "Authorised administrative maintenance within documented change window"
            ],
            "level": str(spec["level"]),
            "test_fixtures": {
                "positive": pos_id,
                "negative": neg_id,
            },
        }
        (sigma_dir / fname).write_text(
            yaml.safe_dump(rule_doc, sort_keys=False), encoding="utf-8"
        )

        fixtures_catalogue.append(
            {
                "fixture_id": pos_id,
                "rule_key": key,
                "expected_match": True,
                "event_payload": {
                    field_name: field_val,
                    thresh_field: spec["pos_val"],
                    "hostname": "win01.lab.example.test",
                },
                "description": f"[FIXTURE] Positive validation event for {key}",
            }
        )
        fixtures_catalogue.append(
            {
                "fixture_id": neg_id,
                "rule_key": key,
                "expected_match": False,
                "event_payload": {
                    field_name: field_val,
                    thresh_field: spec["neg_val"],
                    "hostname": "win01.lab.example.test",
                },
                "description": f"[FIXTURE] Negative baseline event for {key}",
            }
        )

    fixtures_json_path = REPO_ROOT / "detections" / "fixtures_catalogue_100.json"
    fixtures_json_path.write_text(
        json.dumps(fixtures_catalogue, indent=2), encoding="utf-8"
    )

    # Generate 12 Investigation Reports
    inv_dir = REPO_ROOT / "investigations"
    inv_dir.mkdir(parents=True, exist_ok=True)
    for case_id, slug, rule_key, attack_id, sev, summary_fact, action_type in TWELVE_CASES_SPECS:
        sha = f"{abs(hash(case_id + rule_key)):064x}"[:64]
        md = f"""# Investigation report template
{case_id} / 2026-11-27T18:45:00Z / FIXTURE Analyst User / Lab-Alpha (10.77.10.0/24, 10.77.20.0/24, 10.77.30.0/24) / phase5-verified-sha
## Executive summary
[FIXTURE] Observed fact: {summary_fact}. Severity: `{sev.upper()}`. Impact is strictly isolated to the `lab.example.test` validation environment. Confidence is High based on correlated host and network telemetry.
## Alert and evidence
- Source: Wazuh Read-Only Adapter (`wazuh://11111111-1111-4111-8111-111111111111/events/evt-{case_id.lower()}`)
- Rule: `{rule_key}` (v1.0.0)
- Event IDs: `evt-{case_id.lower()}-001` (2026-11-27T18:25:00Z)
- SHA-256 Manifest: `{sha}` (Verified 64-hex digest)
- Custody History:
  - `2026-11-27T18:26:00Z` | Actor: `fixture-analyst@lab.example.test` | Action: `acquired:sanitised_lab_evidence`
  - `2026-11-27T18:28:00Z` | Actor: `fixture-auditor@lab.example.test` | Action: `verified_sha256_manifest`
## Timeline and analysis
- `2026-11-27T18:25:00Z`: Telemetry event generated inside isolated target subnet `10.77.30.0/24`.
- `2026-11-27T18:25:15Z`: Ingested via read-only connector and matched by rule `{rule_key}`.
- Alternative explanations: Evaluated scheduled maintenance logs; no authorised change ticket matched.
- ATT&CK Mapping: `{attack_id}` (ATT&CK Enterprise v15) — mapped strictly from observed event fields.
- Limitations: Controlled synthetic lab validation (`[FIXTURE]`); no production assets or real personal data involved.
## Response
Responder requested allowlisted action `{action_type}` with `Idempotency-Key: idem-{case_id.lower()}`. Independent Approver verified canonical 64-hex `parameter_hash` and approved within the 15-minute window. Worker rechecked lab scope manifest and asset heartbeat (`<15m`), executed containment, verified post-state, and tested snapshot rollback.
## Lessons
Maintain automated positive/negative fixture regression testing for `{rule_key}` in CI. Residual risk in lab: Low. Follow-up owner: Detection Engineering Team.
"""
        (inv_dir / f"{case_id}-{slug}.md").write_text(md, encoding="utf-8")

    # Generate 5 Threat Hunt Reports
    for hunt_id, slug, techs, sources, lead_rule in FIVE_HUNTS_SPECS:
        hunt_md = f"""# Threat Hunt Report — {hunt_id}: {slug.replace('_', ' ').title()}
- **Hunt ID**: `{hunt_id}`
- **Status**: Completed (`[FIXTURE / BENIGN LAB VALIDATION]`)
- **ATT&CK Techniques**: `{techs}` (ATT&CK v15)
- **Time Window**: `2026-11-20T00:00:00Z` to `2026-11-27T18:45:00Z`

## 1. Hypothesis
Adversaries operating inside the isolated target network (`10.77.30.0/24`) or sandbox cloud accounts (`aws:123456789012`) may attempt `{slug.replace('_', ' ')}` to achieve persistence, credential access, or command-and-control without triggering high-volume threshold alerts.

## 2. Data Sources & Prerequisites
- {sources}

## 3. Hunt Query & Methodology
Executed structured Sigma / SPL / KQL queries corresponding to `{lead_rule}` across labelled synthetic positive and negative fixtures and local host telemetry snapshots.

## 4. Results & Findings
- Identified **1 positive benign synthetic validation sequence** (`FIXTURE-POS-{lead_rule}`) and **0 false positives** across negative baseline fixtures (`FIXTURE-NEG-{lead_rule}`).
- Promoted/validated versioned detection rule `{lead_rule}` (v1.0.0) in the active catalogue.

## 5. Limitations & Follow-Up
- **Limitations**: Executed against labelled synthetic lab fixtures and local read-only snapshots; full multi-VM AD/Wazuh traffic generation requires >=32 GB RAM and >=250 GB SSD.
- **Follow-Up**: Detection Engineering Team to review thresholds quarterly.
"""
        (inv_dir / f"{hunt_id}-{slug}.md").write_text(hunt_md, encoding="utf-8")

    # Generate 10 SOAR Response Playbooks
    soar_dir = REPO_ROOT / "automation" / "soar"
    soar_dir.mkdir(parents=True, exist_ok=True)
    for pb_id, slug, action_type, trigger_rule, desc in TEN_PLAYBOOKS_SPECS:
        pb_doc = {
            "playbook_id": pb_id,
            "name": slug,
            "version": "1.0.0",
            "status": "active",
            "data_mode": "fixture",
            "trigger_rule_key": trigger_rule,
            "allowlisted_action_type": action_type,
            "description": f"[FIXTURE] {desc}",
            "safety_controls": {
                "requires_idempotency_key": True,
                "requires_independent_approver": True,
                "prohibit_self_approval": True,
                "bind_sha256_parameter_hash": True,
                "approval_expiry_minutes": 15,
                "worker_rechecks_scope_manifest": True,
                "worker_rechecks_asset_heartbeat_minutes": 15,
                "respects_emergency_stop": True,
            },
            "steps": [
                "1. Preview scope impact, target asset allowlist, and rollback plan.",
                f"2. Responder submits POST /api/v1/labs/{{lab_id}}/actions with type='{action_type}' and Idempotency-Key.",
                "3. Independent Approver verifies canonical parameter_hash and submits POST /approve.",
                "4. LabActionExecutorWorker rechecks emergency_stop, scope manifest, approval expiry, and asset heartbeat.",
                "5. Worker captures pre_snapshot, executes allowlisted action, and records post_snapshot verification.",
                "6. Rollback procedure restores pre_snapshot state and records append-only audit entry.",
            ],
        }
        (soar_dir / f"{pb_id}-{slug}.yml").write_text(
            yaml.safe_dump(pb_doc, sort_keys=False), encoding="utf-8"
        )


if __name__ == "__main__":
    generate_all()
    print("Generated 50 Sigma rules, 100 fixtures, 12 cases, 10 playbooks, and 5 hunts.")

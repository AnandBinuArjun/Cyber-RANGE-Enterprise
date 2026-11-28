# automation/soar — Allowlisted Response Playbooks (10 Validated Playbooks)

Contains **10 versioned SOAR playbooks** (`PLAYBOOK-01` through `PLAYBOOK-10`) bound to the allowlisted action catalogue (`isolate_host`, `disable_synthetic_user`, `revoke_sessions`, `block_internal_ip`, `restore_snapshot`) in [executor.py](../../apps/api/cyberrange_api/response/executor.py).

## Playbook Catalogue
- [PLAYBOOK-01-isolate_compromised_windows_endpoint.yml](PLAYBOOK-01-isolate_compromised_windows_endpoint.yml): Triggered by `WIN-SYSMON-10-LSASS` -> Action `isolate_host` (Move Windows endpoint to quarantine VLAN 30 and restrict east-west traffic)
- [PLAYBOOK-02-disable_drifted_privileged_ad_user.yml](PLAYBOOK-02-disable_drifted_privileged_ad_user.yml): Triggered by `WIN-IAM-4728` -> Action `disable_synthetic_user` (Disable synthetic AD account and strip unapproved Domain Admins membership)
- [PLAYBOOK-03-revoke_kerberoasted_service_sessions.yml](PLAYBOOK-03-revoke_kerberoasted_service_sessions.yml): Triggered by `WIN-KRB-4769` -> Action `revoke_sessions` (Invalidate Kerberos TGT/TGS tickets and rotate synthetic SPN password)
- [PLAYBOOK-04-block_internal_password_spray_source.yml](PLAYBOOK-04-block_internal_password_spray_source.yml): Triggered by `WIN-AUTH-4625` -> Action `block_internal_ip` (Apply host firewall deny rule against internal spraying source IP in 10.77.30.0/24)
- [PLAYBOOK-05-restore_tampered_audit_policy_snapshot.yml](PLAYBOOK-05-restore_tampered_audit_policy_snapshot.yml): Triggered by `WIN-AUDIT-4719` -> Action `restore_snapshot` (Restore GPO audit baseline and revert endpoint VM to clean verified snapshot)
- [PLAYBOOK-06-isolate_linux_credential_access_host.yml](PLAYBOOK-06-isolate_linux_credential_access_host.yml): Triggered by `LNX-AUDITD-SHADOW` -> Action `isolate_host` (Isolate Linux endpoint via nftables/VLAN containment after /etc/shadow access)
- [PLAYBOOK-07-revoke_cloud_iam_drifted_role_sessions.yml](PLAYBOOK-07-revoke_cloud_iam_drifted_role_sessions.yml): Triggered by `CLOUD-IAM-DRIFT` -> Action `revoke_sessions` (Revoke active STS tokens on drifted sandbox IAM role)
- [PLAYBOOK-08-contain_dns_beaconing_workload.yml](PLAYBOOK-08-contain_dns_beaconing_workload.yml): Triggered by `NET-ZEEK-DNS` -> Action `isolate_host` (Contain internal host generating anomalous high-entropy DNS queries)
- [PLAYBOOK-09-block_lateral_smb_scanner_ip.yml](PLAYBOOK-09-block_lateral_smb_scanner_ip.yml): Triggered by `NET-SURICATA-SMB-SCAN` -> Action `block_internal_ip` (Block internal TCP/445 lateral sweep source on isolated target switch)
- [PLAYBOOK-10-restore_endpoint_after_service_persistence.yml](PLAYBOOK-10-restore_endpoint_after_service_persistence.yml): Triggered by `WIN-SVC-7045` -> Action `restore_snapshot` (Roll back endpoint state after unapproved Windows service installation)

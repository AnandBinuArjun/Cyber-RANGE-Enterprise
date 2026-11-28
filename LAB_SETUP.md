# Authorised lab setup
## Prerequisites
Suggested 32 GB RAM, 8 CPU threads, 250 GB free SSD; 16 GB may require sequential VMs or remote SIEM. Verify hypervisor support, evaluation licenses and vendor system requirements. Use official images only.
## Network plan (example, change if overlapping)
Management 10.77.10.0/24; monitoring 10.77.20.0/24; targets 10.77.30.0/24. Host-only/internal virtual switches; firewall default deny. Temporary outbound updates via controlled NAT. Never bridge target network to production LAN.
## Steps
1. Create lab scope manifest and snapshots; verify isolation and emergency stop.
2. Deploy pfSense or equivalent firewall; permit only necessary DNS/NTP, telemetry and admin flows. Record firewall rules.
3. Install Windows Server evaluation; create lab.example.test AD forest, synthetic users, groups and separate admin accounts. Join Windows evaluation endpoint. Configure audit policy and Sysmon using reviewed configuration.
4. Install Linux endpoint; enable audit logs and time sync. Deploy Wazuh using official supported installation instructions. Enrol endpoints; verify heartbeats and test events.
5. Deploy Zeek/Suricata on a mirrored lab interface where supported. Verify benign traffic visibility.
6. Deploy API/UI dependencies using Compose after implementation. Configure read-only Wazuh service identity and TLS trust. Verify real event ingestion.
7. Optional Splunk/Sentinel: verify licensing, ingestion limits and supported APIs; use dedicated indexes/workspaces. Do not duplicate all logs unnecessarily.
8. Optional Entra: dedicated test tenant, synthetic users, read-only Graph permissions initially. PIM/Conditional Access features depend on licenses; record unavailable features. Never modify a real organisation tenant.
9. Optional AWS/Azure: separate sandbox account/subscription, MFA, budgets and least-privilege read-only roles. Terraform plan requires human approval; destroy resources after testing. Budgets are alerts, not hard spending caps.
10. Validate isolation, telemetry, restore snapshots and publish redacted evidence.
## Teardown
Stop workers, revoke tokens, export sanitised evidence, destroy approved cloud resources, verify residual costs, remove lab VMs and rotate lab credentials.

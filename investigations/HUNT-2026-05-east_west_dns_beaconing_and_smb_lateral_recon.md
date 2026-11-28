# Threat Hunt Report — HUNT-2026-05: East West Dns Beaconing And Smb Lateral Recon
- **Hunt ID**: `HUNT-2026-05`
- **Status**: Completed (`[FIXTURE / BENIGN LAB VALIDATION]`)
- **ATT&CK Techniques**: `T1071.004 / T1021.002` (ATT&CK v15)
- **Time Window**: `2026-11-20T00:00:00Z` to `2026-11-27T18:45:00Z`

## 1. Hypothesis
Adversaries operating inside the isolated target network (`10.77.30.0/24`) or sandbox cloud accounts (`aws:123456789012`) may attempt `east west dns beaconing and smb lateral recon` to achieve persistence, credential access, or command-and-control without triggering high-volume threshold alerts.

## 2. Data Sources & Prerequisites
- Zeek dns.log, Zeek conn.log & Suricata eve.json correlated with Wazuh

## 3. Hunt Query & Methodology
Executed structured Sigma / SPL / KQL queries corresponding to `NET-ZEEK-DNS` across labelled synthetic positive and negative fixtures and local host telemetry snapshots.

## 4. Results & Findings
- Identified **1 positive benign synthetic validation sequence** (`FIXTURE-POS-NET-ZEEK-DNS`) and **0 false positives** across negative baseline fixtures (`FIXTURE-NEG-NET-ZEEK-DNS`).
- Promoted/validated versioned detection rule `NET-ZEEK-DNS` (v1.0.0) in the active catalogue.

## 5. Limitations & Follow-Up
- **Limitations**: Executed against labelled synthetic lab fixtures and local read-only snapshots; full multi-VM AD/Wazuh traffic generation requires >=32 GB RAM and >=250 GB SSD.
- **Follow-Up**: Detection Engineering Team to review thresholds quarterly.

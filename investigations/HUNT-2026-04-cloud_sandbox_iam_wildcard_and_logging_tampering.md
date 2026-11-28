# Threat Hunt Report — HUNT-2026-04: Cloud Sandbox Iam Wildcard And Logging Tampering
- **Hunt ID**: `HUNT-2026-04`
- **Status**: Completed (`[FIXTURE / BENIGN LAB VALIDATION]`)
- **ATT&CK Techniques**: `T1098.001 / T1562.008` (ATT&CK v15)
- **Time Window**: `2026-11-20T00:00:00Z` to `2026-11-27T18:45:00Z`

## 1. Hypothesis
Adversaries operating inside the isolated target network (`10.77.30.0/24`) or sandbox cloud accounts (`aws:123456789012`) may attempt `cloud sandbox iam wildcard and logging tampering` to achieve persistence, credential access, or command-and-control without triggering high-volume threshold alerts.

## 2. Data Sources & Prerequisites
- AWS CloudTrail & Azure Activity read-only JSON snapshots

## 3. Hunt Query & Methodology
Executed structured Sigma / SPL / KQL queries corresponding to `CLOUD-IAM-DRIFT` across labelled synthetic positive and negative fixtures and local host telemetry snapshots.

## 4. Results & Findings
- Identified **1 positive benign synthetic validation sequence** (`FIXTURE-POS-CLOUD-IAM-DRIFT`) and **0 false positives** across negative baseline fixtures (`FIXTURE-NEG-CLOUD-IAM-DRIFT`).
- Promoted/validated versioned detection rule `CLOUD-IAM-DRIFT` (v1.0.0) in the active catalogue.

## 5. Limitations & Follow-Up
- **Limitations**: Executed against labelled synthetic lab fixtures and local read-only snapshots; full multi-VM AD/Wazuh traffic generation requires >=32 GB RAM and >=250 GB SSD.
- **Follow-Up**: Detection Engineering Team to review thresholds quarterly.

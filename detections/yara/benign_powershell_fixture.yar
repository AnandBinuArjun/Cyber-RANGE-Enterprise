/*
 * Benign Lab Validation YARA Rules — CyberRange Enterprise Phase 2
 * Strictly matches benign labelled synthetic test artefacts per SECURITY.md ("No real malware").
 */

rule CyberRange_Benign_Suspicious_PowerShell_Fixture {
    meta:
        id = "10000007-0000-4000-8000-000000009003"
        rule_key = "YARA-BENIGN-PS-FIXTURE"
        owner = "Detection Engineering Team"
        version = "1.0.0"
        severity = "high"
        attack_technique = "T1059.001"
        attack_version = "v15"
        status = "active"
        last_validated = "2026-11-27T18:30:00Z"
        description = "Detects benign labelled PowerShell encoded test fixture artefact for lab validation."
    strings:
        $marker = "FIXTURE_BENIGN_ENCODED_MARKER" ascii wide
        $ps_enc = "FromBase64String" ascii wide nocase
    condition:
        $marker and $ps_enc
}

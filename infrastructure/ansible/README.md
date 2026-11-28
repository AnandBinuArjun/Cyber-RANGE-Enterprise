# infrastructure/ansible — Lab Endpoint Telemetry & Hardening Baseline

Contains [site_telemetry_baseline.yml](site_telemetry_baseline.yml), which asserts that target endpoints reside strictly within the isolated `10.77.30.0/24` subnet before configuring Wazuh agent enrollment (`10.77.20.10:1514`) and UTC NTP sync.

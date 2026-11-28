# infrastructure/networking — Default-Deny Lab Network Segmentation

Contains [firewall_rules_manifest.json](firewall_rules_manifest.json) documenting the three isolated network zones from `LAB_SETUP.md` (`10.77.10.0/24` Management, `10.77.20.0/24` Monitoring, `10.77.30.0/24` Targets) and the explicit allowlist of mTLS telemetry and NTP flows.

# security/cloud — Read-Only AWS & Azure Drift Detector

Implements [drift_detector.py](drift_detector.py), which validates cloud account provenance (`aws:<12-digits>`, `azure:<uuid>`) against the lab `ScopeManifest` and detects wildcard IAM privilege drift and public storage exposure from read-only snapshots.

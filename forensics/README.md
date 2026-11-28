# forensics — Evidence Manifests & Chain of Custody

Implements cryptographic evidence handling in `manifest.py`:
- SHA-256 (64-hex) file hashing and manifest verification
- Append-only chain-of-custody entries linked to lab and case identifiers
- Sanitised evidence metadata handling (raw forensic binaries/captures remain outside Git per `.gitignore`)

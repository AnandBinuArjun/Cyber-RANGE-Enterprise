# evidence — Sanitised Verification Evidence Policy

Per `REPOSITORY_STRUCTURE.md` and `AGENTS.md`, raw forensic binaries (`.evtx`, `.pcap`, `.mem`, `.raw`) are excluded via [.gitignore](../.gitignore) and stored outside Git in encrypted/restricted storage (`/var/lib/cyberrange/evidence`). Only sanitised 64-character hex SHA-256 manifests and append-only custody records are committed.

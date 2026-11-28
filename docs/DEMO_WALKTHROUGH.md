# Demonstration Walkthrough (script)

Status: **scripted, not recorded.** Record only after the release gates in `RELEASE_STATUS.md` are satisfied, and state on screen that data is fixture data.

Prerequisites: seeded database and both local servers running (see README).

| Step | Action | Expected on screen | Spec |
|---|---|---|---|
| 1 | Open `http://127.0.0.1:3000` | Overview, `[FIXTURE]` badge, readiness panel | DESIGN.md |
| 2 | Open Detections, filter by platform | Sigma rule list; open one rule | DETECTION_ENGINEERING.md |
| 3 | Open a case, copy SHA-256 | 64-hex digest and custody entries | SECURITY.md |
| 4 | As `viewer`, create a case | 403 problem response with correlation ID | API_CONTRACTS.md |
| 5 | Playbooks: request, then approve, then execute | Pending, approved, queued | SECURITY.md |
| 6 | Set UI state to stale and disconnected | State banners | DESIGN.md |
| 7 | Narrow the window to phone width | Card-style tables, drawer navigation | DESIGN.md |

Disclose limitations from `RELEASE_STATUS.md` in the narration.

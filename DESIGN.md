# Design system and UX
Dark enterprise UI (Carbon Black & Signal Orange theme): background `#090A0B` (Carbon Black), surface `#141618` (Graphite), secondary surface `#202326` (Gunmetal), borders/grid lines `#34383D` (Structural Grey), primary typography `#F2F0E9` (Warm Ivory), secondary typography `#9CA3AF` (Titanium), brand & primary actions `#FF6B35` (Signal Orange), verified & healthy systems `#52E5B5` (Digital Mint). Validate WCAG AA contrast (`17.38:1` primary text on background, `15.91:1` on surface, `7.80:1` secondary text on background, `6.99:1` Signal Orange on background, `12.49:1` Digital Mint on background); never rely on colour alone. Keyboard navigation, visible focus, reduced motion, responsive tables and accessible chart alternatives.
## Navigation
Overview, Assets, Alerts, Cases, Detections, Identity, Cloud, Network, Evidence, Playbooks, Compliance, Integrations, Settings.
## Workflows
Alert detail shows source, timestamp, rule, raw-event link, affected asset and related alerts. Create case with severity, owner, timeline, evidence and disposition. Response preview shows scope, impact, approval requirement, expiry and rollback. Evidence page shows SHA-256, collector, acquisition time and custody events.
## States
Loading, empty, disconnected, stale, partial, error and permission denied. Display live/fixture labels and last successful sync. Never show fabricated charts. Metrics link to underlying records. Destructive controls disabled by default.
## Layout
Desktop sidebar and top status bar; overview KPI cards and time-series; filterable tables with saved views; detail panels with deep links. Mobile prioritises triage and read-only views.

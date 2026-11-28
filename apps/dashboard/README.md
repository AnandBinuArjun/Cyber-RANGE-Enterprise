# apps/dashboard — CyberRange Enterprise SOC Dashboard

Implements the local SOC Command Center (`server.mjs`), typed REST API v1 client (`src/lib/api-client.ts`), and accessible shell view model (`src/components/DashboardShell.ts`) in accordance with [DESIGN.md](../../DESIGN.md) and [API_CONTRACTS.md](../../API_CONTRACTS.md).

## Design System & Accessibility
- **Palette (Carbon Black & Signal Orange)**:
  - Background: `#090A0B` (Carbon Black)
  - Primary Surface: `#141618` (Graphite)
  - Secondary Surface: `#202326` (Gunmetal)
  - Borders & Grid Lines: `#34383D` (Structural Grey)
  - Primary Text: `#F2F0E9` (Warm Ivory — `17.38:1` WCAG AAA contrast on `#090A0B`)
  - Secondary Text: `#9CA3AF` (Titanium — `7.80:1` WCAG AAA contrast on `#090A0B`)
  - Brand & Primary Actions: `#FF6B35` (Signal Orange — `6.99:1` WCAG AA contrast on `#090A0B`)
  - Verified & Healthy Systems: `#52E5B5` (Digital Mint — `12.49:1` WCAG AAA contrast on `#090A0B`)
- **Keyboard & Screen Reader Support**:
  - `/` or `Ctrl+K`: Open command palette / global filter
  - `Esc`: Close modal or slide-over inspection drawer
  - Visible `:focus-visible` outlines, `prefers-reduced-motion: reduce`, responsive mobile drawer navigation, and `<table class="sr-only">` accessible chart alternatives.

## 13 Dedicated Views
`Overview`, `Assets`, `Alerts`, `Cases`, `Detections`, `Identity`, `Cloud`, `Network`, `Evidence`, `Playbooks`, `Compliance`, `Integrations`, and `Settings` — each reachable via deep-link hash routing (`#/overview` .. `#/settings`).

## Screenshots

- **Overview (`#/overview`)**:

  ![Overview](../../docs/screenshots/dashboard-overview.jpg)

- **Alerts (`#/alerts`)**:

  ![Alerts](../../docs/screenshots/dashboard-alerts.jpg)

- **Cases (`#/cases`)**:

  ![Cases](../../docs/screenshots/dashboard-cases.jpg)

## Running & Verification
```powershell
# Start dashboard on http://127.0.0.1:3000
node apps/dashboard/server.mjs

# Verify tokens, accessibility contracts, and all 13 view renderers
node tests/unit/verify_frontend_contracts.mjs
```

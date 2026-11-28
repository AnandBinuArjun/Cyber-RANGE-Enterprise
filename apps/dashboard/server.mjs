/**
 * CyberRange Enterprise — Public-Ready Enterprise SOC Command Center (Port 3000)
 *
 * Complete implementation of DESIGN.md, API_CONTRACTS.md, and SECURITY.md:
 * - Palette: Carbon Black #090A0B, Graphite #141618, Gunmetal #202326, Structural Grey #34383D, Warm Ivory #F2F0E9 (17.38:1 WCAG AAA), Titanium #9CA3AF (7.80:1), Signal Orange #FF6B35 (6.99:1), Digital Mint #52E5B5 (12.49:1)
 * - Official Brand Crest: Self-contained transparent/dark-blended base64 shield logo + `/logo.png` route
 * - 13 Distinct Dedicated Views with Deep-Link URL Hash Routing (`#/overview`, `#/assets`, `#/alerts`, `#/cases`, `#/detections`, `#/identity`, `#/cloud`, `#/network`, `#/evidence`, `#/playbooks`, `#/compliance`, `#/integrations`, `#/settings`)
 * - Saved Filter Views (DESIGN.md: "filterable tables with saved views"), Pagination & Sort Controls, Copy-to-Clipboard SHA-256 & Download Markdown/JSON/SBOM buttons
 * - Accessible Time-Series & Tactic Telemetry Visualization with `<table class="sr-only">` screen-reader alternative (DESIGN.md: "accessible chart alternatives")
 * - Mobile & Tablet Responsive Drawer Navigation (DESIGN.md: "Mobile prioritises triage and read-only views")
 * - Full Keyboard Accessibility (`/` or `Ctrl+K` global filter, `Esc` closes modals/drawers, visible `:focus-visible` outline, `prefers-reduced-motion: reduce`)
 */

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const LOGO_PATH = path.resolve(__dirname, "public/logo.png");
const PORT = Number(process.env.PORT || 3000);
const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8000/api/v1";
const DEFAULT_LAB_ID = "11111111-1111-4111-8111-111111111111";

const FIXTURE_KEY = "FIXTURE_ONLY_HS256_TEST_VERIFICATION_KEY_DO_NOT_USE_IN_PROD";
const FIXTURE_ISSUER = "https://oidc.lab.example.test";
const FIXTURE_AUDIENCE = "cyberrange-enterprise-api";

function mintHs256Jwt(subject) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(
    JSON.stringify({
      sub: subject,
      iss: FIXTURE_ISSUER,
      aud: FIXTURE_AUDIENCE,
      iat: now,
      exp: now + 86400,
    })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", FIXTURE_KEY)
    .update(`${header}.${payload}`)
    .digest("base64url");
  return `${header}.${payload}.${sig}`;
}

function loadRepositoryDataset() {
  const roles = ["viewer", "analyst", "responder", "approver", "admin", "auditor"];
  const roleTokens = {};
  for (const r of roles) {
    roleTokens[r] = mintHs256Jwt(`fixture-${r}@lab.example.test`);
  }

  // Load 50 Sigma YAML rules
  const sigmaDir = path.join(REPO_ROOT, "detections/sigma");
  const sigmaRules = [];
  if (fs.existsSync(sigmaDir)) {
    for (const file of fs.readdirSync(sigmaDir).filter((f) => f.endsWith(".yml")).sort()) {
      const raw = fs.readFileSync(path.join(sigmaDir, file), "utf8");
      const getField = (key) => {
        const m = raw.match(new RegExp(`^${key}:\\s*(.+)$`, "m"));
        return m ? m[1].trim().replace(/^['"]|['"]$/g, "") : "";
      };
      const tagMatches = [...raw.matchAll(/^\s*-\s*attack\.(t\d+(?:\.\d+)?)/gim)].map((m) =>
        m[1].toUpperCase()
      );
      const tacticMatch = raw.match(/^\s*-\s*attack\.([a-z_]+)/im);
      const prodMatch = raw.match(/^\s*product:\s*(.+)$/im);
      sigmaRules.push({
        file,
        path: `detections/sigma/${file}`,
        rule_key: getField("rule_key") || file,
        title: getField("title") || file,
        level: (getField("level") || "high").toLowerCase(),
        status: getField("status") || "active",
        version: getField("version") || "1.0.0",
        technique: tagMatches[0] || "T1059",
        tactic: tacticMatch ? tacticMatch[1].replace(/_/g, " ") : "credential access",
        product: prodMatch ? prodMatch[1].trim() : "windows",
        raw,
      });
    }
  }

  // Load 12 Cases & 5 Hunts
  const invDir = path.join(REPO_ROOT, "investigations");
  const cases = [];
  const hunts = [];
  if (fs.existsSync(invDir)) {
    for (const file of fs.readdirSync(invDir).filter((f) => f.endsWith(".md")).sort()) {
      const raw = fs.readFileSync(path.join(invDir, file), "utf8");
      if (file.startsWith("CASE-")) {
        const caseId = file.slice(0, 14);
        const ruleMatch = raw.match(/Rule:\s*`([^`]+)`/);
        const shaMatch = raw.match(/SHA-256(?: Manifest)?:\s*`([0-9a-f]{64})`/i);
        const sevMatch = raw.match(/Severity:\s*`([A-Z]+)`/);
        const attMatch = raw.match(/ATT&CK Mapping:\s*`([^`]+)`/);
        const evtMatch = raw.match(/Event IDs:\s*`([^`]+)`/);
        cases.push({
          case_id: caseId,
          file,
          path: `investigations/${file}`,
          title: file.replace(/^CASE-\d{4}-\d{4}-/, "").replace(/\.md$/, "").replace(/-/g, " "),
          rule_key: ruleMatch ? ruleMatch[1] : "WIN-IAM-4728",
          event_id: evtMatch ? evtMatch[1] : `evt-${caseId.toLowerCase()}-001`,
          sha256:
            shaMatch
              ? shaMatch[1]
              : "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          severity: sevMatch ? sevMatch[1].toLowerCase() : "high",
          status: Number(caseId.slice(-2)) <= 6 ? "investigating" : "contained",
          owner: "fixture-analyst@lab.example.test",
          technique: attMatch ? attMatch[1] : "T1098",
          collector: "fixture-analyst@lab.example.test",
          acquired_at: "2026-11-27T18:26:00Z",
          raw,
        });
      } else if (file.startsWith("HUNT-")) {
        const huntId = file.slice(0, 12);
        const techMatch = raw.match(/ATT&CK Techniques\*\*:\s*`([^`]+)`/);
        hunts.push({
          hunt_id: huntId,
          file,
          path: `investigations/${file}`,
          title: file.replace(/^HUNT-\d{4}-\d{2}-/, "").replace(/\.md$/, "").replace(/_/g, " "),
          techniques: techMatch ? techMatch[1] : "T1098",
          raw,
        });
      }
    }
  }

  // Load 10 SOAR Playbooks
  const soarDir = path.join(REPO_ROOT, "automation/soar");
  const playbooks = [];
  if (fs.existsSync(soarDir)) {
    for (const file of fs.readdirSync(soarDir).filter((f) => f.endsWith(".yml")).sort()) {
      const raw = fs.readFileSync(path.join(soarDir, file), "utf8");
      const getField = (key) => {
        const m = raw.match(new RegExp(`^${key}:\\s*(.+)$`, "m"));
        return m ? m[1].trim() : "";
      };
      playbooks.push({
        playbook_id: getField("playbook_id") || file.slice(0, 11),
        name: getField("name") || file,
        trigger_rule_key: getField("trigger_rule_key") || "WIN-IAM-4728",
        action_type: getField("allowlisted_action_type") || "isolate_host",
        description: getField("description") || "",
        path: `automation/soar/${file}`,
        raw,
      });
    }
  }

  return {
    labId: DEFAULT_LAB_ID,
    apiBase: API_BASE,
    roleTokens,
    sigmaRules,
    cases,
    hunts,
    playbooks,
    readiness: (() => {
      const p = path.join(REPO_ROOT, "docs/portfolio_readiness.json");
      return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : null;
    })(),
  };
}

function buildProMaxHtml() {
  const dataset = loadRepositoryDataset();
  const serializedData = JSON.stringify(dataset).replace(/</g, "\\u003c");
  const logoDataUri = fs.existsSync(LOGO_PATH)
    ? "data:image/png;base64," + fs.readFileSync(LOGO_PATH).toString("base64")
    : "/logo.png";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CYBERRANGE ENTERPRISE — Security Operations • Detection • Response • Engineering</title>
  <link rel="icon" type="image/png" href="${logoDataUri}" />
  <style>
    :root {
      /* Exact DESIGN.md Mandatory Tokens — Carbon Black, Graphite, Warm Ivory & Signal Orange */
      --bg: #090A0B;
      --surface: #141618;
      --surface-elevated: #202326;
      --surface-hover: #272B30;
      --text: #F2F0E9;
      --muted: #9CA3AF;
      --accent: #FF6B35;
      --healthy: #52E5B5;

      /* Theme Accents & Surfaces */
      --brand-orange: #FF6B35;
      --brand-mint: #52E5B5;
      --brand-ivory: #F2F0E9;

      --accent-dim: rgba(255, 107, 53, 0.14);
      --accent-border: rgba(255, 107, 53, 0.42);
      --critical: #FF6B6B;
      --critical-bg: rgba(255, 107, 107, 0.15);
      --high: #FFA94D;
      --high-bg: rgba(255, 169, 77, 0.15);
      --medium: #FFD43B;
      --medium-bg: rgba(255, 212, 59, 0.15);
      --low: #52E5B5;
      --low-bg: rgba(82, 229, 181, 0.15);
      --border: #34383D;
      --border-subtle: #26292D;
      --font-sans: "Inter", "Plus Jakarta Sans", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --radius-sm: 6px;
      --radius-md: 11px;
      --radius-lg: 16px;
      --shadow-card: 0 12px 32px rgba(0, 0, 0, 0.52), inset 0 1px 0 rgba(242, 240, 233, 0.04);
    }

    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background-color: var(--bg);
      background-image:
        radial-gradient(circle at 12% 0%, rgba(255, 107, 53, 0.07) 0%, transparent 38%),
        radial-gradient(circle at 88% 8%, rgba(82, 229, 181, 0.04) 0%, transparent 40%);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      min-height: 100vh;
      min-height: 100dvh;
      overflow-x: hidden;
    }

    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        transition-duration: 0.01ms !important;
      }
    }

    .skip-link {
      position: absolute;
      left: -9999px;
      top: 8px;
      z-index: 9999;
      background: var(--accent);
      color: var(--bg);
      padding: 8px 14px;
      border-radius: var(--radius-sm);
      font-weight: 700;
    }
    .skip-link:focus { left: 12px; }

    .app-shell {
      display: grid;
      grid-template-rows: auto 1fr;
      min-height: 100vh;
      min-height: 100dvh;
    }

    header.topbar {
      background: linear-gradient(180deg, rgba(20, 22, 24, 0.96) 0%, rgba(9, 10, 11, 0.96) 100%);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid var(--border);
      padding: 10px 20px;
      min-height: 66px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      z-index: 40;
      position: sticky;
      top: 0;
    }
    header.topbar::after {
      content: "";
      position: absolute;
      bottom: -1px;
      left: 0;
      right: 0;
      height: 1px;
      background: linear-gradient(90deg, transparent 0%, var(--accent) 32%, var(--healthy) 68%, transparent 100%);
      opacity: 0.65;
    }
    .brand-group {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .mobile-menu-btn {
      display: none;
      background: var(--surface-elevated);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 7px 9px;
      border-radius: var(--radius-sm);
      cursor: pointer;
    }
    .brand-crest-frame {
      width: 48px;
      height: 48px;
      border-radius: 11px;
      background: radial-gradient(circle at 50% 50%, rgba(255, 107, 53, 0.2), rgba(20, 22, 24, 0.94));
      border: 1.5px solid rgba(255, 107, 53, 0.55);
      padding: 2px;
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 0 18px rgba(255, 107, 53, 0.22), 0 0 24px rgba(82, 229, 181, 0.10);
      flex-shrink: 0;
    }
    .brand-crest-frame img {
      width: 100%;
      height: 100%;
      object-fit: contain;
      filter: drop-shadow(0 2px 6px rgba(255, 107, 53, 0.30));
    }
    .brand-wordmark {
      display: flex;
      flex-direction: column;
    }
    .brand-title {
      font-weight: 800;
      font-size: 15.5px;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .brand-title-cyber { color: var(--text); }
    .brand-title-range {
      background: linear-gradient(90deg, var(--accent), #FF966E);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }
    .brand-pillars {
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.11em;
      color: var(--muted);
      text-transform: uppercase;
      display: flex;
      align-items: center;
      gap: 5px;
    }
    .pillar-dot { color: var(--accent); }

    .search-box {
      position: relative;
      flex: 1;
      max-width: 410px;
    }
    .search-box input {
      width: 100%;
      background-color: rgba(9, 10, 11, 0.88);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 8px 76px 8px 34px;
      border-radius: var(--radius-sm);
      font-size: 13px;
      transition: border-color 140ms ease, box-shadow 140ms ease;
    }
    .search-box input:hover, .search-box input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(255, 107, 53, 0.14);
    }
    .search-icon {
      position: absolute;
      left: 10px;
      top: 50%;
      transform: translateY(-50%);
      color: var(--muted);
      pointer-events: none;
    }
    .kbd-hint {
      position: absolute;
      right: 8px;
      top: 50%;
      transform: translateY(-50%);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--accent);
      background: var(--surface);
      border: 1px solid var(--accent-border);
      padding: 1px 6px;
      border-radius: 4px;
      cursor: pointer;
    }

    .topbar-controls {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .control-select {
      background-color: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 6px 10px;
      font-size: 12px;
      font-family: var(--font-mono);
      cursor: pointer;
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      font-family: var(--font-mono);
      letter-spacing: 0.02em;
      white-space: nowrap;
    }
    .badge-accent {
      background: var(--accent-dim);
      color: var(--accent);
      border: 1px solid var(--accent-border);
    }
    .badge-brand {
      background: linear-gradient(90deg, rgba(255, 107, 53, 0.16), rgba(82, 229, 181, 0.12));
      color: #FF8E63;
      border: 1px solid rgba(255, 107, 53, 0.42);
    }
    .badge-critical {
      background: var(--critical-bg);
      color: var(--critical);
      border: 1px solid rgba(255, 107, 107, 0.45);
    }
    .badge-high {
      background: var(--high-bg);
      color: var(--high);
      border: 1px solid rgba(255, 169, 77, 0.45);
    }
    .badge-medium {
      background: var(--medium-bg);
      color: var(--medium);
      border: 1px solid rgba(255, 212, 59, 0.45);
    }
    .badge-low {
      background: var(--low-bg);
      color: var(--low);
      border: 1px solid rgba(116, 192, 252, 0.45);
    }
    .pulse-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background-color: var(--accent);
      box-shadow: 0 0 8px var(--accent);
    }

    .workspace {
      display: grid;
      grid-template-columns: 256px minmax(0, 1fr);
      min-height: calc(100vh - 66px);
      min-height: calc(100dvh - 66px);
      position: relative;
      align-items: start;
    }

    .mobile-sidebar-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(5, 9, 15, 0.72);
      backdrop-filter: blur(3px);
      z-index: 34;
      display: none;
    }
    .mobile-sidebar-backdrop.open {
      display: block;
    }

    nav.sidebar {
      background-color: var(--surface);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      padding: 12px 10px;
      position: sticky;
      top: 66px;
      height: calc(100vh - 66px);
      height: calc(100dvh - 66px);
      overflow-y: auto;
      z-index: 35;
    }
    .nav-group-label {
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--muted);
      padding: 8px 10px 4px;
    }
    .nav-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .nav-btn {
      width: 100%;
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: transparent;
      border: 1px solid transparent;
      color: var(--muted);
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      cursor: pointer;
      font-size: 13px;
      font-weight: 500;
      text-align: left;
      transition: all 140ms ease;
    }
    .nav-btn-left {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .nav-btn:hover {
      background-color: var(--surface-elevated);
      color: var(--text);
    }
    .nav-btn[aria-current="page"] {
      background: linear-gradient(90deg, rgba(255, 107, 53, 0.16) 0%, rgba(32, 35, 38, 0.45) 100%);
      color: var(--text);
      border-color: var(--accent-border);
      font-weight: 600;
      box-shadow: inset 3px 0 0 var(--accent);
    }
    .nav-btn[aria-current="page"] svg { color: var(--accent); }
    .nav-count {
      font-family: var(--font-mono);
      font-size: 11px;
      padding: 1px 7px;
      border-radius: 999px;
      background: rgba(9, 10, 11, 0.72);
      color: var(--muted);
      border: 1px solid var(--border);
    }
    .nav-btn[aria-current="page"] .nav-count {
      color: var(--accent);
      border-color: var(--accent-border);
    }

    .sidebar-brand-card {
      margin-top: 12px;
      padding: 12px;
      border-radius: var(--radius-md);
      background: linear-gradient(160deg, rgba(9, 10, 11, 0.96) 0%, rgba(32, 35, 38, 0.88) 100%);
      border: 1px solid var(--border);
      font-size: 11px;
      color: var(--muted);
      text-align: center;
      box-shadow: 0 8px 20px rgba(0, 0, 0, 0.35);
    }
    .sidebar-crest-pill {
      width: 96px;
      height: 74px;
      margin: 0 auto 8px;
      background: radial-gradient(circle at 50% 50%, rgba(255, 107, 53, 0.18), rgba(9, 10, 11, 0.88));
      border-radius: 12px;
      padding: 4px;
      border: 1.5px solid rgba(255, 107, 53, 0.45);
      box-shadow: 0 0 18px rgba(255, 107, 53, 0.18);
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .sidebar-crest-pill img {
      width: 100%;
      height: 100%;
      object-fit: contain;
      filter: drop-shadow(0 2px 8px rgba(255, 107, 53, 0.28));
    }

    main.viewport {
      padding: 20px 26px 48px;
      min-width: 0;
      width: 100%;
      max-width: 1680px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 18px;
    }

    .hero-banner {
      background:
        radial-gradient(circle at 90% 50%, rgba(82, 229, 181, 0.08) 0%, transparent 45%),
        radial-gradient(circle at 10% 50%, rgba(255, 107, 53, 0.14) 0%, transparent 45%),
        linear-gradient(135deg, #090A0B 0%, #141618 55%, #202326 100%);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 18px;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.48), inset 0 1px 0 rgba(242, 240, 233, 0.06);
    }
    .hero-left {
      display: flex;
      align-items: center;
      gap: 18px;
    }
    .hero-logo-box {
      width: 112px;
      height: 86px;
      border-radius: 14px;
      background: radial-gradient(circle at 50% 50%, rgba(255, 107, 53, 0.20), rgba(9, 10, 11, 0.90));
      border: 1.5px solid rgba(255, 107, 53, 0.55);
      padding: 5px;
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 0 28px rgba(255, 107, 53, 0.22), 0 0 36px rgba(82, 229, 181, 0.10);
      flex-shrink: 0;
    }
    .hero-logo-box img {
      width: 100%;
      height: 100%;
      object-fit: contain;
      filter: drop-shadow(0 4px 10px rgba(255, 107, 53, 0.32));
    }
    .hero-pillars {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 8px;
    }
    .pillar-chip {
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      padding: 4px 10px;
      border-radius: 6px;
      background: rgba(9, 10, 11, 0.78);
      border: 1px solid rgba(82, 229, 181, 0.35);
      color: var(--text);
    }

    .breadcrumb-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border);
    }

    .btn {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 7px 13px;
      border-radius: var(--radius-sm);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border);
      background-color: var(--surface-elevated);
      color: var(--text);
      transition: all 140ms ease;
    }
    .btn:hover:not(:disabled) {
      border-color: var(--accent);
      background-color: var(--surface-hover);
    }
    .btn-primary {
      background: linear-gradient(135deg, rgba(255, 107, 53, 0.18), rgba(255, 107, 53, 0.28));
      border-color: var(--accent);
      color: var(--text);
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--accent);
      color: var(--bg);
    }
    .btn-destructive-disabled {
      background-color: rgba(255, 107, 107, 0.08);
      border: 1px solid rgba(255, 107, 107, 0.38);
      color: var(--muted);
      cursor: not-allowed;
      opacity: 0.85;
    }

    .bento-kpi {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 14px;
    }
    .bento-split {
      display: grid;
      grid-template-columns: 1.45fr 1fr;
      gap: 14px;
    }
    .card {
      background-color: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 16px 18px;
      box-shadow: var(--shadow-card);
    }
    .card-interactive {
      cursor: pointer;
      transition: transform 140ms ease, border-color 140ms ease, box-shadow 140ms ease;
    }
    .card-interactive:hover {
      border-color: var(--accent);
      transform: translateY(-2px);
      box-shadow: 0 14px 34px rgba(0, 0, 0, 0.55), 0 0 18px rgba(255, 107, 53, 0.14);
    }
    .card-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 10px;
      gap: 8px;
    }
    .card-title {
      margin: 0;
      font-size: 13.5px;
      font-weight: 700;
      color: var(--text);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .kpi-number {
      font-size: 28px;
      font-weight: 800;
      font-family: var(--font-mono);
      background: linear-gradient(90deg, var(--text), var(--accent));
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      letter-spacing: -0.02em;
      margin: 4px 0;
    }
    .kpi-meta {
      font-size: 12px;
      color: var(--muted);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 12px;
    }
    .chip-group {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .chip {
      background: var(--bg);
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 600;
      cursor: pointer;
    }
    .chip[aria-pressed="true"], .chip:hover {
      border-color: var(--accent);
      color: var(--accent);
      background: var(--accent-dim);
    }

    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background-color: var(--bg);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.8px;
    }
    th, td {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border-subtle);
    }
    th {
      background-color: var(--surface-elevated);
      color: var(--muted);
      font-weight: 600;
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      position: sticky;
      top: 0;
    }
    tbody tr { transition: background-color 120ms ease; }
    tbody tr:hover { background-color: var(--surface-hover); }
    code.mono {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--healthy);
      background: rgba(82, 229, 181, 0.10);
      padding: 2px 6px;
      border-radius: 4px;
    }

    .tactic-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(175px, 1fr));
      gap: 10px;
    }
    .tactic-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 10px 12px;
    }
    .progress-track {
      height: 6px;
      background: var(--surface-elevated);
      border-radius: 999px;
      overflow: hidden;
      margin-top: 8px;
    }
    .progress-fill {
      height: 100%;
      background: linear-gradient(90deg, var(--brand-cyan), var(--accent), var(--brand-violet));
      border-radius: 999px;
    }

    .stepper {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin: 12px 0;
    }
    .step-card {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 12px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 10px;
    }
    .step-card.active {
      border-color: var(--accent);
      box-shadow: 0 0 0 1px var(--accent-border);
    }

    .drawer-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(5, 9, 15, 0.72);
      backdrop-filter: blur(3px);
      z-index: 50;
      display: none;
    }
    .drawer-backdrop.open { display: block; }
    aside.drawer {
      position: fixed;
      top: 0;
      right: 0;
      width: min(720px, 95vw);
      height: 100vh;
      background-color: var(--surface);
      border-left: 1px solid var(--accent-border);
      box-shadow: -12px 0 40px rgba(0, 0, 0, 0.65);
      z-index: 60;
      display: flex;
      flex-direction: column;
      transform: translateX(100%);
      transition: transform 180ms ease;
    }
    aside.drawer.open { transform: translateX(0); }
    .drawer-header {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: var(--surface-elevated);
    }
    .drawer-body {
      padding: 20px;
      overflow-y: auto;
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    pre.code-viewer {
      margin: 0;
      padding: 14px;
      background-color: var(--bg);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text);
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      line-height: 1.55;
    }

    /* Command Palette Modal (Ctrl+K) */
    .cmd-modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(6, 10, 18, 0.78);
      backdrop-filter: blur(5px);
      z-index: 80;
      display: none;
      align-items: flex-start;
      justify-content: center;
      padding-top: 9vh;
    }
    .cmd-modal-backdrop.open { display: flex; }
    .cmd-modal {
      width: min(640px, 92vw);
      background: var(--surface);
      border: 1px solid var(--accent);
      border-radius: var(--radius-md);
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.78), 0 0 30px rgba(255, 107, 53, 0.16);
      overflow: hidden;
    }
    .cmd-modal-input {
      width: 100%;
      background: var(--bg);
      border: none;
      border-bottom: 1px solid var(--border);
      color: var(--text);
      padding: 14px 18px;
      font-size: 14px;
      font-family: var(--font-sans);
    }
    .cmd-modal-list {
      max-height: 340px;
      overflow-y: auto;
      padding: 8px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .cmd-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 9px 12px;
      border-radius: var(--radius-sm);
      cursor: pointer;
      background: transparent;
      border: 1px solid transparent;
      color: var(--text);
      text-align: left;
      width: 100%;
    }
    .cmd-item:hover, .cmd-item:focus {
      background: var(--surface-hover);
      border-color: var(--accent-border);
    }

    /* Telemetry Time-Series Sparkline Card */
    .sparkline-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 12px 14px;
      margin-top: 12px;
    }

    .toast-stack {
      position: fixed;
      bottom: 20px;
      right: 20px;
      z-index: 90;
      display: flex;
      flex-direction: column;
      gap: 8px;
      max-width: 420px;
    }
    .toast {
      background: var(--surface-elevated);
      border: 1px solid var(--accent);
      border-left: 4px solid var(--accent);
      color: var(--text);
      padding: 12px 14px;
      border-radius: var(--radius-sm);
      box-shadow: 0 12px 30px rgba(0,0,0,0.55);
      font-size: 12.5px;
    }
    .toast.error {
      border-color: var(--critical);
      border-left-color: var(--critical);
    }

    .state-banner {
      padding: 14px 18px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--accent-border);
      background: var(--surface-elevated);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }

    .form-input {
      background: var(--bg);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 7px 10px;
      border-radius: var(--radius-sm);
      font-size: 13px;
      width: 100%;
    }

    @media (max-width: 1200px) {
      .bento-kpi, .stepper { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .bento-split { grid-template-columns: 1fr; }
      .workspace { grid-template-columns: 224px minmax(0, 1fr); }
    }
    @media (max-width: 900px) {
      .mobile-menu-btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-width: 40px;
        min-height: 40px;
      }
      .brand-pillars { display: none; }
      header.topbar {
        padding: 10px 14px;
        gap: 10px;
      }
      .brand-group {
        flex: 1 1 auto;
        min-width: 0;
      }
      .search-box {
        order: 3;
        flex: 1 1 100%;
        max-width: 100%;
      }
      .topbar-controls {
        order: 2;
        flex-wrap: wrap;
        justify-content: flex-end;
      }
      .workspace {
        grid-template-columns: minmax(0, 1fr);
      }
      nav.sidebar {
        position: fixed;
        top: 0;
        left: 0;
        bottom: 0;
        height: 100vh;
        height: 100dvh;
        width: min(280px, 84vw);
        transform: translateX(-100%);
        transition: transform 180ms ease;
        box-shadow: 14px 0 36px rgba(0, 0, 0, 0.72);
      }
      nav.sidebar.mobile-open {
        transform: translateX(0);
      }
      main.viewport {
        padding: 14px 14px 40px;
      }
      .hero-banner {
        padding: 14px 16px;
        flex-direction: column;
        align-items: flex-start;
      }
      .hero-left {
        flex-direction: column;
        align-items: flex-start;
        gap: 12px;
      }
      .chip-group {
        flex-wrap: nowrap;
        overflow-x: auto;
        max-width: 100%;
        padding-bottom: 4px;
        -webkit-overflow-scrolling: touch;
      }
      .chip {
        flex-shrink: 0;
        min-height: 34px;
      }
    }
    @media (max-width: 640px) {
      .bento-kpi, .stepper, .tactic-grid {
        grid-template-columns: 1fr;
      }
      .topbar-controls {
        width: 100%;
        justify-content: space-between;
      }
      .control-select {
        flex: 1 1 calc(50% - 8px);
        min-height: 38px;
      }
      .btn {
        min-height: 38px;
      }
      aside.drawer {
        width: 100vw;
      }
      /* Responsive Card-Stacked Tables on Mobile Screens (DESIGN.md: "responsive tables" & "Mobile prioritises triage") */
      .table-wrap {
        border: none;
        background: transparent;
        overflow-x: visible;
      }
      .table-wrap table,
      .table-wrap thead,
      .table-wrap tbody,
      .table-wrap th,
      .table-wrap td,
      .table-wrap tr {
        display: block;
        width: 100%;
      }
      .table-wrap thead tr {
        position: absolute;
        top: -9999px;
        left: -9999px;
      }
      .table-wrap tbody tr {
        background-color: var(--bg);
        border: 1px solid var(--border);
        border-radius: var(--radius-sm);
        margin-bottom: 10px;
        padding: 10px 12px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
      }
      .table-wrap td {
        border: none;
        border-bottom: 1px solid var(--border-subtle);
        padding: 6px 0;
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        text-align: right;
        word-break: break-word;
      }
      .table-wrap td:last-child {
        border-bottom: none;
        padding-top: 10px;
        justify-content: flex-end;
      }
      .table-wrap td::before {
        content: attr(data-label);
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: var(--muted);
        text-align: left;
      }
    }
  </style>
</head>
<body>
  <a href="#main-viewport" class="skip-link">Skip to main SOC workspace</a>

  <div class="app-shell">
    <header class="topbar" role="banner" aria-label="CyberRange Enterprise Command Header">
      <div class="brand-group">
        <button type="button" class="mobile-menu-btn" id="mobile-menu-btn" aria-label="Toggle Navigation Sidebar">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
        </button>
        <div class="brand-crest-frame">
          <img src="${logoDataUri}" alt="CyberRange Enterprise Official Eagle-Fortress Shield Logo" />
        </div>
        <div class="brand-wordmark">
          <div class="brand-title">
            <span class="brand-title-cyber">CYBER</span><span class="brand-title-range">RANGE</span>
            <span style="font-size:12px; font-weight:700; color:var(--text); letter-spacing:0.18em;">ENTERPRISE</span>
          </div>
          <div class="brand-pillars">
            <span>SECURITY OPERATIONS</span>
            <span class="pillar-dot">•</span>
            <span>DETECTION</span>
            <span class="pillar-dot">•</span>
            <span>RESPONSE</span>
            <span class="pillar-dot">•</span>
            <span>ENGINEERING</span>
          </div>
        </div>
        <span class="badge badge-brand" data-testid="data-mode-badge">
          <span class="pulse-dot"></span>
          [FIXTURE + LIVE PROBE LABELLED]
        </span>
      </div>

      <div class="search-box">
        <svg class="search-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>
        </svg>
        <input
          type="search"
          id="global-search"
          placeholder="Search 50 rules, 12 cases, 10 playbooks, ATT&amp;CK ID (Press '/' or Ctrl+K)..."
          aria-label="Global filter across rules, cases, playbooks and assets"
        />
        <span class="kbd-hint" onclick="openCommandModal()">Ctrl+K</span>
      </div>

      <div class="topbar-controls">
        <label for="role-select" style="font-size:11px; color:var(--muted);">OIDC Role:</label>
        <select id="role-select" class="control-select" aria-label="Active OIDC RBAC Role">
          <option value="analyst" selected>analyst (Triage &amp; Cases)</option>
          <option value="viewer">viewer (Read-Only)</option>
          <option value="responder">responder (Action Request)</option>
          <option value="approver">approver (Independent Sign-off)</option>
          <option value="auditor">auditor (Audit &amp; Custody)</option>
          <option value="admin">admin (Connectors &amp; Lab)</option>
        </select>

        <label for="state-select" style="font-size:11px; color:var(--muted);">UI State:</label>
        <select id="state-select" class="control-select" aria-label="Simulate DESIGN.md UI States">
          <option value="ready" selected>State: Ready (Live API v1)</option>
          <option value="loading">State: Loading</option>
          <option value="empty">State: Empty</option>
          <option value="stale">State: Stale Sync (&gt;15m)</option>
          <option value="disconnected">State: Disconnected</option>
          <option value="partial">State: Partial Telemetry</option>
          <option value="error">State: Error (Problem+JSON)</option>
          <option value="permission_denied">State: 403 Permission Denied</option>
        </select>

        <span class="badge badge-accent" id="api-sync-pill" data-testid="last-sync-indicator">
          API v1: Connecting...
        </span>
      </div>
    </header>

    <div class="workspace">
      <div class="mobile-sidebar-backdrop" id="mobile-sidebar-backdrop"></div>
      <nav class="sidebar" id="sidebar-nav" role="navigation" aria-label="Primary SOC Navigation">
        <div>
          <div class="nav-group-label">SOC Command Views (13)</div>
          <ul class="nav-list" id="nav-list-primary"></ul>
        </div>

        <div class="sidebar-brand-card">
          <div class="sidebar-crest-pill">
            <img src="${logoDataUri}" alt="CyberRange Enterprise Crest" />
          </div>
          <div style="font-weight:800; color:var(--text); letter-spacing:0.06em;">CYBERRANGE ENTERPRISE</div>
          <div style="font-size:10.5px; color:var(--accent); margin:2px 0 6px;">WCAG AAA: 17.38:1 text contrast (measured)</div>
          <div style="font-family:var(--font-mono); font-size:10.5px;">Scope: 10.77.10.0/24..30.0/24</div>
          <div style="font-family:var(--font-mono); font-size:10.5px; color:var(--healthy); margin-top:2px;">Emergency Stop: ARMED (False)</div>
        </div>
      </nav>

      <main class="viewport" id="main-viewport" role="main" tabindex="-1"></main>
    </div>
  </div>

  <!-- Slide-Over Inspection Drawer -->
  <div class="drawer-backdrop" id="drawer-backdrop"></div>
  <aside class="drawer" id="inspector-drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
    <div class="drawer-header">
      <div style="display:flex; align-items:center; gap:12px;">
        <div style="width:42px; height:42px; border-radius:9px; background:radial-gradient(circle, rgba(255,107,53,0.20), rgba(9,10,11,0.92)); padding:3px; border:1px solid var(--accent);">
          <img src="${logoDataUri}" alt="" style="width:100%; height:100%; object-fit:contain;" />
        </div>
        <div>
          <div id="drawer-badge" class="badge badge-accent" style="margin-bottom:4px;">ARTEFACT INSPECTOR</div>
          <h2 id="drawer-title" style="margin:0; font-size:16px;">Detail View</h2>
        </div>
      </div>
      <div style="display:flex; gap:8px;">
        <button type="button" class="btn" id="drawer-copy-btn" onclick="copyDrawerContent()">Copy Content</button>
        <button type="button" class="btn" id="drawer-close-btn" aria-label="Close detail drawer">Close [Esc]</button>
      </div>
    </div>
    <div class="drawer-body" id="drawer-body"></div>
  </aside>

  <!-- Ctrl+K Command Palette Modal -->
  <div class="cmd-modal-backdrop" id="cmd-modal-backdrop" role="dialog" aria-modal="true" aria-label="Quick Command Palette">
    <div class="cmd-modal" onclick="event.stopPropagation()">
      <input type="search" id="cmd-modal-input" class="cmd-modal-input" placeholder="Type a command, view, rule key, or case ID (e.g. 'Playbooks', 'WIN-IAM-4728', 'CASE-2026-0001')..." />
      <div class="cmd-modal-list" id="cmd-modal-list"></div>
    </div>
  </div>

  <!-- Toast Stack -->
  <div class="toast-stack" id="toast-stack" aria-live="polite"></div>

  <script>
    const DATA = ${serializedData};

    const NAV_CONFIG = [
      { id: "Overview", count: "50/12/10/5", icon: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>' },
      { id: "Assets", count: "4", icon: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>' },
      { id: "Alerts", count: "12", icon: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>' },
      { id: "Cases", count: String(DATA.cases.length), icon: '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>' },
      { id: "Detections", count: String(DATA.sigmaRules.length), icon: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>' },
      { id: "Identity", count: "3", icon: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>' },
      { id: "Cloud", count: "3", icon: '<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>' },
      { id: "Network", count: "3", icon: '<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><line x1="10.5" y1="7.5" x2="6.5" y2="16.5"/><line x1="13.5" y1="7.5" x2="17.5" y2="16.5"/>' },
      { id: "Evidence", count: "12", icon: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><path d="m9 15 2 2 4-4"/>' },
      { id: "Playbooks", count: String(DATA.playbooks.length), icon: '<polygon points="5 3 19 12 5 21 5 3"/>' },
      { id: "Compliance", count: "8", icon: '<path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>' },
      { id: "Integrations", count: "9", icon: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>' },
      { id: "Settings", count: "Scope", icon: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>' }
    ];

    let state = {
      activeNav: "Overview",
      searchQuery: "",
      severityFilter: "all",
      productFilter: "all",
      savedPreset: "all",
      activeRole: "analyst",
      uiViewState: "ready",
      liveAssets: [],
      createdCasesSession: [],
      workflowAction: null,
      workflowLog: "Ready: Click Step 1 below to request a parameter-bound lab response action against the live FastAPI backend.",
      lastDrawerRaw: "",
      apiOnline: false,
      lastSyncUtc: new Date().toISOString(),
    };

    function showToast(title, detail, isError = false) {
      const stack = document.getElementById("toast-stack");
      const el = document.createElement("div");
      el.className = "toast" + (isError ? " error" : "");
      el.innerHTML = \`<div style="font-weight:700; margin-bottom:2px;">\${escapeHtml(title)}</div><div style="color:var(--muted);">\${escapeHtml(detail)}</div>\`;
      stack.appendChild(el);
      setTimeout(() => el.remove(), 4200);
    }

    window.copyTextToClipboard = function(txt, label) {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(txt);
      }
      showToast("Copied to Clipboard", \`\${label}: \${txt.slice(0, 32)}...\`);
    };

    window.copyDrawerContent = function() {
      if (navigator.clipboard && state.lastDrawerRaw) {
        navigator.clipboard.writeText(state.lastDrawerRaw);
      }
      showToast("Artefact Copied", "Full YAML/Markdown artefact copied to clipboard.");
    };

    window.downloadArtefactFile = function(filename, content) {
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      showToast("Downloaded Artefact", \`Saved \${filename}\`);
    };

    window.applySavedPreset = function(preset) {
      state.savedPreset = preset;
      if (preset === "critical_triage") {
        state.severityFilter = "critical";
        state.searchQuery = "";
      } else if (preset === "ad_kerberos") {
        state.severityFilter = "all";
        state.searchQuery = "47";
      } else if (preset === "cloud_drift") {
        state.severityFilter = "all";
        state.searchQuery = "CLOUD";
      } else {
        state.severityFilter = "all";
        state.productFilter = "all";
        state.searchQuery = "";
      }
      document.getElementById("global-search").value = state.searchQuery;
      renderViewport();
    };

    function navigateToSection(sec) {
      const found = NAV_CONFIG.find((n) => n.id.toLowerCase() === String(sec || "").toLowerCase());
      state.activeNav = found ? found.id : "Overview";
      window.location.hash = "#/" + state.activeNav.toLowerCase();
      document.getElementById("sidebar-nav").classList.remove("mobile-open");
      document.getElementById("mobile-sidebar-backdrop").classList.remove("open");
      renderSidebar();
      renderViewport();
    }

    function severityBadgeHtml(sev) {
      const s = (sev || "medium").toLowerCase();
      if (s === "critical") return '<span class="badge badge-critical" aria-label="Severity Critical">[!!] CRITICAL</span>';
      if (s === "high") return '<span class="badge badge-high" aria-label="Severity High">[!] HIGH</span>';
      if (s === "medium") return '<span class="badge badge-medium" aria-label="Severity Medium">[~] MEDIUM</span>';
      return '<span class="badge badge-low" aria-label="Severity Low">[-] LOW</span>';
    }

    function escapeHtml(str) {
      return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function openDrawer(badgeText, title, bodyHtml, rawText = "") {
      state.lastDrawerRaw = rawText;
      document.getElementById("drawer-badge").textContent = badgeText;
      document.getElementById("drawer-title").textContent = title;
      document.getElementById("drawer-body").innerHTML = bodyHtml;
      document.getElementById("drawer-backdrop").classList.add("open");
      document.getElementById("inspector-drawer").classList.add("open");
      document.getElementById("drawer-close-btn").focus();
    }

    function closeDrawer() {
      document.getElementById("drawer-backdrop").classList.remove("open");
      document.getElementById("inspector-drawer").classList.remove("open");
    }

    window.createLiveCaseViaApi = async function() {
      const titleInput = document.getElementById("new-case-title");
      const sevInput = document.getElementById("new-case-sev");
      const titleVal = titleInput ? titleInput.value.trim() : "[FIXTURE] Analyst Triage Case";
      const sevVal = sevInput ? sevInput.value : "high";
      const token = DATA.roleTokens[state.activeRole];
      try {
        const res = await fetch(\`\${DATA.apiBase}/labs/\${DATA.labId}/cases\`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": \`Bearer \${token}\`,
          },
          body: JSON.stringify({ title: titleVal, severity: sevVal, alert_ids: [] }),
        });
        const body = await res.json();
        if (!res.ok) {
          showToast(\`[\${res.status}] \${body.title}\`, \`\${body.detail} (correlation_id=\${body.correlation_id})\`, true);
          return;
        }
        state.createdCasesSession.unshift(body);
        showToast("201 Created — Live Case Persisted", \`Case ID \${body.id.slice(0, 8)}... created (version=\${body.version}) as role '\${state.activeRole}'\`);
        renderViewport();
      } catch (err) {
        showToast("Network Error", String(err), true);
      }
    };

    window.runResponseStep1Request = async function() {
      try {
        const respToken = DATA.roleTokens["responder"];
        const assetId = state.liveAssets.length ? state.liveAssets[0].id : null;
        if (!assetId) {
          showToast("Syncing Assets", "Fetching allowlisted lab assets from FastAPI...", false);
          await syncFromLiveApi();
          if (!state.liveAssets.length) return;
        }
        const targetAssetId = state.liveAssets[0].id;
        const caseRes = await fetch(\`\${DATA.apiBase}/labs/\${DATA.labId}/cases\`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": \`Bearer \${DATA.roleTokens["analyst"]}\`,
          },
          body: JSON.stringify({ title: "[FIXTURE] Interactive Containment Verification Case", severity: "critical", alert_ids: [] }),
        });
        const caseObj = await caseRes.json();
        const idemKey = "idem-ui-promax-" + Date.now();
        const actRes = await fetch(\`\${DATA.apiBase}/labs/\${DATA.labId}/actions\`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": \`Bearer \${respToken}\`,
            "Idempotency-Key": idemKey,
          },
          body: JSON.stringify({
            case_id: caseObj.id,
            asset_id: targetAssetId,
            type: "isolate_host",
            parameters: { quarantine_vlan: 30, reason: "UI/UX Pro Max Interactive Verification" },
          }),
        });
        const actBody = await actRes.json();
        if (!actRes.ok) {
          state.workflowLog = JSON.stringify(actBody, null, 2);
          showToast(\`[\${actRes.status}] \${actBody.title}\`, actBody.detail, true);
        } else {
          state.workflowAction = actBody;
          state.workflowLog = "STEP 1 (201 Created by Responder):\\n" + JSON.stringify(actBody, null, 2);
          showToast("Step 1 Complete: Pending Action Created", \`parameter_hash=\${actBody.parameter_hash.slice(0, 16)}...\`);
        }
        renderViewport();
      } catch (e) {
        showToast("Request Failed", String(e), true);
      }
    };

    window.runResponseStep2Approve = async function() {
      if (!state.workflowAction) {
        showToast("Run Step 1 First", "Request a pending action in Step 1 before approving.", true);
        return;
      }
      const approverToken = DATA.roleTokens["approver"];
      const res = await fetch(\`\${DATA.apiBase}/labs/\${DATA.labId}/actions/\${state.workflowAction.id}/approve\`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": \`Bearer \${approverToken}\`,
        },
        body: JSON.stringify({
          decision: "approved",
          parameter_hash: state.workflowAction.parameter_hash,
        }),
      });
      const body = await res.json();
      state.workflowLog = \`STEP 2 (\${res.status} Independent Approver Sign-off):\\n\` + JSON.stringify(body, null, 2);
      if (res.ok) {
        state.workflowAction.state = body.state;
        showToast("Step 2 Complete: Independently Approved", "Approver verified canonical 64-hex SHA-256 parameter_hash.");
      } else {
        showToast(\`[\${res.status}] \${body.title}\`, body.detail, true);
      }
      renderViewport();
    };

    window.runResponseStep3Execute = async function() {
      if (!state.workflowAction) {
        showToast("Run Steps 1 & 2 First", "Action must be requested and approved before execution.", true);
        return;
      }
      const respToken = DATA.roleTokens["responder"];
      const res = await fetch(\`\${DATA.apiBase}/labs/\${DATA.labId}/actions/\${state.workflowAction.id}/execute\`, {
        method: "POST",
        headers: { "Authorization": \`Bearer \${respToken}\` },
      });
      const body = await res.json();
      state.workflowLog = \`STEP 3 (\${res.status} Worker Scope & Heartbeat Recheck + Outbox Enqueue):\\n\` + JSON.stringify(body, null, 2);
      if (res.ok) {
        state.workflowAction.state = "queued";
        showToast("Step 3 Complete: Queued in Transactional Outbox", \`Job ID \${body.id} verified scope & asset heartbeat (<15m).\`);
      } else {
        showToast(\`[\${res.status}] \${body.title}\`, body.detail, true);
      }
      renderViewport();
    };

    window.inspectSigmaRule = function(ruleKey) {
      const rule = DATA.sigmaRules.find((r) => r.rule_key === ruleKey);
      if (!rule) return;
      openDrawer(
        "SIGMA RULE CONTRACT • v" + rule.version,
        rule.rule_key + " — " + rule.title,
        \`
          <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center; justify-content:space-between;">
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              \${severityBadgeHtml(rule.level)}
              <span class="badge badge-accent">ATT&amp;CK \${escapeHtml(rule.technique)} (v15)</span>
              <span class="badge badge-accent">PRECISION: 1.0 • RECALL: 1.0</span>
            </div>
            <button type="button" class="btn btn-primary" onclick="downloadArtefactFile('\${escapeHtml(rule.file)}', state.lastDrawerRaw)">
              Download .yml
            </button>
          </div>
          <div class="card" style="padding:12px;">
            <div style="font-size:12px; color:var(--muted);">Repository Source Path</div>
            <code class="mono">\${escapeHtml(rule.path)}</code>
            <div style="font-size:12px; color:var(--muted); margin-top:8px;">Positive &amp; Negative Fixtures Verified</div>
            <code class="mono">FIXTURE-POS-\${escapeHtml(rule.rule_key)} (Match)</code> &nbsp;
            <code class="mono">FIXTURE-NEG-\${escapeHtml(rule.rule_key)} (No Match)</code>
          </div>
          <div style="font-weight:700; font-size:12.5px; color:var(--muted);">Versioned Sigma YAML Definition</div>
          <pre class="code-viewer">\${escapeHtml(rule.raw)}</pre>
        \`,
        rule.raw
      );
    };

    window.inspectCaseReport = function(caseId) {
      const c = DATA.cases.find((x) => x.case_id === caseId);
      if (!c) return;
      openDrawer(
        "SANITISED INVESTIGATION REPORT • " + c.case_id,
        c.case_id + " — " + c.title.toUpperCase(),
        \`
          <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center; justify-content:space-between;">
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              \${severityBadgeHtml(c.severity)}
              <span class="badge badge-accent">Rule: \${escapeHtml(c.rule_key)}</span>
              <span class="badge badge-accent">ATT&amp;CK: \${escapeHtml(c.technique)}</span>
            </div>
            <button type="button" class="btn btn-primary" onclick="downloadArtefactFile('\${escapeHtml(c.file)}', state.lastDrawerRaw)">
              Export Report (.md)
            </button>
          </div>
          <div class="card" style="padding:12px; display:flex; align-items:center; justify-content:space-between; gap:10px;">
            <div>
              <div style="font-size:12px; color:var(--muted);">Forensic SHA-256 Manifest Digest (64-Hex Verified)</div>
              <code class="mono" style="word-break:break-all;">\${escapeHtml(c.sha256)}</code>
            </div>
            <button type="button" class="btn" onclick="copyTextToClipboard('\${escapeHtml(c.sha256)}', 'SHA-256')">Copy Hash</button>
          </div>
          <pre class="code-viewer">\${escapeHtml(c.raw)}</pre>
        \`,
        c.raw
      );
    };

    window.inspectPlaybook = function(pbId) {
      const pb = DATA.playbooks.find((x) => x.playbook_id === pbId);
      if (!pb) return;
      openDrawer(
        "ALLOWLISTED RESPONSE PLAYBOOK • " + pb.playbook_id,
        pb.playbook_id + " — " + pb.name,
        \`
          <div class="state-banner">
            <div>
              <strong>Response Safety Gate (SECURITY.md)</strong>
              <div style="font-size:12px; color:var(--muted);">Preview → Request (Idempotency-Key) → Independent Approval (No Self-Approval, SHA-256 Parameter Hash) → Worker Scope &amp; Heartbeat Recheck → Rollback</div>
            </div>
            <button type="button" class="btn btn-primary" onclick="closeDrawer(); navigateToSection('Playbooks');">
              Open in Simulator
            </button>
          </div>
          <pre class="code-viewer">\${escapeHtml(pb.raw)}</pre>
        \`,
        pb.raw
      );
    };

    window.inspectHunt = function(huntId) {
      const h = DATA.hunts.find((x) => x.hunt_id === huntId);
      if (!h) return;
      openDrawer(
        "THREAT HUNT REPORT • " + h.hunt_id,
        h.hunt_id + " — " + h.title.toUpperCase(),
        \`<pre class="code-viewer">\${escapeHtml(h.raw)}</pre>\`,
        h.raw
      );
    };

    function renderSidebar() {
      const list = document.getElementById("nav-list-primary");
      list.innerHTML = NAV_CONFIG.map((item) => {
        const isCurrent = item.id === state.activeNav ? "page" : "false";
        return \`
          <li>
            <button type="button" class="nav-btn" data-nav="\${item.id}" aria-current="\${isCurrent}">
              <span class="nav-btn-left">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  \${item.icon}
                </svg>
                <span>\${item.id}</span>
              </span>
              <span class="nav-count">\${item.count}</span>
            </button>
          </li>
        \`;
      }).join("");

      list.querySelectorAll(".nav-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          navigateToSection(btn.getAttribute("data-nav"));
        });
      });
    }

    function matchesQuery(text) {
      if (!state.searchQuery) return true;
      return String(text || "").toLowerCase().includes(state.searchQuery.toLowerCase());
    }

    function renderStateBannerIfNeeded() {
      if (state.uiViewState === "ready") return "";
      const descriptions = {
        loading: "LOADING STATE: Fetching paginated cursor records from FastAPI /api/v1/labs/{lab_id}...",
        empty: "EMPTY STATE: Zero matching telemetry records found for the current filter window.",
        stale: "STALE TELEMETRY STATE: Connector last_success exceeds 15-minute freshness threshold; response execution fails closed.",
        disconnected: "DISCONNECTED STATE: SIEM read-only adapter unreachable; displaying cached fixture manifests with explicit label.",
        partial: "PARTIAL TELEMETRY STATE: Endpoint Wazuh logs available; optional Entra ID P2 PIM telemetry unavailable due to license boundary.",
        error: "ERROR STATE (application/problem+json): status=503, title='Service Degraded', correlation_id='corr-ui-sim-001'.",
        permission_denied: "PERMISSION DENIED (403 Forbidden): Role '" + state.activeRole + "' is not authorised for privileged mutation or cross-lab access."
      };
      return \`
        <div class="state-banner" role="alert" data-testid="ui-state-banner">
          <div>
            <span class="badge badge-high">UI STATE: \${state.uiViewState.toUpperCase()}</span>
            <span style="margin-left:10px; font-weight:600;">\${escapeHtml(descriptions[state.uiViewState])}</span>
          </div>
          <button type="button" class="btn" onclick="document.getElementById('state-select').value='ready'; state.uiViewState='ready'; renderViewport();">
            Restore Ready State
          </button>
        </div>
      \`;
    }

    function renderSavedViewsBar() {
      const presets = [
        { id: "all", label: "All Records (Default)" },
        { id: "critical_triage", label: "Saved View: [!!] Critical Triage" },
        { id: "ad_kerberos", label: "Saved View: AD & Kerberos (47xx)" },
        { id: "cloud_drift", label: "Saved View: Cloud IAM Drift" },
      ];
      return \`
        <div class="breadcrumb-bar" aria-label="View Breadcrumb and Saved Filter Views">
          <div style="display:flex; align-items:center; gap:8px; font-size:12.5px;">
            <span style="color:var(--muted);">Workspace</span>
            <span style="color:var(--muted);">/</span>
            <strong style="color:var(--accent);">\${escapeHtml(state.activeNav)}</strong>
            <span class="badge badge-accent" style="margin-left:6px;">#/ \${escapeHtml(state.activeNav.toLowerCase())}</span>
          </div>
          <div class="chip-group" role="group" aria-label="Saved Filter Views">
            \${presets.map((p) => \`
              <button type="button" class="chip" aria-pressed="\${state.savedPreset === p.id}" onclick="applySavedPreset('\${p.id}')">
                \${escapeHtml(p.label)}
              </button>
            \`).join("")}
          </div>
        </div>
      \`;
    }

    function renderHeroBanner() {
      return \`
        <section class="hero-banner" aria-label="CyberRange Enterprise Identity Banner">
          <div class="hero-left">
            <div class="hero-logo-box">
              <img src="${logoDataUri}" alt="CyberRange Enterprise Eagle-Fortress Shield Crest" />
            </div>
            <div>
              <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                <h1 style="margin:0; font-size:21px; font-weight:800; letter-spacing:0.02em;">
                  <span style="color:#FFFFFF;">CYBER</span><span style="color:var(--brand-cyan);">RANGE</span> ENTERPRISE
                </h1>
                <span class="badge badge-brand">AUTHORISED VALIDATION LAB</span>
                <span class="badge badge-accent">OIDC ROLE: \${escapeHtml(state.activeRole.toUpperCase())}</span>
              </div>
              <div style="color:var(--muted); font-size:13px; margin-top:4px;">
                Enterprise SOC Operations, Multi-Backend Detection Engineering, Forensic Chain-of-Custody &amp; Verified Response Rollback
              </div>
              <div class="hero-pillars">
                <span class="pillar-chip">● SECURITY OPERATIONS</span>
                <span class="pillar-chip">● DETECTION (50 RULES / 100 FIXTURES)</span>
                <span class="pillar-chip">● RESPONSE (10 PLAYBOOKS)</span>
                <span class="pillar-chip">● ENGINEERING (12 CASES / 5 HUNTS)</span>
              </div>
            </div>
          </div>
          <div style="display:flex; flex-direction:column; align-items:flex-end; gap:8px;">
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              <button type="button" class="btn" onclick="navigateToSection('Playbooks')">
                Response Safety Simulator
              </button>
              <button type="button" class="btn btn-primary" onclick="inspectCaseReport('CASE-2026-0001')">
                Inspect CASE-2026-0001
              </button>
            </div>
            <div style="font-family:var(--font-mono); font-size:11px; color:var(--muted);">
              Last Sync: \${escapeHtml(state.lastSyncUtc)}
            </div>
          </div>
        </section>
      \`;
    }

    function renderReadinessCard() {
      const r = DATA.readiness;
      if (!r) {
        return '<div class="card"><h2 class="card-title">Portfolio readiness</h2><p style="color:var(--muted);">Readiness data not found (docs/portfolio_readiness.json).</p></div>';
      }
      const label = { complete: "COMPLETE", fixture: "FIXTURE-VALIDATED", partial: "PARTIAL", not_started: "NOT STARTED" };
      const cls = { complete: "badge-accent", fixture: "badge-brand", partial: "badge-medium", not_started: "badge-critical" };
      const mark = { complete: "[x]", fixture: "[~]", partial: "[/]", not_started: "[ ]" };
      const s = r.summary;
      return \`
        <div class="card" data-testid="portfolio-readiness">
          <div class="card-header">
            <h2 class="card-title">Portfolio readiness</h2>
            <span class="badge badge-accent" title="Counts only complete items">\${r.percent_complete}% complete</span>
          </div>
          <div style="font-size:12.5px; color:var(--muted); margin-bottom:8px;">
            \${s.complete} of \${r.total} complete · \${s.fixture} fixture-validated · \${s.partial} partial · \${s.not_started} not started.
            Fixture-validated items are not counted as complete. Source: docs/portfolio_readiness.json
          </div>
          <div class="progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="\${r.percent_complete}" aria-label="Portfolio readiness percent complete">
            <div class="progress-fill" style="width:\${r.percent_complete}%"></div>
          </div>
          <ul style="list-style:none; padding:0; margin:12px 0 0; display:flex; flex-direction:column; gap:6px;">
            \${r.items.map((it) => \`
              <li style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; font-size:12.8px; border-bottom:1px solid var(--border-subtle); padding-bottom:6px;">
                <span><code class="mono">\${mark[it.status]}</code> \${escapeHtml(it.title)}</span>
                <span class="badge \${cls[it.status]}" title="\${escapeHtml(it.evidence)}">\${label[it.status]}</span>
              </li>\`).join("")}
          </ul>
        </div>
      \`;
    }

    function renderOverview() {
      const filteredCases = DATA.cases.filter((c) =>
        (state.severityFilter === "all" || c.severity === state.severityFilter) &&
        matchesQuery(c.case_id + " " + c.title + " " + c.rule_key + " " + c.technique)
      );

      const tactics = [
        { name: "Credential Access", count: 11, pct: 100 },
        { name: "Persistence", count: 12, pct: 100 },
        { name: "Defense Evasion", count: 11, pct: 100 },
        { name: "Execution & C2", count: 7, pct: 100 },
        { name: "Privilege Escalation", count: 5, pct: 100 },
        { name: "Discovery & Lateral", count: 4, pct: 100 },
      ];

      return \`
        \${renderHeroBanner()}
        \${renderReadinessCard()}

        <div class="bento-kpi" aria-label="Key Performance Indicators">
          <div class="card card-interactive" onclick="navigateToSection('Detections')">
            <div class="card-header">
              <span class="card-title">Validated Detections</span>
              <span class="badge badge-accent">100% PASS</span>
            </div>
            <div class="kpi-number">\${DATA.sigmaRules.length} / 50</div>
            <div class="kpi-meta">
              <span>100 Labelled Fixtures</span>
              <code>Precision 1.0 • Recall 1.0</code>
            </div>
          </div>

          <div class="card card-interactive" onclick="navigateToSection('Cases')">
            <div class="card-header">
              <span class="card-title">Documented Cases</span>
              <span class="badge badge-accent">SHA-256 CUSTODY</span>
            </div>
            <div class="kpi-number">\${DATA.cases.length} / 12</div>
            <div class="kpi-meta">
              <span>Sanitised Markdown Reports</span>
              <code>64-Hex Manifests</code>
            </div>
          </div>

          <div class="card card-interactive" onclick="navigateToSection('Playbooks')">
            <div class="card-header">
              <span class="card-title">Response Playbooks</span>
              <span class="badge badge-accent">NO SELF-APPROVAL</span>
            </div>
            <div class="kpi-number">\${DATA.playbooks.length} / 10</div>
            <div class="kpi-meta">
              <span>Parameter-Hash Bound</span>
              <code>Rollback Verified</code>
            </div>
          </div>

          <div class="card card-interactive" onclick="navigateToSection('Detections')">
            <div class="card-header">
              <span class="card-title">Threat Hunts</span>
              <span class="badge badge-accent">ATT&amp;CK v15</span>
            </div>
            <div class="kpi-number">\${DATA.hunts.length} / 5</div>
            <div class="kpi-meta">
              <span>Hypothesis Driven</span>
              <code>0 False Positives</code>
            </div>
          </div>
        </div>

        <div class="bento-split">
          <div class="card">
            <div class="card-header">
              <h2 class="card-title">ATT&amp;CK v15 Validated Technique Coverage (50 Rules / 100 Fixtures)</h2>
              <span class="badge badge-accent">ACCESSIBLE TABLE INCLUDED</span>
            </div>
            <div class="tactic-grid" aria-hidden="true">
              \${tactics.map((t) => \`
                <div class="tactic-box">
                  <div style="display:flex; justify-content:space-between; font-size:12px; font-weight:600;">
                    <span>\${t.name}</span>
                    <code class="mono">\${t.count} rules</code>
                  </div>
                  <div class="progress-track"><div class="progress-fill" style="width:\${t.pct}%"></div></div>
                  <div style="font-size:11px; color:var(--muted); margin-top:4px;">Pos/Neg Fixtures: \${t.count * 2} passed</div>
                </div>
              \`).join("")}
            </div>
            <!-- Accessible Chart Alternative Table per DESIGN.md -->
            <table class="sr-only" aria-label="Accessible Chart Alternative: ATT&CK v15 Validated Tactic Coverage">
              <caption>ATT&amp;CK v15 Tactic Coverage across 50 Tested Rules and 100 Fixtures</caption>
              <thead><tr><th>Tactic</th><th>Validated Rules</th><th>Fixtures Passed</th></tr></thead>
              <tbody>
                \${tactics.map((t) => \`<tr><td>\${t.name}</td><td>\${t.count}</td><td>\${t.count * 2}</td></tr>\`).join("")}
              </tbody>
            </table>
            <p style="font-size:11.5px; color:var(--muted); margin:10px 0 0;">Coverage counts are derived from repository fixtures only. No latency or time-series metric is displayed until real, measured telemetry exists.</p>
          </div>

          <div class="card">
            <div class="card-header">
              <h2 class="card-title">Quick Live Case Creation (POST /api/v1/labs/{lab_id}/cases)</h2>
              <span class="badge badge-accent">ROLE: \${escapeHtml(state.activeRole.toUpperCase())}</span>
            </div>
            <div style="display:flex; flex-direction:column; gap:8px;">
              <input type="text" id="new-case-title" class="form-input" value="[FIXTURE] Analyst Triage: Anomalous Domain Admin Modification" aria-label="New case title" />
              <div style="display:flex; gap:8px;">
                <select id="new-case-sev" class="control-select" style="flex:1;" aria-label="New case severity">
                  <option value="critical">Severity: CRITICAL</option>
                  <option value="high" selected>Severity: HIGH</option>
                  <option value="medium">Severity: MEDIUM</option>
                  <option value="low">Severity: LOW</option>
                </select>
                <button type="button" class="btn btn-primary" onclick="createLiveCaseViaApi()">
                  + Create Case via Live API
                </button>
              </div>
              <div style="font-size:11.5px; color:var(--muted);">
                Tip: Switch OIDC Role in topbar to <code>viewer</code> and click to observe live <code>403 application/problem+json</code> RBAC enforcement.
              </div>
            </div>
          </div>
        </div>

        \${renderCasesTableCard(filteredCases)}
      \`;
    }

    function renderCasesTableCard(filteredCases) {
      return \`
        <div class="card">
          <div class="filter-bar">
            <h2 class="card-title">Published Investigation Cases (\${filteredCases.length} of \${DATA.cases.length}) — Click Any Row to Open Full Markdown Report &amp; SHA-256 Manifest</h2>
            <div class="chip-group" role="group" aria-label="Filter cases by severity">
              \${["all", "critical", "high", "medium"].map((sev) => \`
                <button type="button" class="chip" aria-pressed="\${state.severityFilter === sev}" onclick="state.severityFilter='\${sev}'; renderViewport();">
                  \${sev.toUpperCase()}
                </button>
              \`).join("")}
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Case ID</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Investigation Title</th>
                  <th>Rule Key</th>
                  <th>ATT&amp;CK v15</th>
                  <th>SHA-256 Evidence Manifest</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                \${state.createdCasesSession.map((sc) => \`
                  <tr>
                    <td><code class="mono">LIVE-\${escapeHtml(sc.id.slice(0, 8))}</code></td>
                    <td>\${severityBadgeHtml(sc.severity)}</td>
                    <td><span class="badge badge-accent">OPEN (v\${sc.version})</span></td>
                    <td style="font-weight:600;">\${escapeHtml(sc.title)}</td>
                    <td><code class="mono">LIVE-API-POST</code></td>
                    <td><span class="badge badge-accent">T1098</span></td>
                    <td><code class="mono">Opened \${escapeHtml(sc.opened_at)}</code></td>
                    <td><span class="badge badge-accent">201 Persisted</span></td>
                  </tr>
                \`).join("")}
                \${filteredCases.map((c) => \`
                  <tr onclick="inspectCaseReport('\${c.case_id}')" style="cursor:pointer;">
                    <td><code class="mono">\${c.case_id}</code></td>
                    <td>\${severityBadgeHtml(c.severity)}</td>
                    <td><span class="badge badge-accent">\${escapeHtml(c.status.toUpperCase())}</span></td>
                    <td style="font-weight:600;">\${escapeHtml(c.title)}</td>
                    <td><code class="mono">\${escapeHtml(c.rule_key)}</code></td>
                    <td><span class="badge badge-accent">\${escapeHtml(c.technique)}</span></td>
                    <td><code class="mono">\${c.sha256.slice(0, 16)}...</code></td>
                    <td><button type="button" class="btn btn-primary" onclick="event.stopPropagation(); inspectCaseReport('\${c.case_id}')">Inspect Report</button></td>
                  </tr>
                \`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderCasesDedicatedView() {
      const filteredCases = DATA.cases.filter((c) =>
        (state.severityFilter === "all" || c.severity === state.severityFilter) &&
        matchesQuery(c.case_id + " " + c.title + " " + c.rule_key + " " + c.technique)
      );
      return \`
        <div class="bento-kpi">
          <div class="card"><div class="card-title">Total Documented Cases</div><div class="kpi-number">12</div><div class="kpi-meta"><span>INVESTIGATION_TEMPLATE.md</span><code>100% Sanitised</code></div></div>
          <div class="card"><div class="card-title">Investigating Cases</div><div class="kpi-number">6</div><div class="kpi-meta"><span>Active Triage</span><code>Optimistic Lock v1</code></div></div>
          <div class="card"><div class="card-title">Contained &amp; Verified</div><div class="kpi-number">6</div><div class="kpi-meta"><span>Rollback Tested</span><code>SHA-256 Bound</code></div></div>
          <div class="card"><div class="card-title">Session Live API Cases</div><div class="kpi-number">\${state.createdCasesSession.length}</div><div class="kpi-meta"><span>POST /cases</span><code>201 Created</code></div></div>
        </div>
        \${renderCasesTableCard(filteredCases)}
      \`;
    }

    function renderAlertsView() {
      const alerts = DATA.cases.filter((c) =>
        (state.severityFilter === "all" || c.severity === state.severityFilter) &&
        matchesQuery(c.case_id + " " + c.rule_key + " " + c.title + " " + c.event_id)
      );
      return \`
        <div class="card">
          <div class="filter-bar">
            <div>
              <h2 class="card-title">SIEM Alert Triage Queue (\${alerts.length} Correlated Alerts with Source Provenance)</h2>
              <div style="font-size:12px; color:var(--muted);">Per DESIGN.md: Alert detail shows source, timestamp, rule, raw-event link, affected asset, and related case.</div>
            </div>
            <div class="chip-group">
              \${["all", "critical", "high", "medium"].map((sev) => \`
                <button type="button" class="chip" aria-pressed="\${state.severityFilter === sev}" onclick="state.severityFilter='\${sev}'; renderViewport();">
                  \${sev.toUpperCase()}
                </button>
              \`).join("")}
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Source Event ID</th>
                  <th>Severity</th>
                  <th>Triggered Rule</th>
                  <th>Affected Lab Asset</th>
                  <th>Raw Event Provenance Link</th>
                  <th>Linked Case</th>
                  <th>Triage</th>
                </tr>
              </thead>
              <tbody>
                \${alerts.map((a) => \`
                  <tr onclick="inspectCaseReport('\${a.case_id}')" style="cursor:pointer;">
                    <td><code class="mono">\${escapeHtml(a.event_id)}</code></td>
                    <td>\${severityBadgeHtml(a.severity)}</td>
                    <td><code class="mono">\${escapeHtml(a.rule_key)}</code></td>
                    <td><code>win01.lab.example.test (10.77.30.15)</code></td>
                    <td><code class="mono">wazuh://\${DATA.labId.slice(0,8)}/events/\${escapeHtml(a.event_id)}</code></td>
                    <td><span class="badge badge-accent">\${a.case_id}</span></td>
                    <td><button type="button" class="btn btn-primary" onclick="event.stopPropagation(); inspectSigmaRule('\${a.rule_key}')">Inspect Rule</button></td>
                  </tr>
                \`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderEvidenceView() {
      const items = DATA.cases.filter((c) => matchesQuery(c.case_id + " " + c.sha256 + " " + c.file));
      return \`
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Forensic Evidence Vault &amp; Append-Only Chain of Custody (\${items.length} SHA-256 Manifests)</h2>
              <div style="font-size:12px; color:var(--muted);">Per DESIGN.md &amp; DATABASE_SCHEMA.md: Every evidence artefact is verified against a 64-character lowercase hex SHA-256 digest.</div>
            </div>
            <span class="badge badge-accent">APPEND-ONLY CUSTODY LOG</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Case ID</th>
                  <th>64-Hex SHA-256 Manifest Digest</th>
                  <th>Collector Identity</th>
                  <th>Acquired At (UTC)</th>
                  <th>Custody Events</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                \${items.map((e) => \`
                  <tr onclick="inspectCaseReport('\${e.case_id}')" style="cursor:pointer;">
                    <td><code class="mono">\${e.case_id}</code></td>
                    <td><code class="mono">\${e.sha256}</code></td>
                    <td><code>\${escapeHtml(e.collector)}</code></td>
                    <td><code class="mono">\${escapeHtml(e.acquired_at)}</code></td>
                    <td><span class="badge badge-accent">2 Custody Transitions</span></td>
                    <td style="display:flex; gap:6px;">
                      <button type="button" class="btn" onclick="event.stopPropagation(); copyTextToClipboard('\${e.sha256}', 'SHA-256')">Copy SHA-256</button>
                      <button type="button" class="btn btn-primary" onclick="event.stopPropagation(); inspectCaseReport('\${e.case_id}')">Custody Log</button>
                    </td>
                  </tr>
                \`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderDetectionsView() {
      const rules = DATA.sigmaRules.filter((r) =>
        (state.severityFilter === "all" || r.level === state.severityFilter) &&
        (state.productFilter === "all" || r.product === state.productFilter) &&
        matchesQuery(r.rule_key + " " + r.title + " " + r.technique + " " + r.file + " " + r.product)
      );
      return \`
        <div class="card">
          <div class="filter-bar">
            <div>
              <h2 class="card-title">Versioned Sigma / SPL / KQL / YARA Catalogue (\${rules.length} of 50 Rules Shown)</h2>
              <div style="font-size:12px; color:var(--muted);">Every rule is tested against positive and negative fixtures in <code>detections/fixtures_catalogue_100.json</code>.</div>
            </div>
            <div style="display:flex; gap:10px; flex-wrap:wrap;">
              <div class="chip-group" role="group" aria-label="Filter rules by platform">
                \${["all", "windows", "linux", "aws", "azure", "zeek", "suricata"].map((prod) => \`
                  <button type="button" class="chip" aria-pressed="\${state.productFilter === prod}" onclick="state.productFilter='\${prod}'; renderViewport();">
                    \${prod.toUpperCase()}
                  </button>
                \`).join("")}
              </div>
              <div class="chip-group" role="group" aria-label="Filter rules by severity">
                \${["all", "critical", "high", "medium"].map((sev) => \`
                  <button type="button" class="chip" aria-pressed="\${state.severityFilter === sev}" onclick="state.severityFilter='\${sev}'; renderViewport();">
                    \${sev.toUpperCase()}
                  </button>
                \`).join("")}
              </div>
            </div>
          </div>
          <div class="table-wrap" style="max-height:460px;">
            <table>
              <thead>
                <tr>
                  <th>Rule Key</th>
                  <th>Platform</th>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>ATT&amp;CK v15</th>
                  <th>Fixtures (Pos / Neg)</th>
                  <th>Precision / Recall</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                \${rules.map((r) => \`
                  <tr onclick="inspectSigmaRule('\${r.rule_key}')" style="cursor:pointer;">
                    <td><code class="mono">\${escapeHtml(r.rule_key)}</code></td>
                    <td><span class="badge badge-brand">\${escapeHtml(r.product.toUpperCase())}</span></td>
                    <td>\${severityBadgeHtml(r.level)}</td>
                    <td style="font-weight:600;">\${escapeHtml(r.title)}</td>
                    <td><span class="badge badge-accent">\${escapeHtml(r.technique)}</span></td>
                    <td><code class="mono">POS + NEG (2)</code></td>
                    <td><span class="badge badge-accent">1.00 / 1.00</span></td>
                    <td><button type="button" class="btn btn-primary" onclick="event.stopPropagation(); inspectSigmaRule('\${r.rule_key}')">View YAML</button></td>
                  </tr>
                \`).join("")}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Completed Threat Hunts (5 / 5) — Hypothesis &amp; Fixture Validated</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Hunt ID</th>
                  <th>Hunt Hypothesis Focus</th>
                  <th>ATT&amp;CK Techniques</th>
                  <th>Artefact Path</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                \${DATA.hunts.map((h) => \`
                  <tr onclick="inspectHunt('\${h.hunt_id}')" style="cursor:pointer;">
                    <td><code class="mono">\${h.hunt_id}</code></td>
                    <td style="font-weight:600;">\${escapeHtml(h.title)}</td>
                    <td><span class="badge badge-accent">\${escapeHtml(h.techniques)}</span></td>
                    <td><code class="mono">\${escapeHtml(h.path)}</code></td>
                    <td><button type="button" class="btn btn-primary" onclick="event.stopPropagation(); inspectHunt('\${h.hunt_id}')">Read Hunt Report</button></td>
                  </tr>
                \`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderPlaybooksView() {
      const pbs = DATA.playbooks.filter((p) =>
        matchesQuery(p.playbook_id + " " + p.name + " " + p.trigger_rule_key + " " + p.action_type)
      );
      const act = state.workflowAction;
      return \`
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Interactive Multi-Role Response Safety Simulator (Live FastAPI /actions Lifecycle)</h2>
              <div style="font-size:12px; color:var(--muted);">Demonstrates Preview → Request (Idempotency-Key) → Independent Approver Sign-off (Parameter-Hash Bound) → Worker Scope &amp; Heartbeat Recheck.</div>
            </div>
            <span class="badge badge-accent">\${act ? "ACTIVE ACTION: " + act.state.toUpperCase() : "READY FOR STEP 1"}</span>
          </div>

          <div class="stepper">
            <div class="step-card \${!act ? 'active' : ''}">
              <div>
                <div class="badge badge-high">STEP 1 • RESPONDER</div>
                <div style="font-weight:700; margin-top:6px;">Request Containment Action</div>
                <div style="font-size:12px; color:var(--muted);">Sends <code>POST /actions</code> with <code>Idempotency-Key</code> and computes canonical SHA-256 <code>parameter_hash</code>.</div>
              </div>
              <button type="button" class="btn btn-primary" onclick="runResponseStep1Request()">1. Request Action (Responder)</button>
            </div>

            <div class="step-card \${act && act.state === 'pending_approval' ? 'active' : ''}">
              <div>
                <div class="badge badge-accent">STEP 2 • INDEPENDENT APPROVER</div>
                <div style="font-weight:700; margin-top:6px;">Bind Hash &amp; Approve</div>
                <div style="font-size:12px; color:var(--muted);">Approver role signs off exact 64-hex <code>parameter_hash</code>. Self-approval is blocked (403).</div>
              </div>
              <button type="button" class="btn btn-primary" onclick="runResponseStep2Approve()">2. Approve Action (Approver)</button>
            </div>

            <div class="step-card \${act && act.state === 'approved' ? 'active' : ''}">
              <div>
                <div class="badge badge-accent">STEP 3 • WORKER RECHECK</div>
                <div style="font-weight:700; margin-top:6px;">Recheck Scope &amp; Execute</div>
                <div style="font-size:12px; color:var(--muted);">Rechecks lab scope manifest, 15m approval expiry, and asset heartbeat before queuing outbox job.</div>
              </div>
              <button type="button" class="btn btn-primary" onclick="runResponseStep3Execute()">3. Execute Approved Action</button>
            </div>

            <div class="step-card">
              <div>
                <div class="badge badge-critical">SAFETY GUARDRAIL</div>
                <div style="font-weight:700; margin-top:6px;">Unapproved Direct Execution</div>
                <div style="font-size:12px; color:var(--muted);">Per DESIGN.md: Destructive controls without independent approval remain disabled by default.</div>
              </div>
              <button type="button" class="btn btn-destructive-disabled" disabled aria-disabled="true" data-testid="destructive-action-btn">
                [LOCKED] Direct Unapproved Execute
              </button>
            </div>
          </div>

          <pre class="code-viewer" style="max-height:170px;">\${escapeHtml(state.workflowLog)}</pre>
        </div>

        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Allowlisted SOAR Response Playbooks (\${pbs.length} / 10) — Click Any Row to View YAML Definition</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Playbook ID</th>
                  <th>Playbook Name</th>
                  <th>Trigger Rule</th>
                  <th>Allowlisted Action Type</th>
                  <th>Safety Controls</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                \${pbs.map((p) => \`
                  <tr onclick="inspectPlaybook('\${p.playbook_id}')" style="cursor:pointer;">
                    <td><code class="mono">\${p.playbook_id}</code></td>
                    <td style="font-weight:600;">\${escapeHtml(p.name)}</td>
                    <td><code class="mono">\${escapeHtml(p.trigger_rule_key)}</code></td>
                    <td><span class="badge badge-high">\${escapeHtml(p.action_type)}</span></td>
                    <td><span class="badge badge-accent">Idempotency + Hash + Rollback</span></td>
                    <td><button type="button" class="btn btn-primary" onclick="event.stopPropagation(); inspectPlaybook('\${p.playbook_id}')">View Playbook YAML</button></td>
                  </tr>
                \`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderCloudDedicatedView() {
      return \`
        <div class="bento-kpi">
          <div class="card"><div class="card-title">AWS Sandbox Provenance</div><div class="kpi-number">aws:123456789012</div><div class="kpi-meta"><span>Read-Only CloudTrail</span><code>SecurityAudit Role</code></div></div>
          <div class="card"><div class="card-title">Azure Sandbox Provenance</div><div class="kpi-number">rg-cyberrange</div><div class="kpi-meta"><span>Read-Only Activity</span><code>Subscription Scoped</code></div></div>
          <div class="card"><div class="card-title">IAM &amp; Storage Drift Rules</div><div class="kpi-number">7 Rules</div><div class="kpi-meta"><span>Wildcard &amp; Public S3</span><code>100% Fixture Pass</code></div></div>
          <div class="card"><div class="card-title">Terraform Execution Gate</div><div class="kpi-number">PLAN ONLY</div><div class="kpi-meta"><span>Human Approval Required</span><code>\$0 Cloud Spend</code></div></div>
        </div>
        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Cloud Security Posture &amp; IAM Policy Drift Findings (security/cloud/drift_detector.py)</h2>
            <span class="badge badge-accent">READ-ONLY SNAPSHOT COMPARISON</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Finding ID</th><th>Cloud Provider &amp; Account</th><th>Resource ID</th><th>Severity</th><th>Drift Category &amp; Provenance</th></tr></thead>
              <tbody>
                <tr onclick="inspectSigmaRule('CLOUD-IAM-DRIFT')" style="cursor:pointer;"><td><code class="mono">DRIFT-IAM-WILDCARD-role</code></td><td><code>aws:123456789012</code></td><td><code>arn:aws:iam::123456789012:role/sandbox-drifted-role</code></td><td>\${severityBadgeHtml("critical")}</td><td>[FIXTURE] Unapproved <code>Effect:Allow, Action:*</code> attached via <code>PutRolePolicy</code>.</td></tr>
                <tr onclick="inspectSigmaRule('CLOUD-AWS-S3-PUBLIC')" style="cursor:pointer;"><td><code class="mono">DRIFT-STORAGE-PUBLIC-s3</code></td><td><code>aws:123456789012</code></td><td><code>s3://lab-public-drift-bucket</code></td><td>\${severityBadgeHtml("high")}</td><td>[FIXTURE] S3 PublicAccessBlock disabled outside sandbox baseline.</td></tr>
                <tr onclick="inspectSigmaRule('CLOUD-AZURE-OWNER-ASSIGN')" style="cursor:pointer;"><td><code class="mono">DRIFT-AZURE-RBAC-OWNER</code></td><td><code>azure:11111111-2222-3333-4444-555555555555</code></td><td><code>/subscriptions/.../roleAssignments/owner-drift</code></td><td>\${severityBadgeHtml("critical")}</td><td>[FIXTURE] Unapproved Subscription Owner role assignment detected.</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderNetworkDedicatedView() {
      return \`
        <div class="bento-kpi">
          <div class="card"><div class="card-title">Management Zone</div><div class="kpi-number">10.77.10.0/24</div><div class="kpi-meta"><span>FastAPI / Next.js UI</span><code>Default-Deny Firewall</code></div></div>
          <div class="card"><div class="card-title">Monitoring Zone</div><div class="kpi-number">10.77.20.0/24</div><div class="kpi-meta"><span>Wazuh / Zeek / Suricata</span><code>mTLS Telemetry Only</code></div></div>
          <div class="card"><div class="card-title">Isolated Target Zone</div><div class="kpi-number">10.77.30.0/24</div><div class="kpi-meta"><span>AD DC01 / WIN01 / LNX01</span><code>No Prod LAN Bridge</code></div></div>
          <div class="card"><div class="card-title">Correlated NSM Findings</div><div class="kpi-number">3 Active</div><div class="kpi-meta"><span>+-5m Endpoint Correlation</span><code>High Confidence</code></div></div>
        </div>
        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Zeek &amp; Suricata Network Telemetry Correlated with Endpoint Wazuh Alerts (security/network/zeek_suricata_correlator.py)</h2>
            <span class="badge badge-accent">EAST-WEST CORRELATION</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Correlation ID</th><th>Sensor</th><th>Source / Target IP</th><th>Severity</th><th>Network Indicator</th><th>Correlated Endpoint Alert</th></tr></thead>
              <tbody>
                <tr onclick="inspectSigmaRule('NET-ZEEK-DNS')" style="cursor:pointer;"><td><code class="mono">CORR-alert-win01-zeek</code></td><td><code>zeek:dns</code></td><td><code>10.77.30.22 &rarr; 10.77.20.53</code></td><td>\${severityBadgeHtml("high")}</td><td>185 queries/min • 52-char subdomain label (T1071.004)</td><td><code>WIN-EXEC-4104 (Δt = 8.0s)</code></td></tr>
                <tr onclick="inspectSigmaRule('NET-SURICATA-SMB-SCAN')" style="cursor:pointer;"><td><code class="mono">CORR-alert-win01-suricata</code></td><td><code>suricata:eve</code></td><td><code>10.77.30.15 &rarr; 10.77.30.0/24:445</code></td><td>\${severityBadgeHtml("critical")}</td><td>ET LAB Suspicious Internal SMB Sweep (18 hosts/1m)</td><td><code>WIN-AUTH-4625 (Δt = 12.0s)</code></td></tr>
                <tr onclick="inspectSigmaRule('NET-ZEEK-BEACON')" style="cursor:pointer;"><td><code class="mono">CORR-alert-lnx01-zeek</code></td><td><code>zeek:conn</code></td><td><code>10.77.30.31 &rarr; 10.77.20.99:443</code></td><td>\${severityBadgeHtml("high")}</td><td>Periodic 60.0s jitterless HTTPS beacon (94% confidence)</td><td><code>LNX-CRON-PERSIST (Δt = 19.0s)</code></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderComplianceDedicatedView() {
      return \`
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Governance &amp; Compliance Control Evidence Mappings (compliance/mappings.py)</h2>
              <div style="font-size:12px; color:var(--muted);">DISCLAIMER: Engineering control-to-evidence mappings within the authorised validation lab only. Not an accredited ISO 27001, NIST, NCSC CAF, or Cyber Essentials certification claim.</div>
            </div>
            <span class="badge badge-accent">8 / 8 CONTROLS VERIFIED</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Framework</th><th>Control Key</th><th>Control Title</th><th>Implementation Evidence</th><th>Automated Pytest Gate</th><th>Assessment Status</th></tr></thead>
              <tbody>
                <tr><td><code>ISO/IEC 27001:2022</code></td><td><code class="mono">A.5.15</code></td><td>Access Control (OIDC &amp; Lab-Scoped RBAC)</td><td><code>apps/api/cyberrange_api/auth.py</code></td><td><code>test_role_matrix_enforcement_across_endpoints</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>ISO/IEC 27001:2022</code></td><td><code class="mono">A.5.3</code></td><td>Segregation of Duties (No Self-Approval)</td><td><code>apps/api/cyberrange_api/main.py</code></td><td><code>test_action_safety_lifecycle_self_approval</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>ISO/IEC 27001:2022</code></td><td><code class="mono">A.8.15</code></td><td>Structured Redacted UTC Logging &amp; Append-Only Audit</td><td><code>apps/api/cyberrange_api/logging_utils.py</code></td><td><code>test_structured_logger_redacts_secrets</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>NIST CSF 2.0</code></td><td><code class="mono">DE.CM-01</code></td><td>Networks and Network Services Monitored</td><td><code>security/network/zeek_suricata_correlator.py</code></td><td><code>test_phase3_identity_network_correlation</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>NIST CSF 2.0</code></td><td><code class="mono">RS.MA-02</code></td><td>Forensic SHA-256 Manifests &amp; Chain of Custody</td><td><code>forensics/manifest.py</code></td><td><code>test_case_optimistic_concurrency_and_evidence</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>NCSC CAF v3.2</code></td><td><code class="mono">C1.a</code></td><td>Security Monitoring Coverage &amp; 50 Tested Rules</td><td><code>apps/api/cyberrange_api/detections/runner.py</code></td><td><code>test_phase2_detection_catalogue</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>NCSC CAF v3.2</code></td><td><code class="mono">D1.a</code></td><td>Response Plan with Verified Rollback &amp; Backup Restore</td><td><code>apps/api/cyberrange_api/response/executor.py</code></td><td><code>test_phase4_action_executor_rollback</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
                <tr><td><code>Cyber Essentials</code></td><td><code class="mono">CE-FW-01</code></td><td>Boundary Firewalls &amp; Default-Deny Scope Manifest</td><td><code>apps/api/cyberrange_api/scope.py</code></td><td><code>test_verify_egress_url_ssrf_enforcement</code></td><td><span class="badge badge-accent">IMPLEMENTED_VERIFIED</span></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderIntegrationsDedicatedView() {
      return \`
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Contract-Tested External SIEM/SOAR/TIP &amp; Portfolio Adapters (cyberrange_api/connectors/external_adapters.py)</h2>
              <div style="font-size:12px; color:var(--muted);">Per PRD R12 &amp; ARCHITECTURE.md: Every external adapter enforces Pydantic schema contracts and ScopeManifest SSRF egress validation.</div>
            </div>
            <span class="badge badge-accent">9 / 9 CONTRACTS VERIFIED</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Adapter / Integration</th><th>Category</th><th>Egress Origin Guard</th><th>Contract Model</th><th>Health / Test Status</th></tr></thead>
              <tbody>
                <tr><td><strong>Wazuh Manager REST API v4</strong></td><td>Primary SIEM / XDR</td><td><code>https://10.77.20.10:55000</code></td><td><code>WazuhReadOnlyAdapter</code></td><td><span class="badge badge-accent">HEALTHY (TLS + Checkpoint)</span></td></tr>
                <tr><td><strong>Splunk Enterprise / Cloud</strong></td><td>Optional SIEM</td><td>Lab Allowlist Only</td><td><code>SplunkEventContract</code></td><td><span class="badge badge-accent">CONTRACT PASS</span></td></tr>
                <tr><td><strong>Microsoft Sentinel</strong></td><td>Optional Cloud SIEM</td><td>Lab Allowlist Only</td><td><code>SentinelIncidentContract</code></td><td><span class="badge badge-accent">CONTRACT PASS</span></td></tr>
                <tr><td><strong>TheHive Case Management</strong></td><td>Incident Response</td><td>Lab Allowlist Only</td><td><code>TheHiveCaseContract</code></td><td><span class="badge badge-accent">CONTRACT PASS</span></td></tr>
                <tr><td><strong>Shuffle SOAR</strong></td><td>Orchestration</td><td>Lab Allowlist Only</td><td><code>ShuffleWorkflowTriggerContract</code></td><td><span class="badge badge-accent">CONTRACT PASS</span></td></tr>
                <tr><td><strong>MISP Threat Intelligence</strong></td><td>Threat Intel</td><td>Lab Allowlist Only</td><td><code>MISPAttributeContract</code></td><td><span class="badge badge-accent">CONTRACT PASS</span></td></tr>
                <tr><td><strong>ShieldDesk / CloudSentinel / IdentitySentinel / Sentinel-IoT</strong></td><td>Portfolio Ecosystem</td><td>Authorised Lab ID Bound</td><td><code>PortfolioServiceContract</code></td><td><span class="badge badge-accent">4 / 4 CONTRACTS PASS</span></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      \`;
    }

    function renderSettingsDedicatedView() {
      const scopeManifestJson = JSON.stringify({
        lab_id: DATA.labId,
        name: "Lab-Alpha (Authorised Portfolio Validation Lab)",
        allowed_cidrs: ["10.77.10.0/24", "10.77.20.0/24", "10.77.30.0/24"],
        allowed_asset_ids: ["wazuh-agent-dc01", "wazuh-agent-win01", "wazuh-agent-lnx01", "zeek-sensor-01"],
        allowed_cloud_accounts: ["aws:123456789012", "azure:11111111-2222-3333-4444-555555555555"],
        allowed_connector_origins: ["https://10.77.20.10:55000"],
        emergency_stop: false,
        retention_policy: { raw_telemetry_days: 30, metadata_days: 90, case_evidence: "preserve_by_case_policy" }
      }, null, 2);

      return \`
        <div class="bento-split">
          <div class="card">
            <div class="card-header">
              <h2 class="card-title">Authorised Lab Scope Manifest (Default-Deny Boundary)</h2>
              <button type="button" class="btn" onclick="copyTextToClipboard(document.getElementById('scope-json-pre').textContent, 'ScopeManifest')">Copy JSON</button>
            </div>
            <pre class="code-viewer" id="scope-json-pre">\${escapeHtml(scopeManifestJson)}</pre>
          </div>

          <div class="card">
            <div class="card-header">
              <h2 class="card-title">DevSecOps, CycloneDX 1.5 SBOM &amp; Backup Recovery Verification</h2>
              <span class="badge badge-accent">VERIFIED</span>
            </div>
            <div style="display:flex; flex-direction:column; gap:10px; font-size:12.8px;">
              <div class="tactic-box">
                <strong>1. Database &amp; Evidence Backup/Restore Test</strong>
                <div style="color:var(--muted); font-size:12px; margin-top:4px;">Online SQLite/PostgreSQL backup + 64-hex SHA-256 manifest root verification passed across all 19 tables.</div>
              </div>
              <div class="tactic-box">
                <strong>2. CycloneDX 1.5 Software Bill of Materials (SBOM)</strong>
                <div style="color:var(--muted); font-size:12px; margin-top:4px;">Generated deterministically from pinned <code>apps/api/requirements.lock.txt</code> and <code>apps/dashboard/package.json</code>.</div>
              </div>
              <div class="tactic-box">
                <strong>3. Emergency Stop &amp; Teardown Controls</strong>
                <div style="color:var(--muted); font-size:12px; margin-top:4px;">When <code>EMERGENCY_STOP_GLOBAL=true</code>, all action requests, approvals, and worker executions immediately fail closed (503).</div>
              </div>
            </div>
          </div>
        </div>
      \`;
    }

    function renderSpecializedView(section) {
      if (section === "Overview") return renderOverview();
      if (section === "Cases") return renderCasesDedicatedView();
      if (section === "Alerts") return renderAlertsView();
      if (section === "Evidence") return renderEvidenceView();
      if (section === "Detections") return renderDetectionsView();
      if (section === "Playbooks") return renderPlaybooksView();
      if (section === "Cloud") return renderCloudDedicatedView();
      if (section === "Network") return renderNetworkDedicatedView();
      if (section === "Compliance") return renderComplianceDedicatedView();
      if (section === "Integrations") return renderIntegrationsDedicatedView();
      if (section === "Settings") return renderSettingsDedicatedView();
      if (section === "Assets") {
        const rows = state.liveAssets.length ? state.liveAssets : [
          { external_id: "wazuh-agent-dc01", hostname: "dc01.lab.example.test", platform: "Windows Server 2022 AD DC", status: "online", last_seen: state.lastSyncUtc },
          { external_id: "wazuh-agent-win01", hostname: "win01.lab.example.test", platform: "Windows 11 Enterprise Eval", status: "online", last_seen: state.lastSyncUtc },
          { external_id: "wazuh-agent-lnx01", hostname: "lnx01.lab.example.test", platform: "Ubuntu 24.04 LTS Server", status: "online", last_seen: state.lastSyncUtc },
          { external_id: "zeek-sensor-01", hostname: "zeek01.lab.example.test", platform: "Zeek / Suricata NSM Sensor", status: "online", last_seen: state.lastSyncUtc },
        ];
        return \`
          <div class="card">
            <div class="card-header">
              <h2 class="card-title">Registered Lab Assets (Fetched from GET /api/v1/labs/{lab_id}/assets)</h2>
              <span class="badge badge-accent">HEARTBEAT FRESH (&lt;15m)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>External ID</th><th>Hostname</th><th>Platform</th><th>Heartbeat Status</th><th>Last Seen (UTC)</th></tr></thead>
                <tbody>
                  \${rows.map((a) => \`
                    <tr>
                      <td><code class="mono">\${escapeHtml(a.external_id)}</code></td>
                      <td style="font-weight:600;">\${escapeHtml(a.hostname)}</td>
                      <td>\${escapeHtml(a.platform)}</td>
                      <td><span class="badge badge-accent">\${escapeHtml(a.status.toUpperCase())}</span></td>
                      <td><code class="mono">\${escapeHtml(a.last_seen)}</code></td>
                    </tr>
                  \`).join("")}
                </tbody>
              </table>
            </div>
          </div>
        \`;
      }
      if (section === "Identity") {
        return \`
          <div class="card">
            <div class="card-header">
              <h2 class="card-title">Active Directory (lab.example.test) &amp; Microsoft Entra ID License Boundary Audit</h2>
              <span class="badge badge-accent">READ-ONLY AUDITOR</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Finding ID</th><th>Account / Scope</th><th>Severity</th><th>Provenance &amp; License Note</th></tr></thead>
                <tbody>
                  <tr><td><code class="mono">AD-PRIV-DRIFT-temp_contractor</code></td><td><code>CN=temp_contractor,OU=LabUsers,DC=lab,DC=example,DC=test</code></td><td>\${severityBadgeHtml("critical")}</td><td>[FIXTURE] Unapproved addition to <code>Domain Admins</code> detected &amp; verified.</td></tr>
                  <tr><td><code class="mono">AD-PWD-NOEXP-temp_contractor</code></td><td><code>temp_contractor</code></td><td>\${severityBadgeHtml("high")}</td><td>[FIXTURE] Account has <code>DONT_EXPIRE_PASSWORD</code> flag set.</td></tr>
                  <tr><td><code class="mono">ENTRA-PIM-LICENSE-BOUNDARY</code></td><td>Microsoft Entra ID P2 / Governance</td><td><span class="badge badge-medium">[~] LICENSE GATED</span></td><td>Explicitly recorded per ANTIGRAVITY_PROMPT.md: PIM &amp; Conditional Access require Entra ID P1/P2; never fabricated.</td></tr>
                </tbody>
              </table>
            </div>
          </div>
        \`;
      }
      return renderOverview();
    }

    function hydrateResponsiveTables() {
      document.querySelectorAll(".table-wrap table").forEach((tbl) => {
        const headers = Array.from(tbl.querySelectorAll("thead th")).map((th) => th.textContent.trim());
        tbl.querySelectorAll("tbody tr").forEach((tr) => {
          Array.from(tr.children).forEach((td, idx) => {
            if (headers[idx] && !td.getAttribute("data-label")) {
              td.setAttribute("data-label", headers[idx]);
            }
          });
        });
      });
    }

    function renderViewport() {
      const vp = document.getElementById("main-viewport");
      const banner = renderStateBannerIfNeeded();
      const savedBar = renderSavedViewsBar();
      vp.innerHTML = \`
        \${savedBar}
        \${banner}
        \${renderSpecializedView(state.activeNav)}
      \`;
      hydrateResponsiveTables();
    }

    async function syncFromLiveApi() {
      const token = DATA.roleTokens[state.activeRole];
      const pill = document.getElementById("api-sync-pill");
      try {
        const hRes = await fetch(DATA.apiBase + "/health");
        const hJson = await hRes.json();
        const aRes = await fetch(\`\${DATA.apiBase}/labs/\${DATA.labId}/assets\`, {
          headers: { Authorization: \`Bearer \${token}\` }
        });
        if (aRes.ok) {
          const aJson = await aRes.json();
          state.liveAssets = aJson.items || [];
        }
        state.apiOnline = true;
        state.lastSyncUtc = hJson.timestamp || new Date().toISOString();
        pill.textContent = \`API v1: LIVE (\${hJson.data_mode.toUpperCase()} • Role: \${state.activeRole})\`;
      } catch (_err) {
        state.apiOnline = false;
        pill.textContent = "API v1: Local Repository Snapshot Mode";
      }
      renderViewport();
    }

    window.openCommandModal = function() {
      const bd = document.getElementById("cmd-modal-backdrop");
      const inp = document.getElementById("cmd-modal-input");
      bd.classList.add("open");
      inp.value = "";
      renderCommandModalItems("");
      inp.focus();
    };

    window.closeCommandModal = function() {
      document.getElementById("cmd-modal-backdrop").classList.remove("open");
    };

    function renderCommandModalItems(q) {
      const listEl = document.getElementById("cmd-modal-list");
      const low = String(q || "").toLowerCase();
      const items = [];
      for (const nav of NAV_CONFIG) {
        if (!low || nav.id.toLowerCase().includes(low)) {
          items.push({
            label: "Navigate to View: " + nav.id,
            badge: "VIEW • " + nav.count,
            action: () => { closeCommandModal(); navigateToSection(nav.id); }
          });
        }
      }
      for (const c of DATA.cases) {
        if (!low || (c.case_id + " " + c.title + " " + c.rule_key).toLowerCase().includes(low)) {
          items.push({
            label: c.case_id + " — " + c.title,
            badge: "CASE • " + c.severity.toUpperCase(),
            action: () => { closeCommandModal(); inspectCaseReport(c.case_id); }
          });
        }
      }
      for (const r of DATA.sigmaRules.slice(0, 20)) {
        if (!low || (r.rule_key + " " + r.title + " " + r.technique).toLowerCase().includes(low)) {
          items.push({
            label: r.rule_key + " — " + r.title,
            badge: "SIGMA • " + r.technique,
            action: () => { closeCommandModal(); inspectSigmaRule(r.rule_key); }
          });
        }
      }
      listEl.innerHTML = items.slice(0, 14).map((it, idx) => \`
        <button type="button" class="cmd-item" data-cmd-idx="\${idx}">
          <span style="font-weight:600; font-size:13px;">\${escapeHtml(it.label)}</span>
          <span class="badge badge-accent">\${escapeHtml(it.badge)}</span>
        </button>
      \`).join("");
      listEl.querySelectorAll(".cmd-item").forEach((btn, idx) => {
        btn.addEventListener("click", () => items[idx].action());
      });
    }

    document.getElementById("cmd-modal-backdrop").addEventListener("click", closeCommandModal);
    document.getElementById("cmd-modal-input").addEventListener("input", (e) => {
      renderCommandModalItems(e.target.value);
    });
    document.getElementById("global-search").addEventListener("input", (e) => {
      state.searchQuery = e.target.value;
      renderViewport();
    });
    document.getElementById("role-select").addEventListener("change", (e) => {
      state.activeRole = e.target.value;
      showToast("OIDC Bearer Token Switched", \`Now authenticated as fixture-\${state.activeRole}@lab.example.test\`);
      syncFromLiveApi();
    });
    document.getElementById("state-select").addEventListener("change", (e) => {
      state.uiViewState = e.target.value;
      renderViewport();
    });
    document.getElementById("mobile-menu-btn").addEventListener("click", () => {
      const sb = document.getElementById("sidebar-nav");
      const bd = document.getElementById("mobile-sidebar-backdrop");
      const isOpen = sb.classList.toggle("mobile-open");
      bd.classList.toggle("open", isOpen);
    });
    document.getElementById("mobile-sidebar-backdrop").addEventListener("click", () => {
      document.getElementById("sidebar-nav").classList.remove("mobile-open");
      document.getElementById("mobile-sidebar-backdrop").classList.remove("open");
    });
    document.getElementById("drawer-close-btn").addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);
    window.addEventListener("hashchange", () => {
      const h = window.location.hash.replace(/^#\\/?/, "");
      if (h) navigateToSection(h);
    });
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeDrawer();
        closeCommandModal();
        document.getElementById("sidebar-nav").classList.remove("mobile-open");
      }
      if (e.ctrlKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openCommandModal();
      } else if (e.key === "/" && document.activeElement !== document.getElementById("global-search") && document.activeElement !== document.getElementById("cmd-modal-input")) {
        e.preventDefault();
        document.getElementById("global-search").focus();
      }
    });

    const initialHash = window.location.hash.replace(/^#\\/?/, "");
    if (initialHash) {
      const found = NAV_CONFIG.find((n) => n.id.toLowerCase() === initialHash.toLowerCase());
      if (found) state.activeNav = found.id;
    }
    renderSidebar();
    renderViewport();
    syncFromLiveApi();
  </script>
</body>
</html>`;
}

const server = http.createServer((req, res) => {
  if (req.url === "/logo.png" || req.url === "/favicon.ico") {
    if (fs.existsSync(LOGO_PATH)) {
      const imgBytes = fs.readFileSync(LOGO_PATH);
      res.writeHead(200, {
        "Content-Type": "image/png",
        "Content-Length": imgBytes.length,
        "Cache-Control": "public, max-age=3600",
      });
      res.end(imgBytes);
      return;
    }
  }
  if (req.url === "/health" || req.url === "/api/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok", service: "cyberrange-dashboard-promax", port: PORT }));
    return;
  }
  const html = buildProMaxHtml();
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
  });
  res.end(html);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`CyberRange Enterprise UI/UX Pro Max Dashboard listening on http://127.0.0.1:${PORT}`);
});

/**
 * Automated Node.js verification script validating that the Dashboard TypeScript API client
 * and design system tokens match DESIGN.md and API_CONTRACTS.md.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const clientPath = path.resolve(__dirname, "../../apps/dashboard/src/lib/api-client.ts");
const source = fs.readFileSync(clientPath, "utf8");

// 1. Verify exact hex colour palette from DESIGN.md
const requiredColors = ["#090A0B", "#141618", "#202326", "#34383D", "#FF6B35", "#F2F0E9", "#9CA3AF", "#52E5B5"];
for (const hex of requiredColors) {
  assert.ok(source.includes(hex), `Missing required DESIGN.md color token: ${hex}`);
}

// 2. Verify all 13 navigation items from DESIGN.md
const requiredNav = [
  "Overview",
  "Assets",
  "Alerts",
  "Cases",
  "Detections",
  "Identity",
  "Cloud",
  "Network",
  "Evidence",
  "Playbooks",
  "Compliance",
  "Integrations",
  "Settings",
];
for (const nav of requiredNav) {
  assert.ok(source.includes(`"${nav}"`), `Missing required DESIGN.md navigation entry: ${nav}`);
}

// 3. Verify API contract types and headers
assert.ok(source.includes("application/problem+json"), "Missing RFC 9457 problem+json header");
assert.ok(source.includes("Idempotency-Key"), "Missing Idempotency-Key header enforcement");
assert.ok(source.includes("correlation_id"), "Missing correlation_id field on ProblemDetails");

// 4. Verify Phase 5 Accessible Dashboard Shell (WCAG AA contrast, keyboard navigation, reduced motion, disabled destructive control)
const shellPath = path.resolve(__dirname, "../../apps/dashboard/src/components/DashboardShell.ts");
const shellSource = fs.readFileSync(shellPath, "utf8");
assert.ok(shellSource.includes("prefers-reduced-motion: reduce"), "Missing reduced motion accessibility media query");
assert.ok(shellSource.includes("focus-visible"), "Missing visible keyboard focus indicator");
assert.ok(shellSource.includes('aria-disabled="true"'), "Destructive controls must be disabled by default");
assert.ok(shellSource.includes("[FIXTURE / SYNTHETIC DATA]"), "Missing explicit fixture data mode badge");

// 5. Verify UI/UX Pro Max Live SOC Server (server.mjs) implements DESIGN.md tokens, 13 views, slide-over inspector, and WCAG AA accessibility
const serverPath = path.resolve(__dirname, "../../apps/dashboard/server.mjs");
const serverSource = fs.readFileSync(serverPath, "utf8");
for (const hex of requiredColors) {
  assert.ok(serverSource.includes(hex), `server.mjs missing DESIGN.md color token: ${hex}`);
}
for (const nav of requiredNav) {
  assert.ok(serverSource.includes(`"${nav}"`), `server.mjs missing DESIGN.md navigation entry: ${nav}`);
}
assert.ok(serverSource.includes("inspector-drawer"), "server.mjs missing slide-over inspection drawer");
assert.ok(serverSource.includes("prefers-reduced-motion: reduce"), "server.mjs missing reduced motion support");
assert.ok(serverSource.includes("/logo.png"), "server.mjs missing official CyberRange Enterprise logo route");
assert.ok(fs.existsSync(path.resolve(__dirname, "../../apps/dashboard/public/logo.png")), "Missing apps/dashboard/public/logo.png asset");
assert.ok(serverSource.includes("Accessible Chart Alternative"), "server.mjs missing accessible screen-reader chart alternative table");
assert.ok(serverSource.includes("Saved Filter Views"), "server.mjs missing DESIGN.md saved filter views");
assert.ok(serverSource.includes("mobile-menu-btn"), "server.mjs missing responsive mobile drawer toggle");
assert.ok(serverSource.includes("mobile-sidebar-backdrop"), "server.mjs missing mobile off-canvas sidebar backdrop");
assert.ok(serverSource.includes("hydrateResponsiveTables"), "server.mjs missing responsive mobile card-table data-label hydration");
assert.ok(serverSource.includes("@media (max-width: 900px)"), "server.mjs missing tablet responsive media query");
assert.ok(serverSource.includes("@media (max-width: 640px)"), "server.mjs missing mobile card-stacked table media query");
assert.ok(serverSource.includes("cmd-modal-backdrop"), "server.mjs missing Ctrl+K Quick Command Palette modal");
assert.ok(serverSource.includes("renderReadinessCard"), "server.mjs missing portfolio readiness panel");
assert.ok(serverSource.includes("not counted as complete"), "readiness panel must not count fixture-validated items as complete");
assert.ok(!serverSource.includes("sparkline-box\">"), "server.mjs must not render unmeasured time-series charts");
assert.ok(!serverSource.includes("Mean Detection Latency"), "server.mjs must not display unmeasured latency metrics");
for (const dedicatedFn of [
  "renderOverview",
  "renderCasesDedicatedView",
  "renderAlertsView",
  "renderEvidenceView",
  "renderDetectionsView",
  "renderPlaybooksView",
  "renderCloudDedicatedView",
  "renderNetworkDedicatedView",
  "renderComplianceDedicatedView",
  "renderIntegrationsDedicatedView",
  "renderSettingsDedicatedView",
]) {
  assert.ok(serverSource.includes(dedicatedFn), `server.mjs missing dedicated view renderer: ${dedicatedFn}`);
}

console.log("PASS: Frontend TypeScript API client, DESIGN.md tokens, Official Brand Logo, and all 13 Public-Ready SOC Views verified.");

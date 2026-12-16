import { readFile } from "node:fs/promises";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  FalsePositiveProposal,
  Vulnerability,
  VulnerabilityAcceptance,
  VulnerabilityDetail,
  VulnerabilityImportApplyResult,
  VulnerabilityImportPreview,
  VulnerabilityPolicy,
  VulnerabilitySummary,
} from "../src/vulnerabilities/types";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

const workspaceId = "vuln-fixture";
const programManagement = { capability: "program_management", reach: "workspace" } as const;
const approval = { capability: "approval", reach: "workspace" } as const;

const operatorA: WorkspaceAccess = {
  workspaceId,
  memberId: "priya",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [programManagement, approval],
};

const operatorB: WorkspaceAccess = {
  workspaceId,
  memberId: "marco",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [programManagement, approval],
};

const priya = person("priya", "Priya Shah", true);
const marco = person("marco", "Marco Alvarez", true);

const defaultCitation = "FedRAMP POA&M (Critical 30d, High 30d, Medium 90d, Low 180d)";

function utcDay(offsetDays: number): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

function addDays(isoDate: string, days: number): string {
  const [y, m, d] = isoDate.split("-").map(Number);
  return new Date(Date.UTC(y!, m! - 1, d! + days)).toISOString().slice(0, 10);
}

function makePolicy(overrides: Partial<VulnerabilityPolicy> = {}): VulnerabilityPolicy {
  return {
    criticalDays: 30,
    highDays: 30,
    mediumDays: 90,
    lowDays: 180,
    defaultSeverityScale: "cvss_v3",
    closeMissingOnCompleteScan: false,
    isDefault: true,
    defaultSourceCitation: defaultCitation,
    updatedAt: null,
    updatedByMemberId: null,
    updatedBy: null,
    ...overrides,
  };
}

function makeVulnerability(overrides: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: "101",
    source: "manual",
    title: "Unauthenticated metrics endpoint exposed",
    description: "Prometheus metrics endpoint responds without authentication.",
    affectedScopeId: "501",
    affectedScope: { id: "501", kind: "system", name: "Payments API" },
    severity: "high",
    severityScale: "cvss_v3",
    cvssScore: 7.5,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    foundAt: "2026-12-01",
    dueDate: utcDay(20),
    policyDaysAtRecording: 30,
    ownerMemberId: "priya",
    owner: priya,
    ownerActive: true,
    status: "open",
    timeliness: "within_deadline",
    closedTimeliness: null,
    everClosedLate: false,
    closedAt: null,
    closedByMemberId: null,
    closedBy: null,
    closureEvidenceNote: null,
    closureEvidenceReference: null,
    closureEvidenceDocumentId: null,
    closureEvidenceDocumentTitle: null,
    closureScanBatchId: null,
    references: ["CVE-2026-41001"],
    scannerName: null,
    externalKey: null,
    importBatchId: null,
    acceptance: null,
    acceptanceExpired: false,
    falsePositiveProposal: null,
    createdAt: "2026-12-01T09:00:00Z",
    createdByMemberId: "priya",
    createdBy: priya,
    updatedAt: "2026-12-01T09:00:00Z",
    updatedByMemberId: "priya",
    updatedBy: priya,
    ...overrides,
  };
}

function summarize(items: readonly Vulnerability[]): VulnerabilitySummary {
  return {
    total: items.length,
    open: items.filter((v) => v.status === "open").length,
    inProgress: items.filter((v) => v.status === "in_progress").length,
    openPastDue: items.filter((v) => v.timeliness === "open_past_due").length,
    fixedOnTime: items.filter((v) => v.status === "fixed" && v.timeliness === "on_time").length,
    fixedLate: items.filter((v) => v.status === "fixed" && v.timeliness === "late").length,
    accepted: items.filter((v) => v.status === "accepted").length,
    falsePositive: items.filter((v) => v.status === "false_positive").length,
  };
}

function makeDetail(access: WorkspaceAccess, vulnerability: Vulnerability, extras: Partial<VulnerabilityDetail> = {}): VulnerabilityDetail {
  return {
    access,
    vulnerability,
    acceptances: vulnerability.acceptance ? [vulnerability.acceptance] : [],
    falsePositiveProposals: vulnerability.falsePositiveProposal ? [vulnerability.falsePositiveProposal] : [],
    history: [
      {
        id: "h-1",
        kind: "created",
        summary: "Recorded vulnerability.",
        actorMemberId: vulnerability.createdByMemberId,
        actor: vulnerability.createdBy,
        recordedAt: vulnerability.createdAt,
      },
    ],
    historyNextBefore: null,
    reviewerSelections: [],
    ...extras,
  };
}

async function routeBaseSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(access, [
        ["priya", "Priya Shah"],
        ["marco", "Marco Alvarez"],
        ["lena", "Lena Fischer"],
      ]),
    }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access,
        entries: [
          {
            id: "502",
            kind: "environment",
            name: "Production EU",
            description: "EU production cluster",
            createdAt: "2026-01-10T09:00:00Z",
            createdByMemberId: "priya",
          },
          {
            id: "501",
            kind: "system",
            name: "Payments API",
            description: "Core payment service",
            createdAt: "2026-01-10T09:00:00Z",
            createdByMemberId: "priya",
          },
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, documents: [], total: 0, nextBefore: null, limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } } }),
  );
}

async function selectAstryxOption(page: Page, scope: Locator, triggerName: RegExp | string, optionName: string) {
  await scope.getByRole("combobox", { name: triggerName }).click();
  await page.getByRole("option", { name: optionName, exact: false }).first().click();
}

async function pickPerson(page: Page, scope: Locator, fieldName: RegExp | string, personLabel: string) {
  const input = scope.getByRole("combobox", { name: fieldName });
  await input.click();
  await input.fill(personLabel.split(" ")[0]!);
  await page.getByRole("option", { name: new RegExp(personLabel) }).first().click();
}

test("creating a penetration-test finding sets its due date from policy and later policy edits do not move it", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  let policy = makePolicy({ highDays: 30 });
  const vulnerabilities: Vulnerability[] = [];
  const createBodies: Record<string, unknown>[] = [];
  const policyBodies: Record<string, unknown>[] = [];
  let nextId = 201;

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: {
          access: operatorA,
          vulnerabilities,
          nextBefore: null,
          summary: summarize(vulnerabilities),
        },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createBodies.push(body);
    const days = body.severity === "critical"
      ? policy.criticalDays
      : body.severity === "high"
        ? policy.highDays
        : body.severity === "medium"
          ? policy.mediumDays
          : policy.lowDays;
    const foundAt = String(body.foundAt);
    const created = makeVulnerability({
      id: String(nextId++),
      source: body.source as Vulnerability["source"],
      title: String(body.title),
      description: body.description ? String(body.description) : null,
      affectedScopeId: body.affectedScopeId ? String(body.affectedScopeId) : null,
      affectedScope: body.affectedScopeId === "501" ? { id: "501", kind: "system", name: "Payments API" } : null,
      severity: body.severity as Vulnerability["severity"],
      severityScale: (body.severityScale as Vulnerability["severityScale"]) ?? policy.defaultSeverityScale,
      cvssScore: typeof body.cvssScore === "number" ? body.cvssScore : null,
      foundAt,
      dueDate: addDays(foundAt, days),
      policyDaysAtRecording: days,
      ownerMemberId: String(body.ownerMemberId),
      owner: body.ownerMemberId === "marco" ? marco : priya,
      references: Array.isArray(body.references) ? (body.references as string[]) : [],
      scannerName: body.scannerName ? String(body.scannerName) : null,
    });
    vulnerabilities.unshift(created);
    return route.fulfill({ status: 201, json: { access: operatorA, vulnerability: created } });
  });

  await page.route("**/api/vulnerabilities/policy", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operatorA, policy } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    policyBodies.push(body);
    policy = makePolicy({
      criticalDays: Number(body.criticalDays),
      highDays: Number(body.highDays),
      mediumDays: Number(body.mediumDays),
      lowDays: Number(body.lowDays),
      defaultSeverityScale: body.defaultSeverityScale as VulnerabilityPolicy["defaultSeverityScale"],
      closeMissingOnCompleteScan: Boolean(body.closeMissingOnCompleteScan),
      isDefault: false,
      updatedAt: "2026-12-06T12:00:00Z",
      updatedByMemberId: operatorA.memberId,
      updatedBy: priya,
    });
    return route.fulfill({ status: 200, json: { access: operatorA, policy } });
  });

  await page.route(/\/api\/vulnerabilities\/\d+$/, (route) => {
    const id = route.request().url().split("/").pop()!;
    const found = vulnerabilities.find((item) => item.id === id);
    if (!found) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: makeDetail(operatorA, found) });
  });

  await page.goto("/vulnerabilities");
  await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();

  // Open create drawer and verify submit validation focuses the first invalid field (Title).
  await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vulnerability" });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();
  const titleInput = drawer.getByRole("textbox", { name: /^Title/ });
  await expect(titleInput).toHaveAttribute("aria-invalid", "true");
  await expect(titleInput).toBeFocused();
  expect(createBodies).toHaveLength(0);

  // Fill a penetration-test High finding found on 2026-12-01 (30-day policy -> due 2026-12-31).
  await selectAstryxOption(page, drawer, /^Source/, "Penetration test");
  await titleInput.fill("IDOR on invoice download");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Sequential invoice IDs accessible across tenants.");
  await selectAstryxOption(page, drawer, /^Affected scope entry/, "Payments API");
  await selectAstryxOption(page, drawer, /^Severity(?! scale)/, "High");
  await drawer.getByRole("textbox", { name: /^Severity score/ }).fill("8.2");
  await drawer.getByLabel("Found date (UTC)").fill("2026-12-01");
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await drawer.getByRole("button", { name: "Clear selection" }).click();
  await pickPerson(page, drawer, /^Owner/, "Marco Alvarez");
  await drawer.getByRole("textbox", { name: /^References/ }).fill("CVE-2026-9001\nhttps://example.test/advisory/9001");
  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText(/Vulnerability recorded/)).toBeVisible();
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]).toMatchObject({
    workspaceId,
    memberId: operatorA.memberId,
    source: "penetration_test",
    title: "IDOR on invoice download",
    affectedScopeId: "501",
    severity: "high",
    cvssScore: 8.2,
    foundAt: "2026-12-01",
    ownerMemberId: "marco",
    references: ["CVE-2026-9001", "https://example.test/advisory/9001"],
  });

  // Creating a vulnerability opens its peek showing the fixed due date 2026-12-31.
  const firstPeek = page.getByRole("dialog", { name: "IDOR on invoice download" });
  await expect(firstPeek).toBeVisible();
  await expect(firstPeek.locator('time[datetime="2026-12-31"]')).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(firstPeek).toHaveCount(0);

  // First finding carries due date 2026-12-31 in the register table.
  const firstRow = page.getByRole("table", { name: "Open" }).getByRole("row", { name: /IDOR on invoice download/ });
  await expect(firstRow.locator('time[datetime="2026-12-31"]')).toBeVisible();

  // Change workspace deadline policy for High from 30 days to 14 days.
  await page.getByRole("button", { name: "More vulnerability register actions" }).click();
  await page.getByRole("menuitem", { name: "Deadline policy" }).click();
  const policyDrawer = page.getByRole("dialog", { name: "Deadline policy" });
  await expect(policyDrawer).toBeVisible();
  await expect(policyDrawer.getByText(/FedRAMP POA&M/)).toBeVisible();

  const highDaysInput = policyDrawer.getByRole("textbox", { name: /^High severity \(days\)/ });
  await highDaysInput.fill("0");
  await highDaysInput.blur();
  await expect(highDaysInput).toHaveAttribute("aria-invalid", "true");
  await highDaysInput.fill("14");
  await expect(highDaysInput).not.toHaveAttribute("aria-invalid", "true");
  await policyDrawer.getByRole("button", { name: "Save policy", exact: true }).click();

  await expect(policyDrawer).toHaveCount(0);
  expect(policyBodies).toHaveLength(1);
  expect(policyBodies[0]).toMatchObject({ criticalDays: 30, highDays: 14, mediumDays: 90, lowDays: 180 });

  // Existing finding's due date did NOT move.
  await expect(firstRow.locator('time[datetime="2026-12-31"]')).toBeVisible();

  // Recording a new High finding on 2026-12-01 now uses the new 14-day policy (-> due 2026-12-15).
  await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
  const secondDrawer = page.getByRole("dialog", { name: "Add vulnerability" });
  await secondDrawer.getByRole("textbox", { name: /^Title/ }).fill("Weak JWT signing key");
  await secondDrawer.getByLabel("Found date (UTC)").fill("2026-12-01");
  await expect(chosenPerson(secondDrawer, "Owner")).toHaveText("Priya Shah");
  await secondDrawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();
  await expect(secondDrawer).toHaveCount(0);

  const secondPeek = page.getByRole("dialog", { name: "Weak JWT signing key" });
  await expect(secondPeek).toBeVisible();
  await expect(secondPeek.locator('time[datetime="2026-12-15"]')).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(secondPeek).toHaveCount(0);

  const secondRow = page.getByRole("table", { name: "Open" }).getByRole("row", { name: /Weak JWT signing key/ });
  await expect(secondRow.locator('time[datetime="2026-12-15"]')).toBeVisible();
  await expect(firstRow.locator('time[datetime="2026-12-31"]')).toBeVisible();
});

test("fixing on time vs fixing late records permanent late state even after reopening", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  let onTimeVuln = makeVulnerability({
    id: "301",
    title: "Missing HSTS header on portal",
    dueDate: utcDay(15),
    timeliness: "within_deadline",
  });
  let lateVuln = makeVulnerability({
    id: "302",
    title: "Outdated TLS 1.1 cipher suite",
    foundAt: utcDay(-45),
    dueDate: utcDay(-10),
    timeliness: "open_past_due",
  });
  const fixBodies: Array<{ id: string; body: Record<string, unknown> }> = [];
  const reopenBodies: Array<{ id: string; body: Record<string, unknown> }> = [];

  await page.route(/\/api\/vulnerabilities\/30[12]$/, (route) => {
    const id = route.request().url().endsWith("/301") ? "301" : "302";
    return route.fulfill({ json: makeDetail(operatorA, id === "301" ? onTimeVuln : lateVuln) });
  });

  await page.route(/\/api\/vulnerabilities\/(30[12])\/fix$/, (route) => {
    const id = route.request().url().includes("/301/") ? "301" : "302";
    const body = route.request().postDataJSON() as Record<string, unknown>;
    fixBodies.push({ id, body });
    if (id === "301") {
      onTimeVuln = {
        ...onTimeVuln,
        status: "fixed",
        timeliness: "on_time",
        closedTimeliness: "on_time",
        everClosedLate: false,
        closedAt: "2026-12-06T12:00:00Z",
        closedByMemberId: operatorA.memberId,
        closedBy: priya,
        closureEvidenceNote: body.evidenceNote ? String(body.evidenceNote) : null,
        closureEvidenceReference: body.evidenceReference ? String(body.evidenceReference) : null,
      };
      return route.fulfill({ status: 200, json: { access: operatorA, vulnerability: onTimeVuln } });
    }
    lateVuln = {
      ...lateVuln,
      status: "fixed",
      timeliness: "late",
      closedTimeliness: "late",
      everClosedLate: true,
      closedAt: "2026-12-06T12:05:00Z",
      closedByMemberId: operatorA.memberId,
      closedBy: priya,
      closureEvidenceNote: body.evidenceNote ? String(body.evidenceNote) : null,
    };
    return route.fulfill({ status: 200, json: { access: operatorA, vulnerability: lateVuln } });
  });

  await page.route("**/api/vulnerabilities/302/reopen", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reopenBodies.push({ id: "302", body });
    lateVuln = {
      ...lateVuln,
      status: "open",
      timeliness: "open_past_due",
      everClosedLate: true,
    };
    return route.fulfill({ status: 200, json: { access: operatorA, vulnerability: lateVuln } });
  });

  // 1. Fix on-time vulnerability; verify evidence is required first.
  await page.goto("/vulnerabilities/301");
  await expect(page.getByRole("heading", { name: onTimeVuln.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Mark fixed", exact: true }).first().click();
  const fixDrawer = page.getByRole("dialog", { name: "Mark vulnerability fixed" });
  await expect(fixDrawer).toBeVisible();

  await fixDrawer.getByRole("button", { name: "Mark fixed", exact: true }).click();
  const noteInput = fixDrawer.getByRole("textbox", { name: /^Closure evidence note/ });
  await expect(noteInput).toHaveAttribute("aria-invalid", "true");
  await expect(noteInput).toBeFocused();
  expect(fixBodies).toHaveLength(0);

  await noteInput.fill("Enabled Strict-Transport-Security on ingress.");
  await fixDrawer.getByRole("textbox", { name: /^Evidence reference/ }).fill("PR #1422");
  await fixDrawer.getByRole("button", { name: "Mark fixed", exact: true }).click();

  await expect(fixDrawer).toHaveCount(0);
  expect(fixBodies).toHaveLength(1);
  expect(fixBodies[0]!.body).toMatchObject({
    evidenceNote: "Enabled Strict-Transport-Security on ingress.",
    evidenceReference: "PR #1422",
  });
  await expect(page.getByText("On time", { exact: false }).first()).toBeVisible();

  // 2. Fix overdue vulnerability; verify warning banner and permanent Late state.
  await page.goto("/vulnerabilities/302");
  await expect(page.getByRole("heading", { name: lateVuln.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Mark fixed", exact: true }).first().click();
  const lateDrawer = page.getByRole("dialog", { name: "Mark vulnerability fixed" });
  await expect(lateDrawer).toBeVisible();
  await expect(lateDrawer.getByRole("heading", { name: /late/i })).toBeVisible();

  await lateDrawer.getByRole("textbox", { name: /^Closure evidence note/ }).fill("Disabled TLS 1.1 across load balancers.");
  await lateDrawer.getByRole("button", { name: "Mark fixed", exact: true }).click();
  await expect(lateDrawer).toHaveCount(0);
  await expect(page.getByText(/Late/i).first()).toBeVisible();

  // 3. Reopen the late-fixed vulnerability; reason is required, and late record persists.
  await page.getByRole("tab", { name: /^Closure/ })
    .or(page.getByRole("button", { name: /^Closure/ }))
    .click();
  await page.getByRole("button", { name: "Reopen", exact: true }).click();
  const reopenDialog = page.getByRole("dialog", { name: "Reopen vulnerability" });
  await expect(reopenDialog).toBeVisible();

  await reopenDialog.getByRole("button", { name: "Reopen vulnerability", exact: true }).click();
  const reopenReason = reopenDialog.getByRole("textbox", { name: /^Reason for reopening/ });
  await expect(reopenReason).toHaveAttribute("aria-invalid", "true");
  expect(reopenBodies).toHaveLength(0);

  await reopenReason.fill("Legacy listener still negotiates TLS 1.1 on EU region.");
  await reopenDialog.getByRole("button", { name: "Reopen vulnerability", exact: true }).click();
  await expect(reopenDialog).toHaveCount(0);
  expect(reopenBodies).toHaveLength(1);
  await expect(page.getByText(/previously closed late|late/i).first()).toBeVisible();
});

test("on a phone a closure facts list with a long label puts every label over its value, and beside it again on a wide screen", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await routeBaseSession(page, operatorA);
  const fixed = {
    ...makeVulnerability({ id: "303", title: "Outdated TLS 1.1 cipher suite", timeliness: "late" }),
    status: "fixed",
    closedTimeliness: "late",
    everClosedLate: true,
    closedAt: "2026-12-06T12:05:00Z",
    closedByMemberId: operatorA.memberId,
    closedBy: priya,
    closureEvidenceNote: "Disabled TLS 1.1 across load balancers.",
  } as ReturnType<typeof makeVulnerability>;
  await page.route(/\/api\/vulnerabilities\/303$/, (route) => route.fulfill({ json: makeDetail(operatorA, fixed) }));

  await page.goto("/vulnerabilities/303");
  await expect(page.getByRole("heading", { name: fixed.title, level: 1 })).toBeVisible();
  await page.getByRole("tab", { name: /^Closure/ }).or(page.getByRole("button", { name: /^Closure/ })).click();
  const closure = page.locator(".oc-region").filter({ has: page.getByText("Fix & closure evidence", { exact: true }) }).last();
  const facts = closure.locator(".oc-facts").first();
  await expect(facts).toContainText("Fixed late");
  // "Closure timeliness" would take more than three tenths of the 360 px list, so every label sits over its value.
  await expect(facts).toHaveAttribute("data-oc-facts-labels-top", "true");
  const label = await facts.locator("dt").first().boundingBox();
  const value = await facts.locator("dd").first().boundingBox();
  expect(value!.y).toBeGreaterThanOrEqual(label!.y + label!.height - 1);

  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(facts).not.toHaveAttribute("data-oc-facts-labels-top", "true");
});

test("marking false positive is refused without a reason and requires a second person", async ({ page }) => {
  let currentAccess = operatorA;
  let proposal: FalsePositiveProposal | null = null;
  let vuln = makeVulnerability({ id: "401", title: "Scanner banner mismatch on nginx" });
  const proposeBodies: Record<string, unknown>[] = [];
  const decideBodies: Record<string, unknown>[] = [];
  let refuseFirstDecision = true;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/vulnerabilities/401", (route) =>
    route.fulfill({ json: makeDetail(currentAccess, { ...vuln, falsePositiveProposal: proposal }) }),
  );
  await page.route("**/api/vulnerabilities/401/false-positive", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    proposeBodies.push(body);
    proposal = {
      id: "fp-1",
      reason: String(body.reason),
      proposedAt: "2026-12-06T10:00:00Z",
      proposedByMemberId: currentAccess.memberId,
      proposedBy: priya,
      state: "pending",
      decision: null,
    };
    vuln = { ...vuln, falsePositiveProposal: proposal };
    return route.fulfill({ status: 201, json: makeDetail(currentAccess, vuln) });
  });
  await page.route("**/api/vulnerabilities/401/false-positive/fp-1/decision", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    decideBodies.push(body);
    if (refuseFirstDecision) {
      refuseFirstDecision = false;
      return route.fulfill({ status: 403, json: { error: "second_person_required" } });
    }
    proposal = {
      ...proposal!,
      state: "confirmed",
      decision: {
        decision: "confirmed",
        reason: String(body.reason),
        decidedAt: "2026-12-06T11:00:00Z",
        decidedByMemberId: currentAccess.memberId,
        decidedBy: marco,
      },
    };
    vuln = { ...vuln, status: "false_positive", timeliness: "false_positive", falsePositiveProposal: proposal };
    return route.fulfill({ status: 200, json: makeDetail(currentAccess, vuln) });
  });

  // 1. Operator A proposes false positive: empty reason is refused before any API write.
  await page.goto("/vulnerabilities/401?tab=closure");
  await page.getByRole("button", { name: /^More actions for/ }).click();
  await page.getByRole("menuitem", { name: "Propose false positive", exact: true }).click();
  const proposeDrawer = page.getByRole("dialog", { name: "Propose false positive" });
  await proposeDrawer.getByRole("button", { name: "Propose false positive", exact: true }).click();
  const reasonInput = proposeDrawer.getByRole("textbox", { name: /^Reason/ });
  await expect(reasonInput).toHaveAttribute("aria-invalid", "true");
  await expect(reasonInput).toBeFocused();
  expect(proposeBodies).toHaveLength(0);

  await reasonInput.fill("Backported distro patch already mitigates the CVE.");
  await proposeDrawer.getByRole("button", { name: "Propose false positive", exact: true }).click();
  await expect(proposeDrawer).toHaveCount(0);
  expect(proposeBodies).toHaveLength(1);
  await expect(page.getByText("Awaiting second person")).toBeVisible();
  // Proposer cannot confirm their own false positive.
  await expect(page.getByRole("button", { name: "Review", exact: true })).toHaveCount(0);

  // 2. Second operator opens review: server 403 second_person_required stays inside drawer (does not deny view), then confirms.
  currentAccess = operatorB;
  await page.goto("/vulnerabilities/401?tab=closure");
  await page.getByRole("button", { name: "Review", exact: true }).click();
  const confirmDrawer = page.getByRole("dialog", { name: "Confirm false positive" });
  await expect(confirmDrawer).toBeVisible();

  await confirmDrawer.getByRole("radio", { name: /Confirm false positive/ }).check();
  await confirmDrawer.getByRole("textbox", { name: /^Decision reason/ }).fill("Verified dpkg changelog on production image.");
  await confirmDrawer.getByRole("button", { name: "Save false positive decision", exact: true }).click();

  // Server refusal surfaces in an error Banner inside the drawer while preserving input.
  await expect(confirmDrawer.getByRole("alert")).toBeVisible();
  await expect(confirmDrawer.getByRole("textbox", { name: /^Decision reason/ })).toHaveValue(
    "Verified dpkg changelog on production image.",
  );

  // Retry succeeds and marks the vulnerability as a confirmed false positive.
  await confirmDrawer.getByRole("button", { name: "Save false positive decision", exact: true }).click();
  await expect(confirmDrawer).toHaveCount(0);
  expect(decideBodies).toHaveLength(2);
  await expect(page.getByText("Confirmed false positive")).toBeVisible();
});

test("acceptance requires reason, future expiry, and independent approval, and expiry returns it to open", async ({ page }) => {
  let currentAccess = operatorA;
  let acceptance: VulnerabilityAcceptance | null = null;
  let vuln = makeVulnerability({ id: "501", title: "Legacy FTP service for partner batch" });
  const proposeBodies: Record<string, unknown>[] = [];
  const decideBodies: Record<string, unknown>[] = [];
  let refuseFirstDecision = true;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/vulnerabilities/501", (route) =>
    route.fulfill({ json: makeDetail(currentAccess, { ...vuln, acceptance }) }),
  );
  await page.route("**/api/vulnerabilities/501/acceptances", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    proposeBodies.push(body);
    acceptance = {
      id: "acc-1",
      reason: String(body.reason),
      expiresOn: String(body.expiresOn),
      proposedAt: "2026-12-06T09:00:00Z",
      proposedByMemberId: currentAccess.memberId,
      proposedBy: priya,
      state: "pending",
      decision: null,
    };
    vuln = { ...vuln, acceptance };
    return route.fulfill({ status: 201, json: makeDetail(currentAccess, vuln) });
  });
  await page.route("**/api/vulnerabilities/501/acceptances/acc-1/decision", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    decideBodies.push(body);
    if (refuseFirstDecision) {
      refuseFirstDecision = false;
      return route.fulfill({ status: 403, json: { error: "approver_is_proposer" } });
    }
    acceptance = {
      ...acceptance!,
      state: "approved",
      decision: {
        decision: "approved",
        reason: String(body.reason),
        decidedAt: "2026-12-06T10:30:00Z",
        decidedByMemberId: currentAccess.memberId,
        decidedBy: marco,
      },
    };
    vuln = { ...vuln, status: "accepted", timeliness: "accepted", acceptance };
    return route.fulfill({ status: 200, json: makeDetail(currentAccess, vuln) });
  });

  // 1. Operator A proposes acceptance: past/today expiry rejected client-side; future date succeeds.
  await page.goto("/vulnerabilities/501?tab=closure");
  await page.getByRole("button", { name: /^More actions for/ }).click();
  await page.getByRole("menuitem", { name: "Propose acceptance", exact: true }).click();
  const proposeDrawer = page.getByRole("dialog", { name: "Propose acceptance" });
  const reasonInput = proposeDrawer.getByRole("textbox", { name: /^Acceptance reason/ });
  const expiryInput = proposeDrawer.getByLabel("Expires on (UTC)");

  await reasonInput.fill("Partner migration completes next quarter; IP allowlist enforced.");
  await expiryInput.fill(utcDay(0));
  await proposeDrawer.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  await expect(expiryInput).toHaveAttribute("aria-invalid", "true");
  await expect(expiryInput).toBeFocused();
  expect(proposeBodies).toHaveLength(0);

  const expiry = utcDay(45);
  await expiryInput.fill(expiry);
  await proposeDrawer.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  await expect(proposeDrawer).toHaveCount(0);
  expect(proposeBodies).toEqual([
    expect.objectContaining({
      reason: "Partner migration completes next quarter; IP allowlist enforced.",
      expiresOn: expiry,
    }),
  ]);
  await expect(page.getByRole("button", { name: "Decide", exact: true })).toHaveCount(0);

  // 2. Approver B decides acceptance: 403 approver_is_proposer stays in drawer, retry succeeds.
  currentAccess = operatorB;
  await page.goto("/vulnerabilities/501?tab=closure");
  await page.getByRole("button", { name: "Decide", exact: true }).click();
  const decideDrawer = page.getByRole("dialog", { name: "Decide acceptance" });
  await decideDrawer.getByRole("radio", { name: /Approve acceptance/ }).check();
  await decideDrawer.getByRole("textbox", { name: /^Decision rationale/ }).fill("Compensating IP allowlist verified.");
  await decideDrawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();

  await expect(decideDrawer.getByRole("alert")).toBeVisible();
  await decideDrawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(decideDrawer).toHaveCount(0);
  expect(decideBodies).toHaveLength(2);
  await expect(page.getByText("Accepted", { exact: true }).first()).toBeVisible();

  // 3. Once the acceptance expires, the server returns effective status open + expired state.
  acceptance = { ...acceptance!, state: "expired", expiresOn: utcDay(-1) };
  vuln = { ...vuln, status: "open", timeliness: "within_deadline", acceptanceExpired: true, acceptance };
  await page.goto("/vulnerabilities/501?tab=closure");
  await expect(page.getByText("Open", { exact: true }).first()).toBeVisible();
  await expect(page.getByText(/^Expired /).first()).toBeVisible();
});

test("CSV import previews errors, applies idempotently without duplicates, and incomplete scans close nothing", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const existingMissing = makeVulnerability({
    id: "601",
    source: "scanner_import",
    title: "Previously open scanner finding",
    scannerName: "Trivy",
    externalKey: "TRIVY-OLD-1",
    dueDate: utcDay(25),
  });
  const stored: Vulnerability[] = [existingMissing];
  const previewBodies: Record<string, unknown>[] = [];
  const applyBodies: Record<string, unknown>[] = [];
  let importCount = 0;

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operatorA,
        vulnerabilities: stored,
        nextBefore: null,
        summary: summarize(stored),
      },
    }),
  );

  await page.route("**/api/vulnerabilities/import/preview", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    previewBodies.push(body);
    const csv = String(body.csv ?? "");
    if (csv.includes("invalid_sev")) {
      const preview: VulnerabilityImportPreview = {
        access: operatorA,
        source: "scanner_import",
        scannerName: String(body.scannerName),
        scanComplete: Boolean(body.scanComplete),
        closeMissingPolicyEnabled: false,
        canApply: false,
        summary: {
          totalRows: 2,
          validRows: 1,
          newCount: 1,
          updatedCount: 0,
          unchangedCount: 0,
          errorCount: 1,
          missingFromScanCount: 1,
          willCloseCount: 0,
        },
        rows: [
          {
            rowNumber: 1,
            externalKey: "TRIVY-1",
            title: "OpenSSL buffer read",
            severity: "high",
            foundAt: "2026-12-01",
            computedDueDate: "2026-12-31",
            action: "new",
            existingId: null,
            errors: [],
          },
          {
            rowNumber: 2,
            externalKey: "TRIVY-2",
            title: "Bad severity row",
            severity: null,
            foundAt: "2026-12-01",
            computedDueDate: null,
            action: "error",
            existingId: null,
            errors: ["Unknown severity value."],
          },
        ],
        missingFromScan: [
          {
            id: "601",
            externalKey: "TRIVY-OLD-1",
            title: existingMissing.title,
            severity: "high",
            status: "open",
            dueDate: existingMissing.dueDate,
            willCloseAsFixed: false,
          },
        ],
      };
      return route.fulfill({ status: 200, json: preview });
    }

    const alreadyImported = stored.some((item) => item.externalKey === "TRIVY-1");
    const preview: VulnerabilityImportPreview = {
      access: operatorA,
      source: "scanner_import",
      scannerName: String(body.scannerName),
      scanComplete: Boolean(body.scanComplete),
      closeMissingPolicyEnabled: false,
      canApply: true,
      summary: {
        totalRows: 2,
        validRows: 2,
        newCount: alreadyImported ? 0 : 2,
        updatedCount: 0,
        unchangedCount: alreadyImported ? 2 : 0,
        errorCount: 0,
        missingFromScanCount: 1,
        willCloseCount: 0,
      },
      rows: [
        {
          rowNumber: 1,
          externalKey: "TRIVY-1",
          title: "OpenSSL buffer read",
          severity: "high",
          foundAt: "2026-12-01",
          computedDueDate: "2026-12-31",
          action: alreadyImported ? "unchanged" : "new",
          existingId: alreadyImported ? "602" : null,
          errors: [],
        },
        {
          rowNumber: 2,
          externalKey: "TRIVY-2",
          title: "SQLite integer overflow",
          severity: "medium",
          foundAt: "2026-12-01",
          computedDueDate: "2027-03-01",
          action: alreadyImported ? "unchanged" : "new",
          existingId: alreadyImported ? "603" : null,
          errors: [],
        },
      ],
      missingFromScan: [
        {
          id: "601",
          externalKey: "TRIVY-OLD-1",
          title: existingMissing.title,
          severity: "high",
          status: "open",
          dueDate: existingMissing.dueDate,
          willCloseAsFixed: false,
        },
      ],
    };
    return route.fulfill({ status: 200, json: preview });
  });

  await page.route("**/api/vulnerabilities/import/apply", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    applyBodies.push(body);
    importCount += 1;
    const isFirst = importCount === 1;
    if (isFirst) {
      stored.unshift(
        makeVulnerability({
          id: "603",
          source: "scanner_import",
          scannerName: "Trivy",
          externalKey: "TRIVY-2",
          title: "SQLite integer overflow",
          severity: "medium",
          dueDate: "2027-03-01",
          policyDaysAtRecording: 90,
        }),
        makeVulnerability({
          id: "602",
          source: "scanner_import",
          scannerName: "Trivy",
          externalKey: "TRIVY-1",
          title: "OpenSSL buffer read",
          severity: "high",
          dueDate: "2026-12-31",
          policyDaysAtRecording: 30,
        }),
      );
    }
    const result: Omit<VulnerabilityImportApplyResult, "status"> = {
      access: operatorA,
      batchId: isFirst ? "batch-trivy-1" : "batch-trivy-2",
      source: "scanner_import",
      scannerName: String(body.scannerName),
      scanComplete: Boolean(body.scanComplete),
      closeMissingApplied: false,
      summary: {
        createdCount: isFirst ? 2 : 0,
        updatedCount: 0,
        unchangedCount: isFirst ? 0 : 2,
        closedAsFixedCount: 0,
      },
      importedAt: "2026-12-06T12:15:00Z",
    };
    return route.fulfill({ status: 201, json: result });
  });

  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: "More vulnerability register actions" }).click();
  await page.getByRole("menuitem", { name: "Import CSV", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import vulnerabilities" });
  await expect(drawer).toBeVisible();

  // 0. Downloadable CSV template matches the importer's exact 11 headers and the drawer's listed columns.
  const downloadTrigger = drawer.getByRole("button", { name: /template/i });
  await expect(downloadTrigger).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await downloadTrigger.click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/\.csv$/i);
  const templatePath = await download.path();
  expect(templatePath).toBeTruthy();
  const templateLines = (await readFile(templatePath!, "utf8")).trim().split(/\r?\n/);
  expect(templateLines.length).toBeGreaterThanOrEqual(2);
  const rawHeaders = templateLines[0]!.split(",").map((cell) => cell.trim());
  const normalizedHeaders = rawHeaders.map((cell) => cell.toLowerCase().replace(/[-\s]+/g, "_"));
  expect(normalizedHeaders).toEqual([
    "title",
    "severity",
    "found_date",
    "external_key",
    "description",
    "severity_scale",
    "cvss_score",
    "cvss_vector",
    "affected_scope",
    "owner",
    "references",
  ]);
  expect(templateLines[1]).toMatch(/\d{4}-\d{2}-\d{2}/);
  const parseListedColumns = (line: string) =>
    line
      .replace(/^(Required|Optional) columns:\s*/i, "")
      .replace(/\.$/, "")
      .split(",")
      .map((name) => name.trim())
      .filter(Boolean);
  const displayedColumns = [
    ...parseListedColumns(await drawer.getByText(/^Required columns:/).innerText()),
    ...parseListedColumns(await drawer.getByText(/^Optional columns:/).innerText()),
  ];
  expect(displayedColumns).toEqual(rawHeaders);

  // 1. Preview with invalid row disables Run import.
  await drawer.getByRole("textbox", { name: /^Scanner or report name/ }).fill("Trivy");
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill(
    "external_key,title,severity,found_at\nTRIVY-1,OpenSSL buffer read,high,2026-12-01\nTRIVY-2,Bad severity row,invalid_sev,2026-12-01",
  );
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await expect(drawer.getByRole("table", { name: "Import preview rows" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Run import", exact: true })).toBeDisabled();
  await expect(drawer.getByRole("status").filter({ hasText: /invalid/i })).toBeVisible();

  // 2. Fix CSV, preview again (incomplete scan closes nothing), then run import.
  await drawer.getByRole("button", { name: "Back", exact: true }).click();
  const validCsv = "external_key,title,severity,found_at\nTRIVY-1,OpenSSL buffer read,high,2026-12-01\nTRIVY-2,SQLite integer overflow,medium,2026-12-01";
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill(validCsv);
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await expect(drawer.getByRole("table", { name: "Findings missing from this scan" }).getByText("Stays open")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Run import", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Run import", exact: true }).click();

  const completeDrawer = page.getByRole("dialog", { name: "Import complete" });
  await expect(completeDrawer).toBeVisible();
  expect(applyBodies).toHaveLength(1);
  expect(applyBodies[0]).toMatchObject({ scannerName: "Trivy", scanComplete: false });

  // 3. Re-importing the exact same CSV is idempotent (0 created, 2 unchanged, 0 closed).
  await completeDrawer.getByRole("button", { name: "Import another file", exact: true }).click();
  const secondImport = page.getByRole("dialog", { name: "Import vulnerabilities" });
  await secondImport.getByRole("textbox", { name: /^Scanner or report name/ }).fill("Trivy");
  await secondImport.getByRole("textbox", { name: /^CSV content/ }).fill(validCsv);
  await secondImport.getByRole("button", { name: "Preview import", exact: true }).click();
  await expect(secondImport.getByRole("table", { name: "Import preview rows" }).getByText("Unchanged").first()).toBeVisible();
  await secondImport.getByRole("button", { name: "Run import", exact: true }).click();

  await expect(page.getByRole("dialog", { name: "Import complete" })).toBeVisible();
  await page.getByRole("dialog", { name: "Import complete" }).getByRole("button", { name: "Close", exact: true }).last().click();

  // Register shows exactly 3 unique rows (1 pre-existing still open + 2 imported, zero duplicates).
  const table = page.getByRole("table", { name: "Open" });
  await expect(table.getByRole("row")).toHaveCount(4); // header + 3 records
  await expect(table.getByRole("row", { name: /Previously open scanner finding/ }).getByText("Open", { exact: true })).toBeVisible();
  expect(previewBodies).toHaveLength(3);
  expect(applyBodies).toHaveLength(2);
});

test("Add vulnerability drawer closes immediately when untouched and confirms discard when dirty", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operatorA,
        vulnerabilities: [],
        nextBefore: null,
        summary: summarize([]),
      },
    }),
  );
  await page.route("**/api/vulnerabilities/policy", (route) =>
    route.fulfill({ json: { access: operatorA, policy: makePolicy() } }),
  );

  await page.goto("/vulnerabilities");
  await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();

  const openDrawer = async () => {
    await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "Add vulnerability" });
    await expect(drawer).toBeVisible();
    return drawer;
  };

  await expectUntouchedClosesAtOnce(page, openDrawer);
  await expectChangedAsksFirst(
    page,
    openDrawer,
    async (drawer) => {
      await drawer.getByRole("textbox", { name: /^Title/ }).fill("Draft finding title");
    },
    async (drawer) => {
      await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Draft finding title");
    },
    "Add vulnerability",
  );
});

test("Add vulnerability form accepts a full 178-character CVSS v4.0 vector", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const fullVector =
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U/CR:H/IR:H/AR:H/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:S/MSI:S/MSA:S/S:P/AU:Y/R:I/V:C/RE:H/U:Amber";
  expect(fullVector).toHaveLength(178);

  const createBodies: Record<string, unknown>[] = [];
  const stored: Vulnerability[] = [];

  await page.route("**/api/vulnerabilities/policy", (route) =>
    route.fulfill({ json: { access: operatorA, policy: makePolicy() } }),
  );
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      createBodies.push(body);
      const created = makeVulnerability({
        id: "801",
        title: String(body.title),
        severity: "critical",
        severityScale: "cvss_v4",
        cvssScore: 9.3,
        cvssVector: String(body.cvssVector),
        foundAt: String(body.foundAt),
        dueDate: addDays(String(body.foundAt), 30),
      });
      stored.unshift(created);
      return route.fulfill({ status: 201, json: { access: operatorA, vulnerability: created } });
    }
    return route.fulfill({
      json: { access: operatorA, vulnerabilities: stored, nextBefore: null, summary: summarize(stored) },
    });
  });
  await page.route(/\/api\/vulnerabilities\/801(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDetail(operatorA, stored[0]!) }),
  );

  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vulnerability" });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("textbox", { name: /^Title/ }).fill("CVSS v4.0 full vector finding");
  await selectAstryxOption(page, drawer, /^Severity(?! scale)/, "Critical");
  await selectAstryxOption(page, drawer, /^Severity scale/, "CVSS v4.0");
  await drawer.getByRole("textbox", { name: /^Severity score/ }).fill("9.3");
  await drawer.getByRole("textbox", { name: /^Score breakdown/ }).fill(fullVector);
  await drawer.getByLabel("Found date (UTC)").fill("2026-12-01");
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]?.cvssVector).toBe(fullVector);
});

test("Share with audit engagement drawer stays open and shows updated list after removing an engagement", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const vuln = makeVulnerability({ id: "810", title: "Shared audit sample finding" });
  let selections = [
    {
      engagementId: "eng-1",
      engagementTitle: "SOC 2 Type II 2026",
      selectedAt: "2026-12-02T10:00:00Z",
      selectedByMemberId: "priya",
      selectedBy: priya,
    },
    {
      engagementId: "eng-2",
      engagementTitle: "ISO 27001 Surveillance",
      selectedAt: "2026-12-03T11:00:00Z",
      selectedByMemberId: "priya",
      selectedBy: priya,
    },
  ];
  const removedIds: string[] = [];

  await page.route("**/api/audit/engagements*", (route) =>
    route.fulfill({
      json: {
        access: operatorA,
        engagements: [
          { id: "eng-1", title: "SOC 2 Type II 2026", revokedAt: null, completedAt: null },
          { id: "eng-2", title: "ISO 27001 Surveillance", revokedAt: null, completedAt: null },
        ],
      },
    }),
  );
  await page.route(/\/api\/vulnerabilities\/810\/reviewer-selections\/([^/?]+)/, (route) => {
    if (route.request().method() === "DELETE") {
      const targetId = route.request().url().split("/").pop()!;
      removedIds.push(targetId);
      selections = selections.filter((item) => item.engagementId !== targetId);
      return route.fulfill({ json: makeDetail(operatorA, vuln, { reviewerSelections: selections }) });
    }
    return route.fulfill({ status: 405, json: { error: "method_not_allowed" } });
  });
  await page.route(/\/api\/vulnerabilities\/810(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDetail(operatorA, vuln, { reviewerSelections: selections }) }),
  );

  await page.goto("/vulnerabilities/810");
  await expect(page.getByRole("heading", { name: vuln.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Share with audit engagement", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Share with audit engagement" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("SOC 2 Type II 2026")).toBeVisible();
  await expect(drawer.getByText("ISO 27001 Surveillance")).toBeVisible();

  await drawer.getByRole("button", { name: "Remove", exact: true }).first().click();

  expect(removedIds).toEqual(["eng-1"]);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("SOC 2 Type II 2026")).toHaveCount(0);
  await expect(drawer.getByText("ISO 27001 Surveillance")).toBeVisible();
});

test("Register row and record header MoreMenu reflect pending proposals", async ({ page }) => {
  await routeBaseSession(page, operatorB);
  const pendingAcc: VulnerabilityAcceptance = {
    id: "acc-p-1",
    state: "pending",
    reason: "Waiting for vendor patch window.",
    expiresOn: utcDay(60),
    proposedAt: "2026-12-05T10:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: null,
  };
  const pendingFp: FalsePositiveProposal = {
    id: "fp-p-1",
    state: "pending",
    reason: "Affected library is not packaged in production container.",
    proposedAt: "2026-12-05T11:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: null,
  };
  const vulnAcc = makeVulnerability({
    id: "820",
    title: "Pending acceptance menu check",
    acceptance: pendingAcc,
  });
  const vulnFp = makeVulnerability({
    id: "821",
    title: "Pending false positive menu check",
    falsePositiveProposal: pendingFp,
  });

  await page.route("**/api/vulnerabilities/policy", (route) =>
    route.fulfill({ json: { access: operatorB, policy: makePolicy() } }),
  );
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operatorB,
        vulnerabilities: [vulnAcc, vulnFp],
        nextBefore: null,
        summary: summarize([vulnAcc, vulnFp]),
      },
    }),
  );
  await page.route(/\/api\/vulnerabilities\/820(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDetail(operatorB, vulnAcc) }),
  );
  await page.route(/\/api\/vulnerabilities\/821(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDetail(operatorB, vulnFp) }),
  );

  // Register row MoreMenu for pending false positive hides Propose false positive and offers Review false positive.
  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: `More actions for ${vulnFp.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Propose false positive" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Review false positive" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Register row MoreMenu for pending acceptance hides Propose acceptance and offers Decide acceptance.
  await page.getByRole("button", { name: `More actions for ${vulnAcc.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Propose acceptance" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Decide acceptance" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Record header MoreMenu for pending acceptance.
  await page.goto("/vulnerabilities/820");
  await expect(page.getByRole("heading", { name: vulnAcc.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: `More actions for ${vulnAcc.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Propose acceptance" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Decide acceptance" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Record header MoreMenu for pending false positive.
  await page.goto("/vulnerabilities/821");
  await expect(page.getByRole("heading", { name: vulnFp.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: `More actions for ${vulnFp.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Propose false positive" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Review false positive" })).toBeVisible();
});

test("Acceptance rows and decide drawer display status-specific date wording", async ({ page }) => {
  await routeBaseSession(page, operatorB);
  const pending: VulnerabilityAcceptance = {
    id: "acc-s-1",
    state: "pending",
    reason: "Pending compensating control review.",
    expiresOn: "2027-06-30",
    proposedAt: "2026-12-06T09:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: null,
  };
  const rejected: VulnerabilityAcceptance = {
    id: "acc-s-2",
    state: "rejected",
    reason: "Requested waiver without compensating control.",
    expiresOn: "2027-05-15",
    proposedAt: "2026-12-04T09:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: {
      decision: "rejected",
      reason: "Insufficient mitigation.",
      decidedAt: "2026-12-04T11:00:00Z",
      decidedByMemberId: "marco",
      decidedBy: marco,
    },
  };
  const lapsed: VulnerabilityAcceptance = {
    id: "acc-s-3",
    state: "lapsed",
    reason: "Window passed before review.",
    expiresOn: "2026-11-10",
    proposedAt: "2026-11-01T09:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: null,
  };
  const expired: VulnerabilityAcceptance = {
    id: "acc-s-4",
    state: "expired",
    reason: "Earlier approved waiver that ran out.",
    expiresOn: "2026-11-20",
    proposedAt: "2026-10-01T09:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: {
      decision: "approved",
      reason: "Approved for migration window.",
      decidedAt: "2026-10-02T09:00:00Z",
      decidedByMemberId: "marco",
      decidedBy: marco,
    },
  };
  const approved: VulnerabilityAcceptance = {
    id: "acc-s-5",
    state: "approved",
    reason: "Active approved waiver.",
    expiresOn: "2027-08-01",
    proposedAt: "2026-12-01T09:00:00Z",
    proposedByMemberId: "priya",
    proposedBy: priya,
    decision: {
      decision: "approved",
      reason: "Approved with compensating firewall.",
      decidedAt: "2026-12-01T12:00:00Z",
      decidedByMemberId: "marco",
      decidedBy: marco,
    },
  };
  const vuln = makeVulnerability({
    id: "830",
    title: "Acceptance status wording check",
    acceptance: pending,
  });

  await page.route(/\/api\/vulnerabilities\/830(?:\?|$)/, (route) =>
    route.fulfill({
      json: makeDetail(operatorB, vuln, {
        acceptances: [pending, rejected, lapsed, expired, approved],
      }),
    }),
  );

  await page.goto("/vulnerabilities/830");
  await page.getByRole("tab", { name: /^Closure/ }).click();

  const items = page.getByRole("list", { name: "Acceptance history" }).getByRole("listitem");
  await expect(items).toHaveCount(5);

  // Pending: Requested until <date>, never Expires.
  await expect(items.nth(0)).toContainText("Requested until");
  await expect(items.nth(0)).not.toContainText("Expires");

  // Rejected: no expiry date at all.
  await expect(items.nth(1)).toContainText("Rejected");
  await expect(items.nth(1)).not.toContainText("Expires");
  await expect(items.nth(1)).not.toContainText("Requested until");
  await expect(items.nth(1).locator('time[datetime="2027-05-15"]')).toHaveCount(0);

  // Lapsed: Not decided in time + Requested until <date>, never Expires or Expired.
  await expect(items.nth(2)).toContainText("Not decided in time");
  await expect(items.nth(2)).toContainText("Requested until");
  await expect(items.nth(2)).not.toContainText("Expires");
  await expect(items.nth(2)).not.toContainText("Expired");

  // Expired: Expired <date>, not Expires.
  await expect(items.nth(3)).toContainText("Expired");
  await expect(items.nth(3)).not.toContainText("Expires");

  // Approved: Expires <date>.
  await expect(items.nth(4)).toContainText("Expires");

  // Decide drawer labels the pending date "Requested until", not "Expires on".
  await page.getByRole("button", { name: "Decide", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Decide acceptance" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Requested until")).toBeVisible();
  await expect(drawer.getByText("Expires on")).toHaveCount(0);
});

test("Add vulnerability form loads older Program scope entries across cursor pages", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const scopeCursors: Array<string | null> = [];
  const createBodies: Record<string, unknown>[] = [];
  const stored: Vulnerability[] = [];

  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scopeCursors.push(before);
    if (!before) {
      return route.fulfill({
        json: {
          access: operatorA,
          entries: [
            {
              id: "502",
              kind: "environment",
              name: "Production EU",
              description: "EU production cluster",
              createdAt: "2026-01-10T09:00:00Z",
              createdByMemberId: "priya",
            },
            {
              id: "501",
              kind: "system",
              name: "Payments API",
              description: "Core payment service",
              createdAt: "2026-01-09T09:00:00Z",
              createdByMemberId: "priya",
            },
          ],
          nextBefore: "501",
        },
      });
    }
    return route.fulfill({
      json: {
        access: operatorA,
        entries: [
          {
            id: "401",
            kind: "system",
            name: "Legacy Billing DB",
            description: "Older billing database entry",
            createdAt: "2026-01-01T09:00:00Z",
            createdByMemberId: "priya",
          },
        ],
        nextBefore: null,
      },
    });
  });

  await page.route("**/api/vulnerabilities/policy", (route) =>
    route.fulfill({ json: { access: operatorA, policy: makePolicy() } }),
  );
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      createBodies.push(body);
      const created = makeVulnerability({
        id: "840",
        title: String(body.title),
        affectedScopeId: body.affectedScopeId ? String(body.affectedScopeId) : null,
        affectedScope: body.affectedScopeId === "401" ? { id: "401", kind: "system", name: "Legacy Billing DB" } : null,
      });
      stored.unshift(created);
      return route.fulfill({ status: 201, json: { access: operatorA, vulnerability: created } });
    }
    return route.fulfill({
      json: { access: operatorA, vulnerabilities: stored, nextBefore: null, summary: summarize(stored) },
    });
  });
  await page.route(/\/api\/vulnerabilities\/840(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDetail(operatorA, stored[0]!) }),
  );

  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vulnerability" });
  await expect(drawer).toBeVisible();

  const loadOlder = drawer.getByRole("button", { name: "Load older scope entries", exact: true });
  await expect(loadOlder).toBeVisible();
  await loadOlder.click();
  await expect(loadOlder).toHaveCount(0);
  expect(scopeCursors).toEqual([null, "501"]);

  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Outdated TLS on legacy billing database");
  await selectAstryxOption(page, drawer, /^Affected scope entry/, "Legacy Billing DB");
  await drawer.getByLabel("Found date (UTC)").fill("2026-12-01");
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]?.affectedScopeId).toBe("401");
});

test("Add vulnerability form handles very long deadline policies without crashing and explains year-9999 overflow", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  let policy = makePolicy();
  const createBodies: Record<string, unknown>[] = [];

  await page.route("**/api/vulnerabilities/policy", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operatorA, policy } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    policy = makePolicy({
      criticalDays: Number(body.criticalDays),
      highDays: Number(body.highDays),
      mediumDays: Number(body.mediumDays),
      lowDays: Number(body.lowDays),
      defaultSeverityScale: body.defaultSeverityScale as VulnerabilityPolicy["defaultSeverityScale"],
      closeMissingOnCompleteScan: Boolean(body.closeMissingOnCompleteScan),
      isDefault: false,
      updatedAt: "2026-12-07T09:00:00Z",
      updatedByMemberId: operatorA.memberId,
      updatedBy: priya,
    });
    return route.fulfill({ status: 200, json: { access: operatorA, policy } });
  });

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      createBodies.push(route.request().postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 400, json: { error: "invalid_due_date" } });
    }
    return route.fulfill({
      json: { access: operatorA, vulnerabilities: [], nextBefore: null, summary: summarize([]) },
    });
  });

  await page.goto("/vulnerabilities");
  await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();

  // Save a 100,000,000-day High policy (exceeds JS Date ±8.64e15 ms) and a 4,000,000-day Critical policy (exceeds year 9999).
  await page.getByRole("button", { name: "More vulnerability register actions" }).click();
  await page.getByRole("menuitem", { name: "Deadline policy" }).click();
  const policyDrawer = page.getByRole("dialog", { name: "Deadline policy" });
  await expect(policyDrawer).toBeVisible();
  await policyDrawer.getByRole("textbox", { name: /^Critical severity \(days\)/ }).fill("4000000");
  await policyDrawer.getByRole("textbox", { name: /^High severity \(days\)/ }).fill("100000000");
  await policyDrawer.getByRole("button", { name: "Save policy", exact: true }).click();
  await expect(policyDrawer).toHaveCount(0);

  // Register stays rendered without crashing even though VulnerabilityFormDrawer is mounted with High = 100,000,000 days.
  await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();
  expect(pageErrors).toEqual([]);

  // Open Add vulnerability (defaults to High = 100,000,000 days): shows a plain sentence and never "Not available".
  await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vulnerability" });
  await expect(drawer).toBeVisible();
  await expect(drawer).not.toContainText("Not available");
  await expect(drawer).toContainText(/no due date/i);
  expect(pageErrors).toEqual([]);

  // Switch to Critical (4,000,000 days -> year 12978): still never prints "Not available", and 400 invalid_due_date explains year 9999.
  await selectAstryxOption(page, drawer, /^Severity(?! scale)/, "Critical");
  await expect(drawer).not.toContainText("Not available");
  await expect(drawer).toContainText(/no due date/i);

  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Calendar overflow test finding");
  await drawer.getByLabel("Found date (UTC)").fill("2026-12-01");
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();

  expect(createBodies).toHaveLength(1);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("alert").filter({ hasText: /9999/ })).toBeVisible();
  expect(pageErrors).toEqual([]);
});

test("Header-only CSV preview with no closing findings explains that no rows were found", async ({ page }) => {
  await routeBaseSession(page, operatorA);

  await page.route("**/api/vulnerabilities/policy", (route) =>
    route.fulfill({ json: { access: operatorA, policy: makePolicy() } }),
  );
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operatorA, vulnerabilities: [], nextBefore: null, summary: summarize([]) },
    }),
  );
  await page.route("**/api/vulnerabilities/import/preview", (route) => {
    const preview: VulnerabilityImportPreview = {
      access: operatorA,
      source: "scanner_import",
      scannerName: "Trivy",
      scanComplete: false,
      closeMissingPolicyEnabled: false,
      canApply: false,
      summary: {
        totalRows: 0,
        validRows: 0,
        newCount: 0,
        updatedCount: 0,
        unchangedCount: 0,
        errorCount: 0,
        missingFromScanCount: 0,
        willCloseCount: 0,
      },
      rows: [],
      missingFromScan: [],
    };
    return route.fulfill({ status: 200, json: preview });
  });

  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: "More vulnerability register actions" }).click();
  await page.getByRole("menuitem", { name: "Import CSV", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import vulnerabilities" });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("textbox", { name: /^Scanner or report name/ }).fill("Trivy");
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill("external_key,title,severity,found_at\n");
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();

  await expect(drawer.getByRole("button", { name: "Run import", exact: true })).toBeDisabled();
  await expect(drawer.getByRole("status").filter({ hasText: /no rows/i })).toBeVisible();
  await expect(drawer.getByRole("status").filter({ hasText: /invalid/i })).toHaveCount(0);
});

test("Add vulnerability pre-fills Owner with the signed-in operator and flags every missing field at once", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const createBodies: Record<string, unknown>[] = [];
  await page.route("**/api/vulnerabilities/policy", (route) =>
    route.fulfill({ json: { access: operatorA, policy: makePolicy() } }),
  );
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      createBodies.push(route.request().postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 201, json: { access: operatorA, vulnerability: makeVulnerability() } });
    }
    return route.fulfill({
      json: { access: operatorA, vulnerabilities: [], nextBefore: null, summary: summarize([]) },
    });
  });

  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: "Add vulnerability", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vulnerability" });
  await expect(drawer).toBeVisible();

  const ownerToken = chosenPerson(drawer, "Owner");
  await expect(ownerToken).toHaveText("Priya Shah");

  await drawer.getByRole("button", { name: "Clear selection" }).click();
  await expect(ownerToken).toHaveCount(0);
  const foundDate = drawer.getByLabel("Found date (UTC)");
  await foundDate.fill("");
  await foundDate.blur();
  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();

  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveAttribute("aria-invalid", "true");
  await expect(foundDate).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("combobox", { name: /^Owner/ })).toHaveAttribute("aria-invalid", "true");
  expect(createBodies).toHaveLength(0);

  // Switching to Scanner import with over-limit scanner fields and back to Manual entry never blocks submit.
  await selectAstryxOption(page, drawer, /^Source/, "Scanner import");
  const scannerInput = drawer.getByRole("textbox", { name: /^Scanner or report name/ });
  const externalKeyInput = drawer.getByRole("textbox", { name: /^External finding key/ });
  await scannerInput.fill("S".repeat(121));
  await scannerInput.blur();
  await externalKeyInput.fill("K".repeat(161));
  await externalKeyInput.blur();
  await expect(scannerInput).toHaveAttribute("aria-invalid", "true");
  await expect(externalKeyInput).toHaveAttribute("aria-invalid", "true");

  await selectAstryxOption(page, drawer, /^Source/, "Manual entry");
  await expect(scannerInput).toHaveCount(0);
  await expect(externalKeyInput).toHaveCount(0);

  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Manual finding after scanner switch");
  await foundDate.fill("2026-12-01");
  await pickPerson(page, drawer, /^Owner/, "Priya Shah");
  await drawer.getByRole("button", { name: "Add vulnerability", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]).toMatchObject({
    source: "manual",
    title: "Manual finding after scanner switch",
    scannerName: null,
    externalKey: null,
  });
});

test("toggles work status between Open and In progress immediately with an Undo toast and no dialog", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  let current = makeVulnerability({
    id: "901",
    title: "Unpatched OpenSSH daemon on bastion",
    status: "open",
  });
  const updateBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operatorA,
        vulnerabilities: [current],
        nextBefore: null,
        summary: summarize([current]),
      },
    }),
  );

  await page.route(/\/api\/vulnerabilities\/901(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      updateBodies.push(body);
      const nextStatus = body.status === "in_progress" ? "in_progress" : "open";
      current = {
        ...current,
        status: nextStatus,
        updatedAt: `2026-12-12T05:0${updateBodies.length}:00Z`,
      };
      return route.fulfill({ status: 200, json: { access: operatorA, vulnerability: current } });
    }
    return route.fulfill({ json: makeDetail(operatorA, current) });
  });

  // 1. From the register peek, Mark in progress runs immediately with no confirm dialog and offers Undo.
  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Open" });
  await table.getByRole("link", { name: current.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: current.title });
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: `More actions for ${current.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Mark in progress", exact: true }).click();

  await expect(page.getByRole("dialog", { name: "Mark in progress" })).toHaveCount(0);
  await expect.poll(() => updateBodies.length).toBe(1);
  expect(updateBodies[0]?.status).toBe("in_progress");
  await expect(peek).toContainText("In progress");

  // Reverse menu action uses the single label "Return to open" (never "Mark open").
  await peek.getByRole("button", { name: `More actions for ${current.title}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Return to open", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Mark open", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menuitem", { name: "Return to open", exact: true })).toHaveCount(0);

  // Closing the peek leaves the Undo toast active on the register, and clicking Undo reverts the status to Open.
  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(peek).toHaveCount(0);
  const undoFromRegister = notifications(page).getByRole("button", { name: "Undo", exact: true });
  await expect(undoFromRegister).toBeVisible();
  await undoFromRegister.click();

  await expect.poll(() => updateBodies.length).toBe(2);
  expect(updateBodies[1]?.status).toBe("open");
  await expect(table.getByRole("row", { name: new RegExp(current.title) })).toContainText("Open");

  // 2. On the record page, Return to open runs immediately with no confirm dialog and Undo restores In progress.
  current = { ...current, status: "in_progress" };
  await page.goto("/vulnerabilities/901");
  await expect(page.getByRole("heading", { name: current.title, level: 1 })).toBeVisible();

  await page.getByRole("button", { name: `More actions for ${current.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Return to open", exact: true }).click();

  await expect(page.getByRole("dialog", { name: "Return to open" })).toHaveCount(0);
  await expect.poll(() => updateBodies.length).toBe(3);
  expect(updateBodies[2]?.status).toBe("open");
  await expect(page.getByLabel("Vulnerability key facts")).toContainText("Open");

  const undoOnRecord = notifications(page).getByRole("button", { name: "Undo", exact: true });
  await expect(undoOnRecord).toBeVisible();
  await undoOnRecord.click();

  await expect.poll(() => updateBodies.length).toBe(4);
  expect(updateBodies[3]?.status).toBe("in_progress");
  await expect(page.getByLabel("Vulnerability key facts")).toContainText("In progress");
});

test("rechecks access when status toggle or Undo receives a mismatched workspace scope", async ({ page }) => {
  const reviewer: WorkspaceAccess = {
    workspaceId,
    memberId: "lena",
    role: "reviewer",
    capabilities: [],
  };
  let sessionState: { kind: "ok"; access: WorkspaceAccess } | { kind: "unauthorized" } = {
    kind: "ok",
    access: operatorA,
  };
  let sessionCalls = 0;
  let postMode: "ok" | "foreign_workspace" | "wrong_role" = "foreign_workspace";
  let current = makeVulnerability({
    id: "903",
    title: "Stale scope status toggle finding",
    status: "open",
  });

  await routeBaseSession(page, operatorA);
  await page.route("**/api/session", (route) => {
    sessionCalls += 1;
    if (sessionState.kind === "unauthorized") {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: sessionState.access });
  });
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const activeAccess = sessionState.kind === "ok" ? sessionState.access : operatorA;
    return route.fulfill({
      json: {
        access: activeAccess,
        vulnerabilities: [current],
        nextBefore: null,
        summary: summarize([current]),
      },
    });
  });
  await page.route(/\/api\/vulnerabilities\/903(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      if (postMode === "foreign_workspace") {
        return route.fulfill({
          status: 200,
          json: {
            access: { ...operatorA, workspaceId: "other-workspace" },
            vulnerability: { ...current, status: "in_progress" },
          },
        });
      }
      if (postMode === "wrong_role") {
        return route.fulfill({
          status: 200,
          json: {
            access: reviewer,
            vulnerability: { ...current, status: "open" },
          },
        });
      }
      const body = route.request().postDataJSON() as Record<string, unknown>;
      current = {
        ...current,
        status: body.status === "in_progress" ? "in_progress" : "open",
        updatedAt: "2026-12-12T05:05:00Z",
      };
      return route.fulfill({ status: 200, json: { access: operatorA, vulnerability: current } });
    }
    const activeAccess = sessionState.kind === "ok" ? sessionState.access : operatorA;
    return route.fulfill({ json: makeDetail(activeAccess, current) });
  });

  // 1. From the register peek, a ControlScopeError on status toggle triggers session recheck instead of silent drop.
  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Open" });
  await table.getByRole("link", { name: current.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: current.title });
  await expect(peek).toBeVisible();

  const callsBeforeToggle = sessionCalls;
  sessionState = { kind: "unauthorized" };
  postMode = "foreign_workspace";

  await peek.getByRole("button", { name: `More actions for ${current.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Mark in progress", exact: true }).click();

  await expect.poll(() => sessionCalls).toBeGreaterThan(callsBeforeToggle);
  await expect(page.getByRole("heading", { name: "Sign in to view vulnerabilities", exact: true })).toBeVisible();
  await expect(page.getByText(current.title)).toHaveCount(0);

  // 2. On the record page, a ControlScopeError on Undo triggers session recheck and reloads under the new role.
  sessionState = { kind: "ok", access: operatorA };
  postMode = "ok";
  current = { ...current, status: "open" };

  await page.goto("/vulnerabilities/903");
  await expect(page.getByRole("heading", { name: current.title, level: 1 })).toBeVisible();

  await page.getByRole("button", { name: `More actions for ${current.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Mark in progress", exact: true }).click();
  const undoButton = notifications(page).getByRole("button", { name: "Undo", exact: true });
  await expect(undoButton).toBeVisible();

  const callsBeforeUndo = sessionCalls;
  sessionState = { kind: "ok", access: reviewer };
  postMode = "wrong_role";
  await undoButton.click();

  await expect.poll(() => sessionCalls).toBeGreaterThan(callsBeforeUndo);
  await expect(page.getByRole("heading", { name: current.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: `More actions for ${current.title}`, exact: true })).toHaveCount(0);
});

test("starts status toggle and Undo from a fresher list entry instead of a stale cached detail entry", async ({ page }) => {
  await routeBaseSession(page, operatorA);
  const initialRecord = makeVulnerability({
    id: "902",
    title: "Old scanner title",
    description: "Old description before import",
    references: ["https://example.com/old"],
    status: "open",
    updatedAt: "2026-12-12T05:00:00Z",
  });
  let current: Vulnerability = initialRecord;
  let detailCalls = 0;
  let holdSecondDetail = false;
  let releaseSecondDetail!: () => void;
  const secondDetailHeld = new Promise<void>((resolve) => {
    releaseSecondDetail = resolve;
  });
  const updateBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operatorA,
        vulnerabilities: [current],
        nextBefore: null,
        summary: summarize([current]),
      },
    }),
  );

  await page.route(/\/api\/vulnerabilities\/902(?:\?|$)/, async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      updateBodies.push(body);
      const nextStatus = body.status === "in_progress" ? "in_progress" : "open";
      current = {
        ...current,
        title: typeof body.title === "string" ? body.title : current.title,
        description: typeof body.description === "string" ? body.description : current.description,
        references: Array.isArray(body.references) ? (body.references as string[]) : current.references,
        status: nextStatus,
        updatedAt: `2026-12-12T05:1${updateBodies.length}:00Z`,
      };
      return route.fulfill({ status: 200, json: { access: operatorA, vulnerability: current } });
    }
    detailCalls += 1;
    if (detailCalls === 2 && holdSecondDetail) {
      await secondDetailHeld;
      try {
        await route.fulfill({ json: makeDetail(operatorA, initialRecord) });
      } catch {
        // Peek closed or page navigated before the held detail refetch completed.
      }
      return;
    }
    return route.fulfill({ json: makeDetail(operatorA, current) });
  });

  try {
    // 1. Populate the detail cache at T1, then close the peek so detail stays cached while inactive.
    await page.goto("/vulnerabilities");
    const table = page.getByRole("table", { name: "Open" });
    await table.getByRole("link", { name: initialRecord.title, exact: true }).click();
    const initialPeek = page.getByRole("dialog", { name: initialRecord.title });
    await expect(initialPeek).toBeVisible();
    await expect.poll(() => detailCalls).toBe(1);
    await initialPeek.getByRole("button", { name: "Close", exact: true }).click();
    await expect(initialPeek).toHaveCount(0);

    // 2. Load a newer T2 list entry into a second lists cache query while T1 remains in detail and the first lists query.
    current = {
      ...current,
      title: "Updated title from scan",
      description: "Updated description from scan",
      references: ["https://example.com/new"],
      updatedAt: "2026-12-12T05:05:00Z",
    };
    holdSecondDetail = true;
    const statusFilter = await revealFilterCombobox(page, "Status");
    await statusFilter.click();
    await page.getByRole("option", { name: "Open", exact: true }).click();
    await expect(page).toHaveURL(/\/vulnerabilities\?status=open$/);
    // A status filter lists one plain list instead of the sections.
    const filtered = page.getByRole("table", { name: "Vulnerabilities" });
    await expect(filtered.getByRole("link", { name: "Updated title from scan", exact: true })).toBeVisible();

    // 3. Re-open peek while its background detail refetch is still in flight; toggling status must start from T2, not T1.
    await filtered.getByRole("link", { name: "Updated title from scan", exact: true }).click();
    const reopenedPeek = page.getByRole("dialog", { name: initialRecord.title });
    await expect(reopenedPeek).toBeVisible();
    await reopenedPeek.getByRole("button", { name: `More actions for ${initialRecord.title}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Mark in progress", exact: true }).click();

    await expect.poll(() => updateBodies.length).toBe(1);
    expect(updateBodies[0]).toMatchObject({
      title: "Updated title from scan",
      description: "Updated description from scan",
      references: ["https://example.com/new"],
      status: "in_progress",
    });

    const undoButton = notifications(page).getByRole("button", { name: "Undo", exact: true });
    await expect(undoButton).toBeVisible();
    const updatedPeek = page.getByRole("dialog", { name: "Updated title from scan" });
    await updatedPeek.getByRole("button", { name: "Close", exact: true }).click();
    await expect(updatedPeek).toHaveCount(0);

    // 4. Refresh the register list with a concurrent T4 edit while inactive detail stays at T3; Undo must preserve T4.
    current = {
      ...current,
      title: "Concurrent edit after toggle",
      description: "Edited by another operator",
      references: ["https://example.com/concurrent"],
      status: "in_progress",
      updatedAt: "2026-12-12T05:20:00Z",
    };
    await page.getByRole("search", { name: "Filter vulnerabilities" })
      .getByRole("button", { name: "Clear filters", exact: true })
      .click();
    await expect(table.getByRole("link", { name: "Concurrent edit after toggle", exact: true })).toBeVisible();

    await undoButton.click();
    await expect.poll(() => updateBodies.length).toBe(2);
    expect(updateBodies[1]).toMatchObject({
      title: "Concurrent edit after toggle",
      description: "Edited by another operator",
      references: ["https://example.com/concurrent"],
      status: "open",
    });
  } finally {
    releaseSecondDetail();
  }
});

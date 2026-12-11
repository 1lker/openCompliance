import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Iso27001SoaHeader } from "../src/iso27001-isms/transport";
import type { Risk as DecodedRisk, RiskException } from "../src/risk-register/transport";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity, scopeRegisterEntry } from "./support/engagementAssurance";
import { policyCandidate } from "./support/evidenceCandidates";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Risk = Omit<DecodedRisk, "exceptions" | "acceptance" | "ownerAcceptance"> & {
  exceptions?: RiskException[];
  acceptance?: DecodedRisk["acceptance"];
  ownerAcceptance?: DecodedRisk["ownerAcceptance"];
};

type ScopeFailureKind = "404" | "malformed";

const operator = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
} satisfies WorkspaceAccess;

const priya = person(operator.memberId, "Priya Shah");
const engagementId = "eng-iso-1";

const draftEngagement = {
  id: engagementId,
  workspaceId: operator.workspaceId,
  title: "ISO 27001 Stage 1 Audit",
  ...releasedTeam,
  state: "draft" as const,
  releasedAt: null,
  assuranceType: "iso27001_stage1",
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress",
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-12-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
};

const sampleRisk: Risk = {
  id: "29",
  title: "Restore job can miss its window",
  riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  scopeEntries: [],
  likelihood: null,
  impact: null,
  treatment: null,
  createdAt: "2026-12-01T10:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-12-01T10:00:00Z",
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
};

const scopePage1Entry = scopeRegisterEntry({
  id: "20",
  name: "Payments platform",
  description: "Processes customer card payments.",
});

const scopePage2Entry = {
  ...scopeRegisterEntry({
    id: "19",
    name: "EU production cluster",
    description: "Hosts primary production workloads.",
  }),
  kind: "environment" as const,
};

function approvedSoaHeader(id: string, versionNumber: number, title: string): Iso27001SoaHeader {
  return {
    id,
    versionNumber,
    status: "approved",
    title,
    edition: "2022",
    revision: 1,
    applicableCount: 93,
    excludedCount: 0,
    missingJustificationCount: 0,
    implementedCount: 93,
    inProgressCount: 0,
    notImplementedCount: 0,
    unlinkedApplicableCount: 0,
    createdAt: `2026-12-0${versionNumber}T09:00:00Z`,
    createdByMemberId: operator.memberId,
    createdBy: priya,
    updatedAt: `2026-12-0${versionNumber}T10:00:00Z`,
    updatedByMemberId: operator.memberId,
    updatedBy: priya,
    approvedAt: `2026-12-0${versionNumber}T10:30:00Z`,
    approvedByMemberId: operator.memberId,
    approvedBy: priya,
    singleOperator: false,
    approvalNote: `Approved version ${versionNumber}.`,
    contentDigest: versionNumber === 2 ? "e".repeat(64) : "a".repeat(64),
    seededFromAdopted: versionNumber === 1,
  };
}

const soaV2 = approvedSoaHeader("10", 2, "Stage 1 SoA v2");
const soaV1 = approvedSoaHeader("9", 1, "Stage 1 SoA v1");

/** Lets pending React passive effects, microtasks, and macrotasks settle so any spurious refetch runs. */
async function settlePassiveEffects(page: Page) {
  await page.evaluate(() => new Promise<void>((resolve) => {
    setTimeout(() => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    }, 200);
  }));
}

/** Expands the SelectionTray when folded so its list items can be checked without pinning count copy. */
async function revealTrayItems(scope: Locator) {
  const tray = scope.getByRole("region", { name: "Selected items", exact: true });
  const expand = tray.locator('button[aria-expanded="false"]');
  if ((await expand.count()) > 0) await expand.click();
  return tray;
}

async function mockSession(page: Page, onSession?: () => void) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    onSession?.();
    return route.fulfill({ json: operator });
  });
}

async function mockDraftEngagementShell(page: Page, onSession?: () => void) {
  await mockSession(page, onSession);
  await routeContinuity(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, engagements: [draftEngagement], nextAfter: null } }));
  await page.route(`**/api/audit-engagements/${engagementId}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement: draftEngagement,
        selections: [],
        reviewers: [],
      },
    }));
  await page.route(`**/api/audit-engagements/${engagementId}/feedback*`, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  await page.route(`**/api/audit-engagements/${engagementId}/exports*`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        signingConfigured: false,
        signingFingerprint: null,
        exports: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/members*", (route) =>
    route.fulfill({ json: { access: operator, signInMethod: "accessCode", members: [], nextAfter: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route("**/api/audit-engagements/period-preview", (route) => {
    const body = route.request().postDataJSON() as { records?: Array<Record<string, unknown>> };
    return route.fulfill({
      json: {
        access: operator,
        records: (body.records ?? []).map((record) => ({
          record,
          status: "in_period",
          governingDate: "2026-06-01",
          governingDateKind: "in_force",
        })),
      },
    });
  });
}

for (const failureKind of ["404", "malformed"] as const satisfies readonly ScopeFailureKind[]) {
  test(`AddEvidenceDrawer ISO 27001 SoA picker does not re-read page 1 after page-2 ${failureKind} and recovers cleanly when reopened`, async ({ page }) => {
    let soaPage1Reads = 0;
    let soaPage2Reads = 0;
    let page2Mode: ScopeFailureKind | "valid" = failureKind;

    await mockDraftEngagementShell(page);
    await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, snapshots: [], nextBefore: null } }));
    await page.route(/\/api\/audit-engagements\/evidence-candidates(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, items: [], nextCursor: null } }));
    await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      if (!before) {
        soaPage1Reads += 1;
        return route.fulfill({ json: { access: operator, versions: [soaV2], nextBefore: "10" } });
      }
      if (before === "10") {
        soaPage2Reads += 1;
        if (page2Mode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
        if (page2Mode === "malformed") {
          return route.fulfill({ json: { access: operator, versions: "bad", nextBefore: null } });
        }
        return route.fulfill({ json: { access: operator, versions: [soaV1], nextBefore: null } });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });

    await page.goto(`/audit-engagements?engagement=${engagementId}&section=evidence`);
    const openAddEvidence = page
      .getByRole("region", { name: /^Selected evidence/ })
      .getByRole("button", { name: "Add evidence", exact: true });
    await openAddEvidence.click();

    const drawer = page.getByRole("dialog", { name: "Add evidence", exact: true });
    await expect(drawer).toBeVisible();
    await drawer.getByRole("button", { name: "Browse ISO 27001 records", exact: true }).click();

    const isoSection = drawer.getByRole("region", {
      name: "ISO 27001 Statement of Applicability and risk snapshots",
      exact: true,
    });
    const alert = isoSection.getByRole("alert");
    await expect(alert).toBeVisible();
    await expect(isoSection.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
    const soaCombo = isoSection.getByRole("combobox", { name: /^Approved ISO 27001 Statement of Applicability/ });
    await expect(soaCombo).toBeDisabled();

    await settlePassiveEffects(page);
    expect(soaPage1Reads).toBe(1);
    expect(soaPage2Reads).toBe(1);

    // Close drawer, switch to 2 valid pages, reopen, and verify both pages load and selection works.
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(drawer).toHaveCount(0);

    page2Mode = "valid";
    await openAddEvidence.click();
    await expect(drawer).toBeVisible();
    await drawer.getByRole("button", { name: "Browse ISO 27001 records", exact: true }).click();

    await expect(soaCombo).toBeEnabled();
    await expect(isoSection.getByRole("alert")).toHaveCount(0);
    expect(soaPage1Reads).toBe(2);
    expect(soaPage2Reads).toBe(2);

    await soaCombo.click();
    await expect(page.getByRole("option", { name: /Stage 1 SoA v2/ })).toBeVisible();
    await page.getByRole("option", { name: /Stage 1 SoA v1/ }).click();

    const tray = await revealTrayItems(drawer);
    await expect(tray.getByRole("listitem").filter({ hasText: "Stage 1 SoA v1" })).toBeVisible();
  });
}

for (const failureKind of ["404", "malformed"] as const satisfies readonly ScopeFailureKind[]) {
  test(`RiskRegister does not re-read page 1 after manual older-page ${failureKind}`, async ({ page }) => {
    let riskPage1Reads = 0;
    let riskPage2Reads = 0;

    await mockSession(page);
    await page.route("**/api/workspace/members*", (route) =>
      route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
    await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      if (!before) {
        riskPage1Reads += 1;
        return route.fulfill({ json: { access: operator, risks: [sampleRisk], nextBefore: sampleRisk.id } });
      }
      if (before === sampleRisk.id) {
        riskPage2Reads += 1;
        if (failureKind === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({ json: { access: operator, risks: "bad", nextBefore: null } });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });

    await page.goto("/risk-register");
    const table = page.getByRole("table", { name: "Recorded risks" });
    await expect(table).toContainText(sampleRisk.title);
    expect(riskPage1Reads).toBe(1);

    await page.getByRole("button", { name: "Load older risks", exact: true }).click();
    await expect(page.getByRole("heading", { level: 2, name: "Risk register unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Recheck access", exact: true })).toBeVisible();
    await expect(table).toHaveCount(0);

    await settlePassiveEffects(page);
    expect(riskPage1Reads).toBe(1);
    expect(riskPage2Reads).toBe(1);
  });
}

test("ScopeEntryPicker pages normally in RiskForm and keeps a page-2 selection in the tray", async ({ page }) => {
  let scopePage1Reads = 0;
  let scopePage2Reads = 0;

  await mockSession(page);
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [sampleRisk], nextBefore: null } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (!before) {
      scopePage1Reads += 1;
      return route.fulfill({ json: { access: operator, entries: [scopePage1Entry], nextBefore: scopePage1Entry.id } });
    }
    if (before === scopePage1Entry.id) {
      scopePage2Reads += 1;
      return route.fulfill({ json: { access: operator, entries: [scopePage2Entry], nextBefore: null } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/risk-register");
  await page.getByRole("button", { name: "Add risk", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add risk", exact: true });
  await expect(dialog).toBeVisible();

  await dialog.getByRole("button", { name: "Choose scope entries", exact: true }).click();
  const pickerRegion = dialog.getByRole("region", { name: "Choose scope entries", exact: true });
  await expect(pickerRegion.getByRole("checkbox", { name: scopePage1Entry.name, exact: true })).toBeVisible();
  expect(scopePage1Reads).toBe(1);

  await pickerRegion.getByRole("button", { name: "Load more scope entries", exact: true }).click();
  const page2Checkbox = pickerRegion.getByRole("checkbox", { name: scopePage2Entry.name, exact: true });
  await expect(page2Checkbox).toBeVisible();
  expect(scopePage2Reads).toBe(1);

  await page2Checkbox.check();
  await expect(page2Checkbox).toBeChecked();
  const tray = await revealTrayItems(dialog);
  await expect(tray.getByRole("listitem").filter({ hasText: scopePage2Entry.name })).toBeVisible();
  expect(scopePage1Reads).toBe(1);
  expect(scopePage2Reads).toBe(1);
});

for (const failureKind of ["404", "malformed"] as const satisfies readonly ScopeFailureKind[]) {
  test(`CreateEngagementForm ScopeEntryPicker does not re-read page 1 after page-2 ${failureKind}`, async ({ page }) => {
    let sessionReads = 0;
    let scopePage1Reads = 0;
    let scopePage2Reads = 0;

    await mockSession(page, () => {
      sessionReads += 1;
    });
    await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));
    await page.route("**/api/members*", (route) =>
      route.fulfill({ json: { access: operator, signInMethod: "accessCode", members: [], nextAfter: null } }));
    await page.route("**/api/workspace/members*", (route) =>
      route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, packs: [], nextBefore: null } }));
    await page.route(/\/api\/audit-engagements\/evidence-candidates(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, items: [], nextCursor: null } }));
    await page.route("**/api/external-findings*", (route) =>
      route.fulfill({ json: { findings: [], nextAfter: null } }));
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      if (!before) {
        scopePage1Reads += 1;
        return route.fulfill({ json: { access: operator, entries: [scopePage1Entry], nextBefore: scopePage1Entry.id } });
      }
      if (before === scopePage1Entry.id) {
        scopePage2Reads += 1;
        if (failureKind === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({ json: { access: operator, entries: "bad", nextBefore: null } });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });

    await page.goto("/audit-engagements");
    await page.getByRole("button", { name: "New engagement", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Create audit engagement", exact: true });
    await expect(dialog).toBeVisible();

    await dialog.getByRole("button", { name: "Choose scope entries", exact: true }).click();
    const pickerRegion = dialog.getByRole("region", { name: "Choose scope entries", exact: true });
    await expect(pickerRegion.getByRole("checkbox", { name: scopePage1Entry.name, exact: true })).toBeVisible();
    expect(scopePage1Reads).toBe(1);

    const loadMore = pickerRegion.getByRole("button", { name: "Load more scope entries", exact: true });
    const sessionReadsBefore = sessionReads;
    await loadMore.click();

    if (failureKind === "404") {
      await expect(dialog).toBeVisible();
      const alert = pickerRegion.getByRole("alert");
      await expect(alert).toBeVisible();
      await expect(pickerRegion.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
      await expect(pickerRegion.getByRole("table")).toHaveCount(0);
      await expect(pickerRegion.getByRole("checkbox")).toHaveCount(0);
      await expect(loadMore).toHaveCount(0);
    } else {
      await expect(dialog).toHaveCount(0);
      await expect.poll(() => sessionReads).toBeGreaterThan(sessionReadsBefore);
      await expect(page.getByRole("button", { name: "New engagement", exact: true })).toBeVisible();
    }

    await settlePassiveEffects(page);
    expect(scopePage1Reads).toBe(1);
    expect(scopePage2Reads).toBe(1);
  });
}

for (const failureKind of ["404", "malformed"] as const satisfies readonly ScopeFailureKind[]) {
  test(`RiskForm ScopeEntryPicker page-2 ${failureKind} withdraws picker and risk register without re-reading page 1 of either`, async ({ page }) => {
    let riskPage1Reads = 0;
    let scopePage1Reads = 0;
    let scopePage2Reads = 0;

    await mockSession(page);
    await page.route("**/api/workspace/members*", (route) =>
      route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
    await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      if (!before) {
        riskPage1Reads += 1;
        return route.fulfill({ json: { access: operator, risks: [sampleRisk], nextBefore: null } });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      if (!before) {
        scopePage1Reads += 1;
        return route.fulfill({ json: { access: operator, entries: [scopePage1Entry], nextBefore: scopePage1Entry.id } });
      }
      if (before === scopePage1Entry.id) {
        scopePage2Reads += 1;
        if (failureKind === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({ json: { access: operator, entries: "bad", nextBefore: null } });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });

    await page.goto("/risk-register");
    const table = page.getByRole("table", { name: "Recorded risks" });
    await expect(table).toContainText(sampleRisk.title);
    expect(riskPage1Reads).toBe(1);

    await page.getByRole("button", { name: "Add risk", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Add risk", exact: true });
    await expect(dialog).toBeVisible();

    await dialog.getByRole("button", { name: "Choose scope entries", exact: true }).click();
    const pickerRegion = dialog.getByRole("region", { name: "Choose scope entries", exact: true });
    await expect(pickerRegion.getByRole("checkbox", { name: scopePage1Entry.name, exact: true })).toBeVisible();
    expect(scopePage1Reads).toBe(1);

    await pickerRegion.getByRole("button", { name: "Load more scope entries", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 2, name: "Risk register unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Recheck access", exact: true })).toBeVisible();
    await expect(table).toHaveCount(0);

    await settlePassiveEffects(page);
    expect(scopePage1Reads).toBe(1);
    expect(scopePage2Reads).toBe(1);
    expect(riskPage1Reads).toBe(1);
  });
}

for (const failureKind of ["404", "malformed"] as const satisfies readonly ScopeFailureKind[]) {
  test(`AddEvidenceDrawer evidence candidates picker does not re-read page 1 after page-2 ${failureKind}`, async ({ page }) => {
    let sessionReads = 0;
    let candidatePage1Reads = 0;
    let candidatePage2Reads = 0;

    const firstCandidate = policyCandidate({
      id: "7",
      title: "Information Security Policy",
      lastPublishedAt: "2026-06-15T10:00:00Z",
      effectiveFrom: "2026-06-01",
    });

    await mockDraftEngagementShell(page, () => {
      sessionReads += 1;
    });
    await page.route(/\/api\/audit-engagements\/evidence-candidates(?:\?|$)/, (route) => {
      const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
      if (!afterKey) {
        candidatePage1Reads += 1;
        return route.fulfill({
          json: {
            access: operator,
            items: [firstCandidate],
            nextCursor: {
              sortAt: firstCandidate.sortAt,
              kind: firstCandidate.detail.kind,
              key: firstCandidate.key,
            },
          },
        });
      }
      candidatePage2Reads += 1;
      if (failureKind === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
      return route.fulfill({ json: { access: operator, items: "bad", nextCursor: null } });
    });

    await page.goto(`/audit-engagements?engagement=${engagementId}&section=evidence`);
    await page
      .getByRole("region", { name: /^Selected evidence/ })
      .getByRole("button", { name: "Add evidence", exact: true })
      .click();

    const drawer = page.getByRole("dialog", { name: "Add evidence", exact: true });
    await expect(drawer).toBeVisible();
    const pickerRegion = drawer.getByRole("region", { name: "Choose evidence records", exact: true });
    await expect(pickerRegion.getByRole("checkbox", { name: firstCandidate.title, exact: true })).toBeVisible();
    expect(candidatePage1Reads).toBe(1);

    const loadMore = pickerRegion.getByRole("button", { name: "Load more evidence records", exact: true });
    const sessionReadsBefore = sessionReads;
    await loadMore.click();

    if (failureKind === "404") {
      await expect(drawer).toBeVisible();
      const alert = pickerRegion.getByRole("alert");
      await expect(alert).toBeVisible();
      await expect(pickerRegion.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
      await expect(pickerRegion.getByRole("table")).toHaveCount(0);
      await expect(pickerRegion.getByRole("checkbox")).toHaveCount(0);
      await expect(loadMore).toHaveCount(0);
    } else {
      await expect(drawer).toHaveCount(0);
      await expect.poll(() => sessionReads).toBeGreaterThan(sessionReadsBefore);
      await expect(page.getByRole("heading", { level: 1, name: draftEngagement.title })).toBeVisible();
    }

    await settlePassiveEffects(page);
    expect(candidatePage1Reads).toBe(1);
    expect(candidatePage2Reads).toBe(1);
  });
}

test("remounting evidence candidates picker on the same session with a cached 403 stays withdrawn without re-reading page 1", async ({ page }) => {
  let candidatePage1Reads = 0;
  let candidatePage2Reads = 0;

  const firstCandidate = policyCandidate({
    id: "7",
    title: "Information Security Policy",
    lastPublishedAt: "2026-06-15T10:00:00Z",
    effectiveFrom: "2026-06-01",
  });

  await mockSession(page);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));
  await page.route("**/api/members*", (route) =>
    route.fulfill({ json: { access: operator, signInMethod: "accessCode", members: [], nextAfter: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [], nextBefore: null } }));
  await page.route("**/api/external-findings*", (route) =>
    route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route("**/api/audit-engagements/period-preview", (route) => {
    const body = route.request().postDataJSON() as { records?: Array<Record<string, unknown>> };
    return route.fulfill({
      json: {
        access: operator,
        records: (body.records ?? []).map((record) => ({
          record,
          status: "in_period",
          governingDate: "2026-06-01",
          governingDateKind: "in_force",
        })),
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/evidence-candidates(?:\?|$)/, (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    if (!afterKey) {
      candidatePage1Reads += 1;
      return route.fulfill({
        json: {
          access: operator,
          items: [firstCandidate],
          nextCursor: {
            sortAt: firstCandidate.sortAt,
            kind: firstCandidate.detail.kind,
            key: firstCandidate.key,
          },
        },
      });
    }
    candidatePage2Reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/audit-engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Create audit engagement", exact: true });
  await expect(dialog).toBeVisible();

  const pickerRegion = dialog.getByRole("region", { name: "Choose evidence records", exact: true });
  await expect(pickerRegion.getByRole("checkbox", { name: firstCandidate.title, exact: true })).toBeVisible();
  expect(candidatePage1Reads).toBe(1);

  await pickerRegion.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();

  // Navigate away and back within the same SPA session so QueryCache still holds the 403 error.
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("link", { name: "Risks", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Risks", exact: true })).toBeVisible();
  await nav.getByRole("link", { name: "Audits", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Audit engagements", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(pickerRegion.getByRole("alert")).toBeVisible();
  await expect(pickerRegion.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(pickerRegion.getByRole("table")).toHaveCount(0);
  await expect(pickerRegion.getByRole("checkbox")).toHaveCount(0);

  await settlePassiveEffects(page);
  expect(candidatePage1Reads).toBe(1);
  expect(candidatePage2Reads).toBe(1);
});

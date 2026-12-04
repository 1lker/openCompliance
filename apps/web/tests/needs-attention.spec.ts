import { expect, test, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { AttentionRow, NeedsAttention } from "../src/needs-attention/transport";
import {
  deriveOperatorWorkflowStages,
  type WorkflowDerivationInput,
} from "../src/overview-workflow/workflowState";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

const access: WorkspaceAccess = { workspaceId: "attention-fixture", memberId: "ops-lead", role: "operator" };

const overview: Overview = {
  access,
  total: 1,
  passed: 1,
  failed: 0,
  insufficientEvidence: 0,
  tenantCount: 0, repositoryCount: 1,
  latestCheckedAt: "2026-12-03T09:00:00Z",
  recentChecks: [
    { id: "chk-1", title: "Change approval", repository: "acme/core", checkedAt: "2026-12-03T09:00:00Z", status: "passed" },
  ],
};

const emptyGroup = { total: 0, partial: false, rows: [] };

const ownerNames: Record<string, string> = {
  "ops-lead": "Priya Shah",
  "retired-platform-owner-with-a-very-long-member-identifier": "Maximiliana Oyelaran-Featherstonehaugh",
};

function row(overrides: Partial<AttentionRow>) {
  const ownerMemberId = overrides.ownerMemberId === undefined ? "ops-lead" : overrides.ownerMemberId;
  return {
    owner: ownerMemberId === null ? null : person(ownerMemberId, ownerNames[ownerMemberId] ?? "", overrides.ownerActive ?? true),
    recordKind: "control" as const,
    id: "701",
    label: "Production change approval",
    ownerMemberId: "ops-lead",
    ownerActive: true,
    since: null,
    checkId: null,
    evidenceRevisionDigest: null,
    revision: 2,
    scopeEntries: [],
    ...overrides,
  };
}

function attention(groups: Partial<NeedsAttention["groups"]> = {}): NeedsAttention {
  return {
    access,
    asOf: "2026-12-03T09:15:00.123456Z",
    groups: {
      overdueReviews: emptyGroup,
      expiredExceptions: emptyGroup,
      overdueRemediations: emptyGroup,
      missingOwners: emptyGroup,
      scopeEvidenceGaps: emptyGroup,
      policyReviews: emptyGroup,
      auditorFollowUps: emptyGroup,
      vendorReviewsOverdue: emptyGroup,
      vendorReviewsDueSoon: emptyGroup,
      vendorCertificatesExpired: emptyGroup,
      vendorCertificatesExpiring: emptyGroup,
      ...groups,
    },
  };
}

const longOwner = "retired-platform-owner-with-a-very-long-member-identifier";
const longTitle = "Quarterly independent production change approval review for the settlement platform and every regional ledger";

const populated = attention({
  overdueReviews: {
    total: 31,
    partial: true,
    rows: [
      row({ since: "2026-12-02", scopeEntries: [{ id: "501", name: "Settlement core" }] }),
      ...Array.from({ length: 29 }, (_, index) => row({ id: String(800 + index), label: `Review fixture ${index}`, since: "2026-12-01" })),
    ],
  },
  expiredExceptions: {
    total: 1,
    partial: false,
    rows: [
      row({
        recordKind: "exception",
        id: "41",
        label: "Branch protection",
        since: "2026-12-02T08:00:00Z",
        checkId: "chk-failed-101",
        evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
        revision: null,
      }),
    ],
  },
  overdueRemediations: {
    total: 3,
    partial: false,
    rows: [
      row({ recordKind: "remediation", id: "51", label: "Super admin 2-Step Verification", since: "2026-11-28",
        checkId: "google-directory-2sv-run-2", sourceKind: "connector_check", sourceId: "google-directory-2sv-run-2",
        revision: null }),
      row({ recordKind: "remediation", id: "52", label: "Vendor penetration test finding", since: "2026-11-27",
        checkId: null, sourceKind: "external_finding", sourceId: "77", revision: null }),
      row({ recordKind: "remediation", id: "53", label: "No breach notice window in the contract", since: "2026-11-26",
        checkId: null, sourceKind: "vendor_finding", sourceId: "54", vendorId: "9", revision: null }),
    ],
  },
  missingOwners: {
    total: 3,
    partial: false,
    rows: [
      row({ id: "702", label: longTitle, ownerMemberId: longOwner, ownerActive: false }),
      row({ id: "703", label: "Access review", ownerMemberId: longOwner, ownerActive: false }),
      row({ recordKind: "risk", id: "12", label: "Delayed settlement", ownerMemberId: null, ownerActive: false, revision: 1 }),
    ],
  },
});

function baseInput(overrides: Partial<WorkflowDerivationInput> = {}): WorkflowDerivationInput {
  return {
    isDemoWorkspace: false,
    overview,
    coverage: {
      phase: "ready",
      scopeStatus: "recorded",
      repository: "acme/core",
      freshness: "current",
      lastWindowComplete: true,
      hasCheckpoint: true,
    },
    schedule: { phase: "ready", configured: true, enabled: true, requiresScopeRefresh: false },
    overdue: { phase: "ready", scope: "mine", totalOverdue: 0 },
    scopedControls: {
      phase: "ready",
      scopeName: "Core settlement",
      currentEvidence: 3,
      earlierEvidenceOnly: 0,
      noEvidence: 0,
      earlierScopeOnly: 0,
      currentCheckOutcomes: { passed: 3, failed: 0, insufficientEvidence: 0 },
    },
    exceptions: { phase: "ready", pending: 0, approved: 0 },
    remediation: { phase: "ready", openTasks: 0, totalTasksShown: 0 },
    ...overrides,
  };
}

test.describe("Needs attention workflow derivation", () => {
  test("keeps audit selection in its gap state while any group has records", () => {
    const clear = deriveOperatorWorkflowStages(
      baseInput({ needsAttention: { phase: "ready", total: 0, scopeEvidenceGaps: 0 } }),
    );
    expect(clear[3]?.readiness).toBe("ready");

    const flagged = deriveOperatorWorkflowStages(
      baseInput({ needsAttention: { phase: "ready", total: 2, scopeEvidenceGaps: 0 } }),
    );
    expect(flagged[2]?.readiness).toBe("ready");
    expect(flagged[3]?.readiness).toBe("gap");
  });

  test("reports an evidence gap in a scope other than the selected one", () => {
    const stages = deriveOperatorWorkflowStages(
      baseInput({
        needsAttention: {
          phase: "ready",
          total: 1,
          scopeEvidenceGaps: 1,
          firstScopeGapHref: "/?view=controls&control=702&revision=1",
        },
      }),
    );
    expect(stages[2]?.readiness).toBe("gap");
    expect(stages[2]?.actionHref).toBe("/?view=controls&control=702&revision=1");
    expect(stages[3]?.readiness).toBe("gap");
  });

  test("does not change stages while needs-attention data is loading or unavailable", () => {
    for (const phase of ["loading", "unavailable", "error"] as const) {
      const stages = deriveOperatorWorkflowStages(baseInput({ needsAttention: { phase } }));
      expect(stages[2]?.readiness).toBe("ready");
      expect(stages[3]?.readiness).toBe("ready");
    }
  });
});

async function routeWorkspace(page: Page, needsAttention: () => Promise<{ status: number; json: unknown }>) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overview }));
  await page.route("**/api/workspace/readiness/needs-attention", async (route) => route.fulfill(await needsAttention()));
}

function section(page: Page) {
  return page.getByRole("region", { name: "Needs attention" });
}

test("lists each non-empty group with counts and exact record links", async ({ page }) => {
  await routeWorkspace(page, async () => ({ status: 200, json: populated }));
  await page.goto("/");
  const attentionSection = section(page);
  await expect(attentionSection.getByRole("heading", { level: 3 })).toHaveCount(4);
  await expect(attentionSection.getByRole("link")).toHaveCount(36);

  const reviewLink = attentionSection.getByRole("link", { name: /Production change approval/ }).first();
  await expect(reviewLink).toHaveAttribute("href", "/?view=controls&control=701&revision=2");
  await expect(attentionSection.locator('time[datetime="2026-12-02"]')).toHaveCount(1);
  const exceptionLink = attentionSection.getByRole("link", { name: /Branch protection/ });
  // An expired exception opens its renewal on the check page.
  await expect(exceptionLink).toHaveAttribute("href", "/?view=evidence&check=chk-failed-101&renew=41");
  // A remediation task of a check links to the check; a source with no page has no link.
  await expect(attentionSection.getByRole("link", { name: /Super admin 2-Step Verification/ }))
    .toHaveAttribute("href", "/?view=evidence&check=google-directory-2sv-run-2");
  await expect(attentionSection.getByRole("link", { name: /Vendor penetration test finding/ })).toHaveCount(0);
  // A vendor finding's item links to its place on the vendor page.
  await expect(attentionSection.getByRole("link", { name: /No breach notice window in the contract/ }))
    .toHaveAttribute("href", "/?view=vendors&vendor=9&item=53");
  await expect(attentionSection.getByRole("listitem").filter({ hasText: "Vendor penetration test finding" })).toHaveCount(1);
  await expect(attentionSection.locator('time[datetime="2026-12-02T08:00:00Z"]')).toHaveCount(1);

  const box = await reviewLink.boundingBox();
  expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);

  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
  const scan = await scanAccessibility(page, (axe) =>
    axe.include("#needs-attention-heading").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("shows a neutral empty state and recovers from a load failure through retry", async ({ page }) => {
  let response: { status: number; json: unknown } = { status: 200, json: attention() };
  await routeWorkspace(page, async () => response);
  await page.goto("/");
  const attentionSection = section(page);
  await expect(attentionSection.locator(".overview-quiet-empty")).toBeVisible();
  await expect(attentionSection.getByRole("list")).toHaveCount(0);
  await expect(attentionSection.locator('time[datetime="2026-12-03T09:15:00.123456Z"]')).toBeVisible();

  response = { status: 503, json: { error: "unavailable" } };
  await page.reload();
  await expect(attentionSection.getByRole("alert")).toBeVisible();
  response = { status: 200, json: populated };
  await attentionSection.getByRole("button").click();
  await expect(attentionSection.getByRole("alert")).toHaveCount(0);
  await expect(attentionSection.getByRole("heading", { level: 3 })).toHaveCount(4);
});

test("reveals nothing to other roles", async ({ page }) => {
  const reviewer: WorkspaceAccess = { ...access, role: "reviewer" };
  let requested = false;
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { ...overview, access: reviewer } }));
  await page.route("**/api/workspace/readiness/needs-attention", (route) => {
    requested = true;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/");
  await expect(page.getByText("Change approval").first()).toBeVisible();
  await page.waitForLoadState("networkidle");
  await expect(section(page)).toHaveCount(0);
  expect(requested).toBe(false);
});

test("tells an owner who left the workspace from one who is no longer an operator", async ({ page }) => {
  const json = attention({
    missingOwners: {
      total: 2,
      partial: false,
      rows: [
        row({ id: "702", label: "Access review", ownerActive: false }),
        row({ id: "703", label: "Vendor review", ownerActive: false, owner: person("ops-lead", "Priya Shah") }),
      ],
    },
  });
  await routeWorkspace(page, async () => ({ status: 200, json }));
  await page.goto("/");
  const attentionSection = section(page);
  await expect(attentionSection.getByRole("link", { name: /Access review/ })).toContainText("Priya Shah (left the workspace)");
  await expect(attentionSection.getByRole("link", { name: /Vendor review/ })).toContainText("Priya Shah (no longer an operator)");
});

test("lists overdue vendor reviews and expiring vendor certificates with links to the vendor", async ({ page }) => {
  const vendorRow = (since: string) => row({ recordKind: "vendor", id: "9", label: "Ledger Payroll", since, revision: null });
  await routeWorkspace(page, async () => ({ status: 200, json: attention({
    vendorReviewsOverdue: { total: 1, partial: false, rows: [vendorRow("2026-11-01")] },
    vendorCertificatesExpiring: { total: 1, partial: false, rows: [vendorRow("2026-12-20")] },
  }) }));
  await page.goto("/");
  const attentionSection = section(page);
  await expect(attentionSection.getByRole("heading", { name: "Vendor reviews overdue", level: 3 })).toBeVisible();
  await expect(attentionSection.getByRole("heading", { name: "Vendor certificates expiring soon", level: 3 })).toBeVisible();
  const links = attentionSection.getByRole("link", { name: /Ledger Payroll/ });
  await expect(links).toHaveCount(2);
  await expect(links.first()).toHaveAttribute("href", "/?view=vendors&vendor=9");
  await expect(attentionSection.locator('time[datetime="2026-11-01"]')).toHaveCount(1);
});

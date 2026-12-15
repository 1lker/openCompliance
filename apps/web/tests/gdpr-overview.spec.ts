import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockReadiness } from "./support/readiness";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Overview = components["schemas"]["GdprReadinessResponse"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";
const gdpr: Pack = {
  origin: "shipped", framework: "eu-gdpr", edition: "2016-679", name: "GDPR",
  sourceNote: "Regulation (EU) 2016/679.", licenceNote: "EU legislation.", requirementCount: 43, mappedRequirementCount: 3,
  active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  recorded: { recordedByMemberId: operator.memberId, recordedAt },
};
const GDPR_PAGE = "/frameworks?pack=shipped%2Feu-gdpr%2F2016-679";

function emptyOverview(): Overview {
  return {
    access: operator,
    framework: "eu-gdpr",
    edition: "2016-679",
    packActivated: true,
    profile: null,
    controllerObligationsApply: true,
    readiness: {
      asOf: recordedAt, judgedOn: "2026-12-03", evidenceNotDefinedCount: 0,
      figure: { met: 0, applicable: 40, percent: 0, dueSoon: 0, notMet: 40, notApplicable: 0 },
    },
    processing: {
      totalActive: 0, controllerCount: 0, processorCount: 0, withoutLegalBasis: 0, withoutRetention: 0, overdueReview: 0,
      dueSoonReview: 0, neverReviewed: 0, dpiaRequiredPending: 0, dpiaCompleted: 0, allActiveReviewedWithinInterval: false,
    },
    recordsOfProcessingKept: false,
    requests: { total: 0, open: 0, dueSoon: 0, overdue: 0, closedLate: 0 },
    requestRetentionDays: null,
    breaches: { totalIncidents: 0, openBreaches: 0, decisionPending: 0, pastDeadline: 0, dueSoon: 0 },
    processors: {
      personalDataVendors: 0, withoutAgreement: 0, reviewOverdue: 0, subprocessorsInUse: 0, activitiesWithTransfers: 0,
      transfersWithoutSafeguard: 0,
    },
    reviews: { open: 0, closed: 0, latestOpen: null },
  };
}

function recordedOverview(): Overview {
  const overview = emptyOverview();
  return {
    ...overview,
    processing: { ...overview.processing, totalActive: 3, controllerCount: 3, withoutLegalBasis: 1, withoutRetention: 2, neverReviewed: 1 },
    requests: { total: 4, open: 2, dueSoon: 1, overdue: 1, closedLate: 0 },
    requestRetentionDays: 365,
    breaches: { totalIncidents: 1, openBreaches: 1, decisionPending: 1, pastDeadline: 1, dueSoon: 0 },
    processors: { ...overview.processors, personalDataVendors: 2, withoutAgreement: 1, activitiesWithTransfers: 1, transfersWithoutSafeguard: 1 },
    reviews: { open: 1, closed: 2, latestOpen: { id: "eng-gdpr-1", title: "Article 30 review" } },
  };
}

async function openGdpr(page: Page, overview: () => Overview, url = GDPR_PAGE) {
  const reads: string[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReadiness(page, operator);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [gdpr], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/eu-gdpr/2016-679/requirements", (route) => route.fulfill({
    json: { access: operator, pack: gdpr, counts: { noControl: 0, mapped: 0 }, requirements: [], unmappedCitations: [] } satisfies Gaps,
  }));
  await page.route(/\/api\/gdpr\/readiness(?:\?|$)/, (route) => {
    reads.push(new URL(route.request().url()).search);
    return route.fulfill({ json: overview() });
  });
  await page.goto(url);
  return reads;
}

const summary = (page: Page) => page.getByRole("group", { name: "GDPR summary" });

test(
  "a GDPR page opens on its overview, and a register with nothing in it reads as nothing recorded",
  { tag: "@narrow" },
  async ({ page }) => {
    const reads = await openGdpr(page, emptyOverview);
    await expect(page.getByRole("link", { name: "Overview", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(summary(page).getByRole("link", { name: /^Records of processing, nothing recorded/ })).toBeVisible();
    await expect(summary(page).getByRole("link", { name: "Data subject requests, nothing recorded" })).toBeVisible();
    await expect(summary(page).getByRole("link", { name: "Personal data breaches, nothing recorded" })).toBeVisible();
    await expect(summary(page).getByRole("link", { name: "Processors and transfers, nothing recorded" })).toBeVisible();
    await expect(summary(page).getByText("Article 30 not addressed")).toBeVisible();
    expect(reads).toEqual(["?framework=eu-gdpr"]);
  },
);

test("each GDPR tile opens the register it counts", async ({ page }) => {
  await openGdpr(page, recordedOverview);
  await expect(summary(page).getByRole("link", { name: /^Requirements, 0 of 40 met/ }))
    .toHaveAttribute("href", "/frameworks?pack=shipped%2Feu-gdpr%2F2016-679&tab=requirements");
  await expect(summary(page).getByRole("link", { name: /^Records of processing, 3 activities/ }))
    .toHaveAttribute("href", "/privacy/processing-activities");
  await expect(summary(page).getByRole("link", { name: /^Data subject requests, 2 open, 1 past deadline/ }))
    .toHaveAttribute("href", "/privacy/requests?queueState=overdue");
  await expect(summary(page).getByRole("link", { name: /^Personal data breaches, 1 open, 1 past 72 hours/ }))
    .toHaveAttribute("href", "/incidents?kind=personal_data_breach");
  await expect(summary(page).getByRole("link", { name: /^Processors and transfers, 1 without agreement/ }))
    .toHaveAttribute("href", "/vendors");
  // The open GDPR review sits beside the role, linking to the engagement a reviewer works in.
  await expect(page.getByRole("link", { name: "Article 30 review", exact: true }))
    .toHaveAttribute("href", /engagement=eng-gdpr-1$/);
});

test("the Requirements tab of a GDPR page stays on Requirements", async ({ page }) => {
  await openGdpr(page, emptyOverview, `${GDPR_PAGE}&tab=requirements`);
  await expect(page.getByRole("link", { name: "Requirements", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(summary(page)).toHaveCount(0);
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(summary(page)).toBeVisible();
});

test("a processor-only workspace has the controller obligations hidden, with the reason", async ({ page }) => {
  const processorOnly = (): Overview => ({
    ...recordedOverview(),
    profile: {
      role: "processor", dpoContact: null, representativeContact: null, leadSupervisoryAuthority: "Data Protection Commission",
      updatedBy: { id: operator.memberId, displayName: "Priya Shah" }, updatedAt: recordedAt,
    },
    controllerObligationsApply: false,
  });
  await openGdpr(page, processorOnly);
  await expect(page.getByText("You act only as a processor, so the obligations only a controller has are hidden.")).toBeVisible();
  await expect(summary(page).getByRole("link", { name: /^Data subject requests/ })).toHaveCount(0);
  await expect(summary(page).getByText(/without legal basis/)).toHaveCount(0);
  await expect(summary(page).getByRole("link", { name: /^Personal data breaches/ })).toBeVisible();
});

test("the GDPR role is recorded from the overview, blank contacts sent as nothing", async ({ page }) => {
  const writes: unknown[] = [];
  let saved: Overview["profile"] = null;
  await page.route("**/api/gdpr/profile", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    saved = {
      role: body.role as "processor", dpoContact: body.dpoContact as string | null, representativeContact: null,
      leadSupervisoryAuthority: null, updatedBy: { id: operator.memberId, displayName: "Priya Shah" }, updatedAt: recordedAt,
    };
    return route.fulfill({ json: { access: operator, profile: saved } });
  });
  await openGdpr(page, () => ({ ...emptyOverview(), profile: saved, controllerObligationsApply: saved?.role !== "processor" }));
  const facts = page.getByLabel("GDPR role");
  await expect(facts.getByText("Not recorded").first()).toBeVisible();
  await page.getByRole("button", { name: "Record GDPR role" }).click();
  const drawer = page.getByRole("dialog", { name: "GDPR role" });
  await drawer.getByRole("radio", { name: /^Processor/ }).check();
  await drawer.getByRole("textbox", { name: /^Data protection officer/ }).fill("  Ada Lovelace, dpo@example.invalid ");
  await drawer.getByRole("button", { name: "Save GDPR role" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, role: "processor",
    dpoContact: "Ada Lovelace, dpo@example.invalid", representativeContact: null, leadSupervisoryAuthority: null,
  }]);
  await expect(facts.getByText("Processor", { exact: true })).toBeVisible();
  await expect(page.getByText("You act only as a processor, so the obligations only a controller has are hidden.")).toBeVisible();
});

import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";
import { routeChecks } from "./support/checkRoutes";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { discardDialog } from "./support/discard";
import { memberPage } from "./support/personPicker";
import { mockReadiness } from "./support/readiness";

type PackSummary = components["schemas"]["PackSummary"];
type GapView = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type RecordRetentionStatusResponse = components["schemas"]["RecordRetentionStatusResponse"];
type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";
const digest = `sha256:${"a".repeat(64)}`;

const failedCheck: Check = {
  id: "check-42",
  title: "Production change approval",
  repository: "northwind/dispatch",
  status: "failed",
  description: "Recorded approval verification for a pull request.",
  rule: "Independent approval must precede the merge.",
  checkedAt: "2026-12-03T13:11:12Z",
  observations: [],
};

const isoPack: PackSummary = {
  origin: "shipped",
  framework: "iso-iec-27001",
  edition: "2022",
  name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.",
  licenceNote: "Titles are paraphrased.",
  requirementCount: 2,
  mappedRequirementCount: 0,
  active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  recorded: null,
};

const quarterlyControl: Control = {
  id: "12",
  title: "Quarterly access review",
  objective: "Review production access every quarter.",
  scope: "Production",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-12-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 1,
  revisedAt: "2026-12-01T09:00:00Z",
  revisedByMemberId: operator.memberId,
};

const inventoryControl: Control = {
  ...quarterlyControl,
  id: "7",
  title: "Asset inventory review",
  objective: "Review hardware and software asset inventory.",
};

function makeRequirement(
  identifier: string,
  title: string,
  parent: string | null,
  state: Requirement["state"],
  description: string | null = null,
): Requirement {
  return { identifier, title, parent, description, state, controls: [], notAdopted: [], policies: [] };
}

const isoGaps: GapView = {
  access: operator,
  pack: isoPack,
  counts: { noControl: 2, mapped: 0 },
  requirements: [
    makeRequirement("A", "Annex A reference controls", null, "section"),
    makeRequirement("A.5", "Organizational controls", "A", "section"),
    makeRequirement("A.5.9", "Inventory of information and other assets", "A.5", "no_control"),
    makeRequirement(
      "A.5.15",
      "Access control",
      "A.5",
      "no_control",
      "Rules to control physical and logical access to information are established and applied.",
    ),
  ],
  unmappedCitations: [],
};

test.beforeEach(async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
});

async function mockEvidenceWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [failedCheck] } }));
  await page.route(`**/api/checks/${failedCheck.id}/review`, (route) => {
    const response: ReviewResponse = {
      ...operator,
      checkId: failedCheck.id,
      evidenceRevisionDigest: digest,
      evidence: failedCheck,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route(`**/api/checks/${failedCheck.id}/exceptions*`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        checkId: failedCheck.id,
        evidenceRevisionDigest: digest,
        eligible: true,
        exception: null,
        earlier: [],
      },
    }),
  );
  await page.route(`**/api/retention/records/connector_receipts/${failedCheck.id}/status`, (route) => {
    const response: RecordRetentionStatusResponse = {
      access: operator,
      evidenceClass: "connector_receipts",
      recordId: failedCheck.id,
      retentionDueAt: null,
      tombstonedAt: null,
      blockers: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route(
    `**/api/checks/${failedCheck.id}/revisions/${encodeURIComponent(digest)}/redactions*`,
    (route) => {
      const response: CheckRedactionListResponse = {
        access: operator,
        originalDigest: digest,
        redactions: [],
        nextBefore: null,
      };
      return route.fulfill({ json: response });
    },
  );
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }),
  );
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [quarterlyControl, inventoryControl], nextBefore: null } }),
  );
}

async function mockFrameworksWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReadiness(page, operator);
  await mockConnectorCoverage(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack], nextBefore: null } }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) =>
    route.fulfill({ json: isoGaps }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements/*/control-tests", (route) =>
    route.fulfill({ json: { access: operator, tests: [] } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [quarterlyControl, inventoryControl], nextBefore: null } }),
  );
}

async function setViewportAndWait(page: Page, size: { width: number; height: number }) {
  const expectCompact = size.width < 1024;
  const expectNarrow = size.width < 640;
  await page.setViewportSize(size);
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 64rem)").matches))
    .toBe(expectCompact);
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 40rem)").matches))
    .toBe(expectNarrow);
  // Wait for React's useIsCompact() media-query subscriber to commit the responsive shell update.
  await expect(page.locator(".workspace-compact-topbar")).toHaveCount(expectCompact ? 1 : 0);
  await waitForFiniteAnimations(page);
}

/**
 * Resizes across the 1024 px SplitView breakpoint (`1440 -> 768 -> 1440`, and when starting on the
 * 360 px project, `360 -> 1440 -> 768 -> 1440 -> 360`), verifying `assertPreserved` at every step.
 */
async function resizeAcrossSplitBreakpoint(page: Page, assertPreserved: () => Promise<void>) {
  const initial = page.viewportSize() ?? { width: 1440, height: 1000 };
  const steps = initial.width >= 1024
    ? [
        { width: 768, height: 1024 },
        initial,
      ]
    : [
        { width: 1440, height: 1000 },
        { width: 768, height: 1024 },
        { width: 1440, height: 1000 },
        initial,
      ];

  await assertPreserved();
  for (const step of steps) {
    await setViewportAndWait(page, step);
    await assertPreserved();
  }
}

async function expectDirtyClosePrompt(page: Page, drawer: Locator, assertPreserved: () => Promise<void>) {
  const discard = discardDialog(page);

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await assertPreserved();

  await drawer.getByRole("button", { name: "Close", exact: true }).first().click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(drawer).toBeHidden();
}

test(
  "Evidence Propose exception drawer keeps typed input and discard confirmation across the 1024 px split breakpoint",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockEvidenceWorkspace(page);
    await page.goto(`/evidence?check=${failedCheck.id}`);

    const governance = page.getByRole("region", { name: "Exception governance", exact: true });
    await governance.getByRole("button", { name: "Propose exception", exact: true }).click();

    const drawer = page.getByRole("dialog", { name: "Propose exception", exact: true });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);

    const draftRationale = "Temporary compensating review remains active during migration.";
    const rationaleField = drawer.getByRole("textbox", { name: /^Proposal rationale/ });
    await rationaleField.fill(draftRationale);

    const assertPreserved = async () => {
      await expect(drawer).toBeVisible();
      await expect(rationaleField).toHaveValue(draftRationale);
    };

    await resizeAcrossSplitBreakpoint(page, assertPreserved);
    await expectDirtyClosePrompt(page, drawer, assertPreserved);
  },
);

test(
  "Evidence Create redacted derivative drawer keeps typed input and discard confirmation across the 1024 px split breakpoint",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockEvidenceWorkspace(page);
    await page.goto(`/evidence?check=${failedCheck.id}`);

    const detail = page.getByRole("article", { name: failedCheck.title, exact: true });
    await detail.getByRole("button", { name: "Create redacted derivative", exact: true }).click();

    const drawer = page.getByRole("dialog", { name: "Create redacted derivative", exact: true });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);

    const customPaths = "observations.actor, accountEmail";
    const redactionReason = "Mask reviewer email addresses before external sharing.";
    const customPathsField = drawer.getByRole("textbox", { name: /^Additional field paths/ });
    const reasonField = drawer.getByRole("textbox", { name: /^Reason/ });
    await customPathsField.fill(customPaths);
    await reasonField.fill(redactionReason);

    const assertPreserved = async () => {
      await expect(drawer).toBeVisible();
      await expect(customPathsField).toHaveValue(customPaths);
      await expect(reasonField).toHaveValue(redactionReason);
    };

    await resizeAcrossSplitBreakpoint(page, assertPreserved);
    await expectDirtyClosePrompt(page, drawer, assertPreserved);
  },
);

test(
  "Frameworks Map control drawer keeps typed input, discard confirmation, and detail opener focus across the 1024 px split breakpoint",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockFrameworksWorkspace(page);
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");

    const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
    const mapButton = detail.getByRole("button", { name: "Map control", exact: true });
    await mapButton.focus();
    await mapButton.click();

    const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
    await expect(drawer.getByRole("region", { name: "Choose controls" }).getByRole("table")).toBeVisible();
    await waitForFiniteAnimations(page);

    const searchQuery = "Quarterly";
    const searchField = drawer.getByRole("searchbox", { name: "Search controls" });
    await searchField.fill(searchQuery);
    await searchField.press("Enter");
    await expect(drawer.getByRole("checkbox", { name: inventoryControl.title, exact: true })).toHaveCount(0);

    const controlCheckbox = drawer.getByRole("checkbox", { name: quarterlyControl.title, exact: true });
    await controlCheckbox.check();

    const assertPreserved = async () => {
      await expect(drawer).toBeVisible();
      await expect(searchField).toHaveValue(searchQuery);
      await expect(controlCheckbox).toBeChecked();
    };

    await resizeAcrossSplitBreakpoint(page, assertPreserved);
    await expectDirtyClosePrompt(page, drawer, assertPreserved);
    await expect(mapButton).toBeFocused();
  },
);

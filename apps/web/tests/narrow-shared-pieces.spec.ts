import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import type { Vulnerability, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { scanAccessibility } from "./support/accessibility";
import { waitForFiniteAnimations } from "./support/animations";
import { releasedTeam } from "./support/auditTeam";
import { apiDocument, documentVersion } from "./support/documents";
import { routeContinuity } from "./support/engagementAssurance";
import { mockOperatorWorkspace } from "./support/headerViews";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { mockEmptyScopeEvidence } from "./support/scopeEvidence";

type EmailDomainsState = components["schemas"]["EmailDomains"];
type EmailDomainResult = components["schemas"]["EmailDomainResult"];
type PolicyApprovalRecord = components["schemas"]["PolicyApprovalRecord"];
type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person(operator.memberId, "Priya Shah");

const control = {
  id: "12",
  title: "Quarterly access review",
  objective: "Confirm timely access reviews.",
  scope: "Production",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-01-12",
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
  revisedAt: "2026-12-01T12:00:00Z",
} satisfies components["schemas"]["Control"];

const scopeEntry: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments and shared production services governed by the compliance program.",
  createdAt: "2026-01-15T10:11:12Z",
  createdByMemberId: "dana-okafor",
  createdBy: person("dana-okafor", "Dana Okafor"),
  revision: 4,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-01-01",
  retiredOn: null,
  linkedControls: 2,
  linkedRisks: 1,
};

const scopePeriods = [
  {
    id: "7",
    inScopeFrom: "2026-01-01",
    enteredAt: "2026-06-01T10:00:00Z",
    enteredByMemberId: operator.memberId,
    enteredBy: priya,
    entryReason: "Re-entered production scope after platform migration.",
    retiredOn: null,
    retiredAt: null,
    retiredByMemberId: null,
    retiredBy: null,
    retirementReason: null,
  },
  {
    id: "5",
    inScopeFrom: "2025-01-01",
    enteredAt: "2025-01-01T09:00:00Z",
    enteredByMemberId: "dana-okafor",
    enteredBy: person("dana-okafor", "Dana Okafor"),
    entryReason: "Initial FY25 audit scope boundary.",
    retiredOn: "2025-12-31",
    retiredAt: "2025-12-31T18:00:00Z",
    retiredByMemberId: "dana-okafor",
    retiredBy: person("dana-okafor", "Dana Okafor"),
    retirementReason: "Decommissioned legacy cluster before migration.",
  },
];

const scopeFirstDayCorrections = [
  {
    id: "91",
    periodId: "7",
    previousInScopeFrom: "2026-06-01",
    inScopeFrom: "2026-01-01",
    reason: "Recorded after FY26 audit period began covering customer-facing production infrastructure.",
    correctedAt: "2026-12-08T14:00:00Z",
    correctedByMemberId: operator.memberId,
    correctedBy: priya,
  },
];

const scopeRevisions = [4, 3, 2, 1].map((revision) => ({
  revision,
  name: scopeEntry.name,
  description: `Revision ${revision}: Customer-facing production deployments, databases, and shared operational infrastructure included in audit coverage.`,
  revisedAt: `2026-12-0${revision}T10:11:12Z`,
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
}));

const vendorTiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const payrollVendor: Vendor = {
  id: "9",
  name: "Ledger Payroll",
  service: "Payroll processing for salaried staff",
  ownerMemberId: priya.id,
  owner: priya,
  status: "in_use",
  dataShared: "personal",
  processingRole: "processor",
  country: "Ireland",
  contractReference: null,
  contractSignedOn: null,
  dpaReference: "DPA-2026-04",
  dpaSignedOn: "2026-04-01",
  dpaExemptionReason: null,
  tier: "high",
  tierAnswers: {},
  tierAssessedOn: "2026-04-01",
  lastReviewedOn: "2025-11-01",
  nextReviewOn: "2026-11-01",
  reviewState: "overdue",
  certificateState: "valid",
  certificateName: "ISO/IEC 27001",
  certificateExpiresOn: "2027-12-20",
  approvedOn: "2026-04-02",
  approvedByMemberId: priya.id,
  approvedBy: priya,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  change: "reviewed",
  revision: 5,
  legalEntity: null,
  website: null,
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-04-01T09:00:00Z",
  createdByMemberId: priya.id,
  revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
};

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function mockControlRoutes(page: Page) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12", (route) =>
    route.fulfill({ json: { access: operator, control } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        version: 1,
        changes: [
          {
            libraryItemId: "access-review-log",
            change: "added",
            shipped: {
              name: "Quarterly access review sign-off",
              description: "Record of manager review for production access.",
              type: "document",
              cadence: "kept_current",
              interval: null,
              providingRole: "Security lead",
              need: "required",
              requiredWhen: null,
              rule: null,
            },
          },
        ],
      },
    }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control.id,
        catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
}

async function mockScopeRoutes(page: Page) {
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [scopeEntry], nextBefore: null } }));
  await mockEmptyScopeEvidence(page, operator);
  await page.route("**/api/program/scope/22", (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: scopeEntry,
        periods: scopePeriods,
        firstPeriod: scopePeriods[0],
        firstDayCorrections: scopeFirstDayCorrections,
      },
    }));
  await page.route("**/api/program/scope/22/revisions", (route) =>
    route.fulfill({ json: { access: operator, revisions: scopeRevisions, nextBefore: null } }));
  await page.route("**/api/program/scope/22/open-work", (route) =>
    route.fulfill({ json: { access: operator, evidenceRequests: [], openEvidenceRequests: 0 } }));
}

async function mockPolicyInspectEngagement(page: Page) {
  const engagementId = "eng-review-425";
  const policyId = "49";
  const policyTitle = "Change management policy";
  const digestV1 = `sha256:${"1".repeat(64)}`;
  const approvalV1: PolicyApprovalRecord = {
    decision: "approved",
    reason: "Approved initial change management standard.",
    reviewedAt: "2026-01-01T09:00:00Z",
    reviewedByMemberId: "marcus-lee",
    reviewedBy: person("marcus-lee", "Marcus Lee"),
    singleOperator: false,
    publishedAt: "2026-01-01T09:00:00Z",
    publishedByMemberId: "marcus-lee",
    publishedBy: person("marcus-lee", "Marcus Lee"),
    approvalRecorded: true,
  };
  const engagement = {
    id: engagementId,
    workspaceId: reviewer.workspaceId,
    title: "H1 2026 Audit",
    ...releasedTeam,
    assuranceType: "soc2_type2",
    periodFrom: "2026-01-01",
    periodUntil: "2026-07-01",
    asOfOn: null,
    createdByMemberId: operator.memberId,
    createdBy: priya,
    createdAt: "2026-07-05T09:00:00Z",
    periodState: "ended",
    revokedAt: null,
    revokedByMemberId: null,
  };

  await mockSession(page, reviewer);
  await routeContinuity(page, reviewer);
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route(`**/api/audit-engagements/${engagementId}`, (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [],
        reviewers: [],
        policies: [{
          policyId,
          revision: 1,
          title: policyTitle,
          effectiveFrom: "2026-01-01",
          supersededOn: "2026-06-01",
          revisionDigest: digestV1,
          approval: approvalV1,
          frozen: true,
        }],
        policyRosters: [],
      },
    }));
  await page.route(`**/api/audit-engagements/${engagementId}/policies/${policyId}/revisions/1`, (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        policy: {
          policyId,
          revision: 1,
          title: policyTitle,
          content: "All production changes must have documented peer review before deployment.",
          effectiveFrom: "2026-01-01",
          supersededOn: "2026-06-01",
          revisionDigest: digestV1,
          approval: approvalV1,
          frozen: true,
        },
      },
    }));
  await page.route(`**/api/audit-engagements/${engagementId}/feedback*`, (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }));

  return { engagementId, policyTitle };
}

function actionDomLabels(container: Locator) {
  return container.locator("button, a[href]").evaluateAll((controls) => controls
    .filter((control) => control.checkVisibility({ visibilityProperty: true }))
    .map((control) => control.textContent?.trim() || (control.getAttribute("aria-label") ?? "")));
}

function controlDomLabel(control: Locator): Promise<string> {
  return control.evaluate((el) => el.textContent?.trim() || (el.getAttribute("aria-label") ?? ""));
}

/**
 * The page header's actions (page-header.md). From 640 px: the secondary, the "...", then the primary, in one row.
 * Below 640 px: the title and the "..." share the first line, the primary fills the line under it, and each
 * secondary button is an item of the "..." instead of a second bar.
 */
async function expectHeaderActions(
  header: Locator,
  expected: { primary: string; menu: string; secondary?: string },
  viewportWidth: number,
  label: string,
) {
  const page = header.page();
  const primary = header.getByRole("button", { name: expected.primary, exact: true });
  const menu = header.getByRole("button", { name: expected.menu, exact: true });
  await expect(primary, `${label} primary`).toBeVisible();
  await expect(menu, `${label} menu trigger`).toBeVisible();
  const [headerBox, titleBox, primaryBox, menuBox] = await Promise.all([
    header.boundingBox(),
    header.getByRole("heading", { level: 1 }).boundingBox(),
    primary.boundingBox(),
    menu.boundingBox(),
  ]);
  expect(headerBox && titleBox && primaryBox && menuBox, `${label} boxes`).toBeTruthy();
  expect(menuBox!.width, `${label} menu trigger stays compact at ${viewportWidth} px`).toBeLessThanOrEqual(56);
  const secondary = expected.secondary
    ? header.locator("a[href], button").filter({ hasText: expected.secondary }).first()
    : undefined;
  if (viewportWidth >= 640) {
    expect(await actionDomLabels(header.locator(".oc-header-actions")), `${label} DOM order at ${viewportWidth} px`)
      .toEqual([...(expected.secondary ? [expected.secondary] : []), expected.menu, expected.primary]);
    expect(Math.abs((primaryBox!.y + primaryBox!.height / 2) - (titleBox!.y + titleBox!.height / 2)), `${label} primary level with the title`)
      .toBeLessThanOrEqual(titleBox!.height);
    expect(primaryBox!.x, `${label} primary is last in the row`).toBeGreaterThan(menuBox!.x);
  } else {
    // The "..." and a lone primary share one line: the title's, or, when the title leaves no room, the line under it,
    // ending at the header's end.
    expect(menuBox!.y, `${label} menu shares the primary's line`).toBeLessThan(primaryBox!.y + primaryBox!.height);
    expect(menuBox!.y + menuBox!.height, `${label} menu shares the primary's line`).toBeGreaterThan(primaryBox!.y);
    expect(primaryBox!.x, `${label} primary is last in the row`).toBeGreaterThan(menuBox!.x);
    const besideTitle = primaryBox!.y < titleBox!.y + titleBox!.height && primaryBox!.y + primaryBox!.height > titleBox!.y;
    if (!besideTitle) {
      expect(primaryBox!.y, `${label} wrapped actions sit under the title`).toBeGreaterThanOrEqual(titleBox!.y + titleBox!.height - 1);
      expect(Math.abs(primaryBox!.x + primaryBox!.width - (headerBox!.x + headerBox!.width)), `${label} wrapped primary ends at the header's end`)
        .toBeLessThanOrEqual(2);
    }
    expect(primaryBox!.width, `${label} primary keeps its own width (${Math.round(primaryBox!.width)} vs ${Math.round(headerBox!.width)})`)
      .toBeLessThan(headerBox!.width - 40);
    if (expected.secondary) {
      await expect(secondary!, `${label} secondary is inside the menu, not a second bar`).toBeHidden();
      await menu.click();
      await expect(page.getByRole("menuitem", { name: expected.secondary, exact: true }), `${label} secondary menu item`).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(menu).toBeFocused();
    }
  }
}

async function expectActionsResponsive(
  container: Locator,
  buttons: Locator[],
  viewportWidth: number,
  label: string,
  layout: "stacked" | "row" = viewportWidth < 640 ? "stacked" : "row",
  inlineEnd?: number,
) {
  const containerBox = await container.boundingBox();
  expect(containerBox, `${label} actions container box`).not.toBeNull();
  const containerInlineEnd = inlineEnd ?? containerBox!.x + containerBox!.width;
  const boxes = await Promise.all(buttons.map((button) => button.boundingBox()));
  for (const [index, box] of boxes.entries()) {
    expect(box, `${label} button[${index}] box`).not.toBeNull();
  }

  if (layout === "stacked") {
    for (const [index, box] of boxes.entries()) {
      expect(
        box!.width,
        `${label} button[${index}] fills narrow width (${Math.round(box!.width)} vs ${Math.round(containerBox!.width)})`,
      ).toBeGreaterThanOrEqual(containerBox!.width - 2);
    }
    for (let index = 1; index < boxes.length; index += 1) {
      expect(
        boxes[index]!.y,
        `${label} button[${index}] stacks below button[${index - 1}]`,
      ).toBeGreaterThanOrEqual(boxes[index - 1]!.y + boxes[index - 1]!.height - 1);
    }
  } else {
    for (const [index, box] of boxes.entries()) {
      expect(
        box!.width,
        `${label} button[${index}] stays natural width at ${viewportWidth} px`,
      ).toBeLessThan(containerBox!.width * 0.5);
    }
    if (boxes.length >= 2) {
      expect(Math.abs(boxes[0]!.y - boxes[1]!.y), `${label} buttons share one row at ${viewportWidth} px`).toBeLessThanOrEqual(2);
      for (let index = 1; index < boxes.length; index += 1) {
        expect(
          boxes[index]!.x,
          `${label} button[${index}] sits after button[${index - 1}] at ${viewportWidth} px`,
        ).toBeGreaterThan(boxes[index - 1]!.x);
      }
    }
    const last = boxes[boxes.length - 1]!;
    expect(
      last.x + last.width,
      `${label} last button aligns to end edge at ${viewportWidth} px`,
    ).toBeGreaterThanOrEqual(containerInlineEnd - 2);
  }
}

/** A region's actions are reachable at every width: inside the viewport and receiving clicks. */
async function expectRegionActionsReachable(
  buttons: Locator[],
  viewportWidth: number,
  label: string,
) {
  for (const [index, button] of buttons.entries()) {
    const box = await button.boundingBox();
    expect(box, `${label} button[${index}] box`).not.toBeNull();
    expect(box!.x, `${label} button[${index}] starts inside the viewport`).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width, `${label} button[${index}] ends inside the viewport`).toBeLessThanOrEqual(viewportWidth);
    await button.click({ trial: true });
  }
}

/** The content edge of the row that holds a region's title and its actions (a card header pads its row). */
async function titleRowInlineEnd(region: Locator, buttons: Locator[]) {
  const buttonHandle = await buttons.at(-1)!.elementHandle();
  return region.getByRole("heading").first().evaluate((node, button) => {
    let row: HTMLElement | null = node.parentElement;
    while (row && button && !row.contains(button)) row = row.parentElement;
    const target = row ?? node;
    const style = getComputedStyle(target);
    return target.getBoundingClientRect().right - parseFloat(style.paddingRight) - parseFloat(style.borderRightWidth);
  }, buttonHandle);
}

/**
 * Below 640 px a region's actions sit at the end of the title's row when they fit there, and otherwise on their own
 * line under the title, start-aligned. The title keeps one line and no action label is cut.
 */
async function expectRegionActionsFitOrWrap(region: Locator, buttons: Locator[], label: string) {
  const heading = region.getByRole("heading").first();
  const lineHeight = await heading.evaluate((node) => parseFloat(getComputedStyle(node).lineHeight));
  const titleBox = (await heading.boundingBox())!;
  const regionInlineEnd = await titleRowInlineEnd(region, buttons);
  expect(titleBox.height, `${label} title stays on one line`).toBeLessThanOrEqual(lineHeight + 1);

  const boxes = await Promise.all(buttons.map((button) => button.boundingBox()));
  for (const [index, box] of boxes.entries()) expect(box, `${label} button[${index}] box`).not.toBeNull();
  const first = boxes[0]!;
  const last = boxes[boxes.length - 1]!;
  if (first.y >= titleBox.y + titleBox.height - 1) {
    expect(first.x, `${label} actions under the title start where the title starts`).toBeLessThanOrEqual(titleBox.x + 1);
  } else {
    expect(first.x, `${label} actions beside the title come after it`).toBeGreaterThanOrEqual(titleBox.x + titleBox.width);
    expect(last.x + last.width, `${label} actions beside the title end at the region's end edge`).toBeGreaterThanOrEqual(regionInlineEnd - 2);
  }

  for (const [index, button] of buttons.entries()) {
    const cut = await button.evaluate((node) =>
      Math.max(0, ...[node, ...Array.from(node.querySelectorAll("*"))].map((part) => part.scrollWidth - part.clientWidth)));
    expect(cut, `${label} button[${index}] label is not cut short`).toBe(0);
  }
}

async function expectRegionActions(
  region: Locator,
  buttons: Locator[],
  viewportWidth: number,
  label: string,
) {
  await expectRegionActionsReachable(buttons, viewportWidth, label);
  if (viewportWidth < 640) {
    await expectRegionActionsFitOrWrap(region, buttons, label);
  } else {
    await expectActionsResponsive(region, buttons, viewportWidth, label, "row", await titleRowInlineEnd(region, buttons));
  }
}

/** A peek's facts keep each label on one line and the values on one left edge, so the label column fits its labels. */
async function expectPeekFactsAligned(peek: Locator, label: string) {
  const terms = peek.locator(".oc-facts").first().getByRole("term");
  expect(await terms.count(), `${label} lists several facts`).toBeGreaterThan(1);
  const valueEdges: number[] = [];
  for (const term of await terms.all()) {
    const name = (await term.textContent()) ?? "";
    const lines = await term.evaluate((node) => {
      const range = document.createRange();
      range.selectNodeContents(node);
      return new Set(Array.from(range.getClientRects()).map((rect) => Math.round(rect.top))).size;
    });
    expect(lines, `${label} fact label "${name}" stays on one line`).toBe(1);
    valueEdges.push((await term.locator("+ dd").boundingBox())!.x);
  }
  expect(Math.max(...valueEdges) - Math.min(...valueEdges), `${label} values share one left edge`).toBeLessThanOrEqual(1);
}

async function expectOverlayFooterOrdered(
  container: Locator,
  desktopButtons: Locator[],
  desktopLabels: string[],
  narrowButtons: Locator[],
  narrowLabels: string[],
  viewportWidth: number,
  label: string,
) {
  const expectedButtons = viewportWidth < 640 ? narrowButtons : desktopButtons;
  const expectedLabels = viewportWidth < 640 ? narrowLabels : desktopLabels;
  await expectActionsResponsive(container, expectedButtons, viewportWidth, label);
  expect(await actionDomLabels(container), `${label} DOM order at ${viewportWidth} px`).toEqual(expectedLabels);
}

async function expectRowWithMoreMenu(
  container: Locator,
  buttons: Locator[],
  menu: Locator,
  expectedLabels: string[],
  viewportWidth: number,
  label: string,
) {
  const containerBox = await container.boundingBox();
  const menuBox = await menu.boundingBox();
  const buttonBoxes = await Promise.all(buttons.map((button) => button.boundingBox()));
  expect(containerBox, `${label} container box`).not.toBeNull();
  expect(menuBox, `${label} menu trigger box`).not.toBeNull();
  for (const [index, box] of buttonBoxes.entries()) {
    expect(box, `${label} button[${index}] box`).not.toBeNull();
  }

  expect(menuBox!.width, `${label} menu trigger stays compact at ${viewportWidth} px`).toBeLessThanOrEqual(56);
  expect(await actionDomLabels(container), `${label} DOM order at ${viewportWidth} px`).toEqual(expectedLabels);

  if (viewportWidth < 640) {
    const [menuLabel, buttonLabels] = await Promise.all([
      controlDomLabel(menu),
      Promise.all(buttons.map((button) => controlDomLabel(button))),
    ]);
    const menuIndex = expectedLabels.indexOf(menuLabel);
    expect(menuIndex, `${label} menu label (${menuLabel}) in expectedLabels`).toBeGreaterThanOrEqual(0);
    const pairedIndex = menuIndex > 0 ? menuIndex - 1 : menuIndex + 1;
    const pairedLabel = expectedLabels[pairedIndex];

    const suppliedControls = [
      ...buttonLabels.map((name, index) => ({ name, box: buttonBoxes[index]! })),
      { name: menuLabel, box: menuBox! },
    ];
    const orderedControls = expectedLabels.map((name) => {
      const matchIndex = suppliedControls.findIndex((control) => control.name === name);
      expect(matchIndex, `${label} caller locator for control ${name}`).toBeGreaterThanOrEqual(0);
      return suppliedControls.splice(matchIndex, 1)[0]!;
    });
    expect(suppliedControls, `${label} extra caller locators not in expectedLabels`).toEqual([]);

    for (const control of orderedControls) {
      if (control.name === menuLabel) continue;
      if (control.name === pairedLabel) {
        expect(
          Math.abs(control.box.y - menuBox!.y),
          `${label} paired action (${control.name}) and More menu share one row at 360 px`,
        ).toBeLessThanOrEqual(6);
        expect(
          control.box.width,
          `${label} paired action (${control.name}) fills space beside compact More menu (${Math.round(control.box.width)} vs ${Math.round(containerBox!.width)})`,
        ).toBeGreaterThanOrEqual(containerBox!.width - menuBox!.width - 24);
      } else {
        expect(
          control.box.width,
          `${label} action (${control.name}) fills narrow width (${Math.round(control.box.width)} vs ${Math.round(containerBox!.width)})`,
        ).toBeGreaterThanOrEqual(containerBox!.width - 2);
      }
    }

    let prevRowBottom = -Infinity;
    for (let index = 0; index < orderedControls.length; index += 1) {
      const current = orderedControls[index]!;
      const prev = orderedControls[index - 1];
      const sharesPrevRow =
        prev !== undefined
        && ((prev.name === pairedLabel && current.name === menuLabel)
          || (prev.name === menuLabel && current.name === pairedLabel));
      if (sharesPrevRow) {
        expect(
          current.box.x,
          `${label} control ${current.name} sits beside ${prev.name} at 360 px`,
        ).toBeGreaterThan(prev.box.x);
        prevRowBottom = Math.max(prevRowBottom, current.box.y + current.box.height);
      } else {
        if (prev !== undefined) {
          expect(
            current.box.y,
            `${label} control (${current.name}) stacks below previous row`,
          ).toBeGreaterThanOrEqual(prevRowBottom - 1);
        }
        prevRowBottom = current.box.y + current.box.height;
      }
    }
  } else {
    for (const [index, box] of buttonBoxes.entries()) {
      expect(
        Math.abs(box!.y - menuBox!.y),
        `${label} button[${index}] shares one row with More menu at ${viewportWidth} px`,
      ).toBeLessThanOrEqual(4);
    }
  }
}

async function openAccountArea(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await navigationToggle(page).click();
  const navDrawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(navDrawer).toBeVisible();
  return navDrawer;
}

async function expectScrollableDrawerKeyboardAccessible(page: Page, dialog: Locator, label: string) {
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id), `${label} a11y violations`).toEqual([]);

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth < 640) {
    // A scrolling region is reachable by keyboard through its own tabindex=0 or through a focusable control inside it.
    const focusableInside = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])";
    await expect.poll(async () => dialog.evaluate((root, selector) => {
      const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
        const cs = getComputedStyle(el);
        return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
      });
      if (!scrollable) return null;
      return {
        overflows: scrollable.scrollHeight > scrollable.clientHeight,
        reachableByKeyboard: scrollable.getAttribute("tabindex") === "0" || scrollable.querySelector(selector) !== null,
      };
    }, focusableInside), { message: `${label} scrollable region must be reachable by keyboard` }).toEqual({
      overflows: true,
      reachableByKeyboard: true,
    });

    // Reach the scrollable body using Tab from inside the drawer and scroll it with the keyboard.
    let reached = false;
    for (let step = 0; step < 12; step += 1) {
      const isFocused = await dialog.evaluate((root) => {
        const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
          const cs = getComputedStyle(el);
          return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
        });
        return scrollable !== undefined && scrollable.contains(document.activeElement);
      });
      if (isFocused) {
        reached = true;
        break;
      }
      await page.keyboard.press("Tab");
    }
    expect(reached, `${label} scroll region is reachable by Tab`).toBe(true);
    const readScrollTop = () => dialog.evaluate((root) => {
      const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
        const cs = getComputedStyle(el);
        return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
      });
      return scrollable?.scrollTop ?? 0;
    });
    // Focusing a control inside the region may already have scrolled it to show that control.
    await dialog.evaluate((root) => {
      const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
        const cs = getComputedStyle(el);
        return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
      });
      if (scrollable) scrollable.scrollTop = 0;
    });
    expect(await readScrollTop()).toBe(0);
    await page.keyboard.press("PageDown");
    await expect.poll(readScrollTop, { message: `${label} scrollTop moves after PageDown` }).toBeGreaterThan(0);
  }
}

test("region actions fit beside their title or wrap under it, form drawer, info drawer and dialog actions stack primary-first at full width below 640 px, a three-action peek footer keeps its primary beside a More menu, and all stay natural width from 640 px up", { tag: "@matrix" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  await mockSession(page);
  await mockControlRoutes(page);
  await mockScopeRoutes(page);

  // 1. Region actions on a control record page (single-button and two-button regions).
  await page.goto("/controls/12");
  const evidenceRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  const reviewButton = evidenceRegion.getByRole("button", { name: "Review items", exact: true });
  const addEvidenceButton = evidenceRegion.getByRole("button", { name: "Add evidence", exact: true });
  await expect(reviewButton).toBeVisible();
  await expect(addEvidenceButton).toBeVisible();
  await expectRegionActions(
    evidenceRegion,
    [reviewButton, addEvidenceButton],
    viewportWidth,
    "Button and menu Region",
  );

  const requestsRegion = page.getByRole("region", { name: "Evidence requests", exact: true });
  const requestButton = requestsRegion.getByRole("button", { name: "Request evidence", exact: true });
  await expect(requestButton).toBeVisible();
  await expectRegionActions(
    requestsRegion,
    [requestButton],
    viewportWidth,
    "Single-button Region",
  );

  // 2. PeekPanel footer (ControlPeek: single "Open full record" footer link, Edit/Request in header ⋯ menu).
  await page.goto("/controls?peek=control%3A12");
  const controlPeek = page.getByRole("dialog", { name: control.title, exact: true });
  await expect(controlPeek).toBeVisible();
  await waitForFiniteAnimations(page);
  const controlOpenFull = controlPeek.getByRole("link", { name: "Open full record", exact: true });
  const controlFooter = controlPeek.locator(".oc-actions").last();
  await expectOverlayFooterOrdered(
    controlFooter,
    [controlOpenFull],
    ["Open full record"],
    [controlOpenFull],
    ["Open full record"],
    viewportWidth,
    "ControlPeek",
  );
  await controlPeek.getByRole("button", { name: `Actions for ${control.title}`, exact: true }).click();
  await expect(page.getByRole("menu").getByRole("menuitem")).toHaveText(["Edit control", "Request evidence"]);
  await page.keyboard.press("Escape");

  // 3. FormDrawer footer (Add scope entry: Save scope entry on top, Cancel last at < 640 px).
  await page.goto("/program-scope");
  await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
  const formDrawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(formDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  const drawerCancel = formDrawer.getByRole("button", { name: "Cancel", exact: true });
  const drawerSave = formDrawer.getByRole("button", { name: "Save scope entry", exact: true });
  await expectOverlayFooterOrdered(
    formDrawer.locator(".oc-actions"),
    [drawerCancel, drawerSave],
    ["Cancel", "Save scope entry"],
    [drawerSave, drawerCancel],
    ["Save scope entry", "Cancel"],
    viewportWidth,
    "FormDrawer",
  );
  await drawerCancel.click();
  await expect(formDrawer).toBeHidden();

  // 4. PeekPanel single-button footer (ScopeEntryDetail), FormDialog (Correct first day in scope),
  //    and destructive FormDialog custom footer preserving data-autofocus on Cancel (RetireScopeDialog).
  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expect(peek).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectActionsResponsive(
    peek.locator(".oc-actions"),
    [peek.getByRole("button", { name: "Edit", exact: true })],
    viewportWidth,
    "PeekPanel",
  );

  await peek.getByRole("button", { name: `More actions for ${scopeEntry.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  const formDialog = page.getByRole("dialog", { name: "Correct first day in scope" });
  await expect(formDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  const dialogCancel = formDialog.getByRole("button", { name: "Cancel", exact: true });
  const dialogSave = formDialog.getByRole("button", { name: "Save correction", exact: true });
  await expectOverlayFooterOrdered(
    formDialog.locator(".oc-actions"),
    [dialogCancel, dialogSave],
    ["Cancel", "Save correction"],
    [dialogSave, dialogCancel],
    ["Save correction", "Cancel"],
    viewportWidth,
    "FormDialog",
  );
  await dialogCancel.click();
  await expect(formDialog).toBeHidden();

  await peek.getByRole("button", { name: `More actions for ${scopeEntry.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();
  const retireDialog = page.getByRole("dialog", { name: `Retire ${scopeEntry.name}?` });
  await expect(retireDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  const retireCancel = retireDialog.getByRole("button", { name: "Cancel", exact: true });
  const retireConfirm = retireDialog.getByRole("button", { name: "Retire entry", exact: true });
  // Initial focus stays on Cancel (data-autofocus preserved) even when Retire entry is on top below 640 px.
  await expect(retireCancel).toBeFocused();
  await expectOverlayFooterOrdered(
    retireDialog.locator(".oc-actions"),
    [retireCancel, retireConfirm],
    ["Cancel", "Retire entry"],
    [retireConfirm, retireCancel],
    ["Retire entry", "Cancel"],
    viewportWidth,
    "RetireScopeDialog",
  );
  if (viewportWidth < 640) {
    await retireConfirm.focus();
    await page.keyboard.press("Tab");
    await expect(retireCancel).toBeFocused();
  }
  await retireCancel.click();
  await expect(retireDialog).toBeHidden();
  await peek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(peek).toBeHidden();
  // The account area sits behind Settings, so Settings closes first.
  await page.getByRole("button", { name: "Close settings", exact: true }).click();

  // 5. InfoDialog footer (About Open Compliance).
  const accountArea = await openAccountArea(page);
  await accountArea.getByRole("button", { name: "Operator" }).click();
  await page.getByRole("menuitem", { name: "About", exact: true }).click();
  const infoDialog = page.getByRole("dialog", { name: "About Open Compliance" });
  await expect(infoDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectActionsResponsive(
    infoDialog.locator(".oc-actions"),
    [infoDialog.getByRole("button", { name: "Close", exact: true })],
    viewportWidth,
    "InfoDialog",
  );
  await infoDialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(infoDialog).toBeHidden();

  // 6. Two-button InfoDrawer footer (PolicyInspectDrawer as reviewer: Record disposition + Open follow-up).
  const { engagementId, policyTitle } = await mockPolicyInspectEngagement(page);
  await page.goto(`/?view=engagements&engagement=${engagementId}&section=governance`);
  await page.getByRole("button", { name: `Inspect ${policyTitle}, version 1`, exact: true }).click();
  const policyDrawer = page.getByRole("dialog", { name: policyTitle, exact: true });
  await expect(policyDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  const followUpButton = policyDrawer.getByRole("button", { name: "Open follow-up", exact: true });
  const dispositionButton = policyDrawer.getByRole("button", { name: "Record disposition", exact: true });
  await expect(followUpButton).toBeVisible();
  await expect(dispositionButton).toBeVisible();
  await expectOverlayFooterOrdered(
    policyDrawer.locator(".oc-actions"),
    [followUpButton, dispositionButton],
    ["Open follow-up", "Record disposition"],
    [dispositionButton, followUpButton],
    ["Record disposition", "Open follow-up"],
    viewportWidth,
    "InfoDrawer (PolicyInspectDrawer)",
  );
  if (viewportWidth < 640) {
    await dispositionButton.focus();
    await page.keyboard.press("Tab");
    await expect(followUpButton).toBeFocused();
  }

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("VendorPeek keeps its NavigationRoot footer link and primary action on one row at every width", { tag: "@matrix" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockSession(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const vendorPage: VendorPage = {
    access: operator,
    tiering: vendorTiering,
    vendors: [payrollVendor],
    total: 1,
    nextBefore: null,
    hasMore: false,
    owners: [priya],
  };
  const vendorDetail: VendorDetail = {
    access: operator,
    tiering: vendorTiering,
    vendor: payrollVendor,
    reviews: [],
    revisions: [payrollVendor],
    revisionsNextBefore: null,
  };
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => route.fulfill({ json: vendorPage }));
  await page.route(`**/api/vendors/${payrollVendor.id}`, (route) => route.fulfill({ json: vendorDetail }));

  await page.goto(`/vendors?peek=vendor%3A${payrollVendor.id}`);
  const peek = page.getByRole("dialog", { name: payrollVendor.name, exact: true });
  await expect(peek).toBeVisible();
  await waitForFiniteAnimations(page);

  const openFullRecord = peek.getByRole("link", { name: "Open full record", exact: true });
  const recordReview = peek.getByRole("button", { name: "Record review", exact: true });
  await expect(openFullRecord).toBeVisible();
  await expect(recordReview).toBeVisible();
  const footer = peek.locator(".oc-actions");
  await expectActionsResponsive(footer, [openFullRecord, recordReview], viewportWidth, "VendorPeek", "row");
  expect(await actionDomLabels(footer), `VendorPeek DOM order at ${viewportWidth} px`).toEqual(["Open full record", "Record review"]);
  await expectPeekFactsAligned(peek, "VendorPeek");

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("Home peek footers wrapped in OriginScope keep their origin, two actions on one row and one action full width below 640 px", { tag: "@matrix" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  await mockOperatorWorkspace(page);
  await mockControlRoutes(page);

  const emptyGroup = { total: 0, items: [], nextCursor: null };
  await page.route(/\/api\/my-work(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-10T09:00:00Z",
        dueSoonDays: 7,
        asked: ["evidence_request", "control_review"],
        groups: {
          overdue: {
            total: 2,
            items: [
              {
                kind: "evidence_request",
                primaryAction: "upload_evidence",
                id: "301",
                parentId: control.id,
                revision: null,
                checkId: null,
                evidenceRevisionDigest: null,
                title: "Export quarterly access review log",
                detail: control.title,
                owner: priya,
                ownerActive: true,
                dueOn: "2026-12-01",
                waitingSince: null,
                count: 1,
              },
              {
                kind: "control_review",
                primaryAction: "review_control",
                id: control.id,
                parentId: null,
                revision: control.revision,
                checkId: null,
                evidenceRevisionDigest: null,
                title: control.title,
                detail: null,
                owner: priya,
                ownerActive: true,
                dueOn: "2026-12-02",
                waitingSince: null,
                count: 1,
              },
            ],
            nextCursor: null,
          },
          dueSoon: emptyGroup,
          upcoming: emptyGroup,
          waiting: emptyGroup,
          noDate: emptyGroup,
        },
      },
    }),
  );
  await page.route(`**/api/controls/${control.id}/evidence-requests/301`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        request: {
          id: "301",
          controlId: control.id,
          controlRevision: control.revision,
          controlTitle: control.title,
          prompt: "Attach the completed access review sign-off.",
          assigneeMemberId: operator.memberId,
          assigneeActive: true,
          assignee: priya,
          dueOn: "2026-12-01",
          status: "open",
          overdue: true,
          requestedAt: "2026-11-20T09:00:00Z",
          requestedByMemberId: operator.memberId,
          requestedBy: priya,
          submission: null,
          review: null,
        },
      },
    }),
  );

  // 1. EvidenceRequestPeek on Home: primary Upload evidence + OriginScope-wrapped secondary Open full record.
  await page.goto("/?peek=evidence_request%3A301");
  const requestPeek = page.getByRole("dialog", { name: "Export quarterly access review log", exact: true });
  await expect(requestPeek).toBeVisible();
  await waitForFiniteAnimations(page);
  const requestOpen = requestPeek.getByRole("link", { name: "Open full record", exact: true });
  const requestUpload = requestPeek.getByRole("button", { name: "Upload evidence", exact: true });
  await expect(requestOpen).toBeVisible();
  await expect(requestUpload).toBeVisible();
  expect(await requestOpen.evaluate((el) => el.closest("[data-oc-origin]")?.getAttribute("data-oc-origin"))).toBe("Home · Needs attention");
  const requestFooter = requestPeek.locator(".oc-actions").last();
  await expectActionsResponsive(requestFooter, [requestOpen, requestUpload], viewportWidth, "EvidenceRequestPeek with OriginScope", "row");
  expect(await actionDomLabels(requestFooter), `EvidenceRequestPeek DOM order at ${viewportWidth} px`)
    .toEqual(["Open full record", "Upload evidence"]);
  await page.keyboard.press("Escape");
  await expect(requestPeek).toBeHidden();

  // 2. ControlPeek on Home: OriginScope-wrapped secondary Open full record fills width below 640 px.
  await page.goto(`/?peek=control_review%3A${control.id}`);
  const homeControlPeek = page.getByRole("dialog", { name: control.title, exact: true });
  await expect(homeControlPeek).toBeVisible();
  await waitForFiniteAnimations(page);
  const homeOpenFull = homeControlPeek.getByRole("link", { name: "Open full record", exact: true });
  await expect(homeOpenFull).toBeVisible();
  expect(await homeOpenFull.evaluate((el) => el.closest("[data-oc-origin]")?.getAttribute("data-oc-origin"))).toBe("Home · Needs attention");
  await expectActionsResponsive(
    homeControlPeek.locator(".oc-actions").last(),
    [homeOpenFull],
    viewportWidth,
    "ControlPeek on Home with OriginScope",
  );

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("stretched action rows keep a More menu beside its adjacent button at 360 px and stack other buttons full width", { tag: "@matrix" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const complianceManager: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: operator.memberId,
    role: "operator",
    presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
      { capability: "approval", reach: "workspace" },
    ],
  };
  const check: Check = {
    id: `google-directory-2sv-${"4f9a1c07".repeat(8)}`,
    title: "Super admin 2-Step Verification",
    repository: "Google Workspace C03n7wnd",
    status: "failed",
    checkedAt: "2026-12-02T09:00:00Z",
    description: "Every super admin enforces 2-Step Verification.",
    rule: "Super admins must enforce 2-Step Verification.",
    observations: [],
    source: {
      provider: "google_workspace",
      targetName: "Google Workspace C03n7wnd",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };
  const emptyGroup = { total: 0, items: [], nextCursor: null };
  const makeFixedTask = (fixerMayVerify: boolean) => ({
    id: "61",
    sourceKind: "review_disposition",
    sourceId: check.id,
    checkId: check.id,
    title: "Enforce 2-Step Verification for every super admin",
    targetName: null,
    provider: null,
    failedAt: check.checkedAt,
    owner: priya,
    unowned: false,
    severity: "high",
    defaultDueOn: null,
    dueOn: null,
    dueReason: null,
    overdue: false,
    status: "fixed",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: { id: "81", version: 1, title: "Super admin enforcement settings" },
    fixedAt: "2026-12-09T10:00:00Z",
    fixedBy: priya,
    selfVerified: false,
    fixerMayVerify,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: { result: "failed", description: check.description, observations: [] },
    history: [],
  });
  let fixerMayVerify = true;

  await mockSession(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: complianceManager,
      asOf: "2026-12-10T10:00:00Z",
      dueSoonDays: 7,
      asked: ["remediation_task"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: emptyGroup,
        noDate: {
          total: 1,
          items: [{
            kind: "remediation_task",
            primaryAction: "verify_fix",
            id: "61",
            parentId: null,
            revision: null,
            checkId: check.id,
            evidenceRevisionDigest: null,
            title: "Enforce 2-Step Verification for every super admin",
            detail: null,
            dueOn: null,
            waitingSince: null,
            count: 1,
          }],
          nextCursor: null,
        },
      },
    },
  }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) =>
    route.fulfill({ json: makeFixedTask(fixerMayVerify) }));

  // 1a. RemediationTaskDrawer footer with two buttons + MoreMenu (Verify fix + More actions + Cancel).
  await page.goto("/my-work");
  await page.getByRole("listitem").filter({ hasText: "Enforce 2-Step Verification" }).getByRole("link", { name: "Enforce 2-Step Verification for every super admin", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Enforce 2-Step Verification for every super admin" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  const verifyBtn = drawer.getByRole("button", { name: "Verify fix", exact: true });
  const moreFixBtn = drawer.getByRole("button", { name: "More actions for this fix", exact: true });
  const cancelBtn = drawer.getByRole("button", { name: "Cancel", exact: true });
  await expect(verifyBtn).toBeVisible();
  await expect(moreFixBtn).toBeVisible();
  await expect(cancelBtn).toBeVisible();
  await expectRowWithMoreMenu(
    drawer.locator(".oc-actions"),
    viewportWidth < 640 ? [verifyBtn, cancelBtn] : [cancelBtn, verifyBtn],
    moreFixBtn,
    viewportWidth < 640
      ? ["Verify fix", "More actions for this fix", "Cancel"]
      : ["Cancel", "More actions for this fix", "Verify fix"],
    viewportWidth,
    "RemediationTaskDrawer (2 buttons + MoreMenu)",
  );
  if (viewportWidth < 640) {
    await verifyBtn.focus();
    await page.keyboard.press("Tab");
    await expect(moreFixBtn).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(cancelBtn).toBeFocused();
  }
  await cancelBtn.click();
  await expect(drawer).toBeHidden();

  // 1b. RemediationTaskDrawer footer with one button + MoreMenu (Close + More actions) stays on one row.
  fixerMayVerify = false;
  await page.getByRole("listitem").filter({ hasText: "Enforce 2-Step Verification" }).getByRole("link", { name: "Enforce 2-Step Verification for every super admin", exact: true }).click();
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  const closeFooterBtn = drawer.locator(".oc-actions").getByRole("button", { name: "Close", exact: true });
  await expect(closeFooterBtn).toBeVisible();
  await expect(moreFixBtn).toBeVisible();
  await expectRowWithMoreMenu(
    drawer.locator(".oc-actions"),
    [closeFooterBtn],
    moreFixBtn,
    ["Close", "More actions for this fix"],
    viewportWidth,
    "RemediationTaskDrawer (1 button + MoreMenu)",
  );
  await closeFooterBtn.click();
  await expect(drawer).toBeHidden();

  // 2. PageHeader with a secondary, a primary and a MoreMenu (Changes): the secondary joins the menu below 640 px.
  await mockOperatorWorkspace(page);
  await page.goto("/changes");
  const changesHeader = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "Changes" }) });
  await expectHeaderActions(
    changesHeader,
    { primary: "New change", menu: "More change register actions", secondary: "Import CSV" },
    viewportWidth,
    "Changes PageHeader (secondary + primary + MoreMenu)",
  );

  // 3. PageHeader with one primary and a MoreMenu (Incidents): the title, the menu and the primary share a line.
  await page.goto("/incidents");
  const incidentsHeader = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "Incidents" }) });
  await expectHeaderActions(
    incidentsHeader,
    { primary: "Record incident", menu: "More incident actions" },
    viewportWidth,
    "Incidents PageHeader (primary + MoreMenu)",
  );

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("Pin document shows every long version option in full at 360 px without cutting text", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const longTitle = "Quarterly privileged access review register for production systems (Q4 2026)";
  const tokenPrimary = "Quarterly access review automation script (EU production primary)";
  const tokenSecondary = "Quarterly access review automation script (EU production secondary)";
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };

  await mockSession(page);
  await mockControlRoutes(page);
  const versions = [
    documentVersion({
      version: 2,
      digest: `sha256:${"a7".repeat(32)}`,
      sizeBytes: 50211,
      contentType: "application/pdf",
      fileName: "access-review-q4-v2.pdf",
      uploadedByMemberId: operator.memberId,
      uploadedAt: "2026-11-02T08:00:00Z",
      uploadedThrough: tokenPrimary,
    }),
    documentVersion({
      version: 1,
      digest: `sha256:${"4e".repeat(32)}`,
      sizeBytes: 48213,
      contentType: "application/pdf",
      fileName: "access-review-q4-v1.pdf",
      uploadedByMemberId: operator.memberId,
      uploadedAt: "2026-10-02T08:15:00Z",
      uploadedThrough: tokenSecondary,
    }),
  ] as const;
  const reviewRegister = apiDocument("7", longTitle, versions[0]);
  await page.route((url) => url.pathname === "/api/documents", (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [reviewRegister],
        total: 1,
        nextBefore: null,
        limits,
      },
    }));
  await page.route((url) => url.pathname === "/api/documents/7", (route) =>
    route.fulfill({
      json: {
        access: operator,
        document: reviewRegister,
        limits,
        nextBefore: null,
        versions,
      },
    }));

  await page.goto("/controls/12");
  await page.getByRole("region", { name: "Evidence items", exact: true }).getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await expectOverlayFooterOrdered(
    drawer.locator(".oc-actions"),
    [
      drawer.getByRole("button", { name: "Cancel", exact: true }),
      drawer.getByRole("button", { name: "Pin document", exact: true }),
    ],
    ["Cancel", "Pin document"],
    [
      drawer.getByRole("button", { name: "Pin document", exact: true }),
      drawer.getByRole("button", { name: "Cancel", exact: true }),
    ],
    ["Pin document", "Cancel"],
    viewportWidth,
    "Pin document FormDrawer",
  );

  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: longTitle }).click();

  const versionCombo = drawer.getByRole("combobox", { name: "Version" });
  await expect(versionCombo).toContainText(tokenPrimary);
  await versionCombo.click();

  const options = page.getByRole("option");
  await expect(options).toHaveCount(2);

  for (const token of [tokenPrimary, tokenSecondary]) {
    const option = options.filter({ hasText: token });
    await expect(option).toBeVisible();
    const geometry = await option.evaluate((el) => {
      const rect = el.getBoundingClientRect();
      const truncated = Array.from(el.querySelectorAll("span")).filter((span) => {
        const cs = getComputedStyle(span);
        return span.scrollWidth > span.clientWidth + 1 || cs.textOverflow === "ellipsis" || cs.whiteSpace === "nowrap";
      }).map((span) => ({
        text: span.textContent?.trim(),
        scrollWidth: span.scrollWidth,
        clientWidth: span.clientWidth,
        whiteSpace: getComputedStyle(span).whiteSpace,
        textOverflow: getComputedStyle(span).textOverflow,
      }));
      return {
        x: rect.x,
        right: rect.right,
        height: rect.height,
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        truncated,
      };
    });

    expect(geometry.truncated, `option for ${token} must not clip or ellipsize`).toEqual([]);
    expect(geometry.scrollWidth, `option for ${token} must not overflow horizontally`).toBeLessThanOrEqual(geometry.clientWidth + 1);
    expect(geometry.x).toBeGreaterThanOrEqual(0);
    expect(geometry.right).toBeLessThanOrEqual(viewportWidth + 1);
    if (viewportWidth < 640) {
      expect(geometry.height, `long version option wraps to multiple lines at 360 px`).toBeGreaterThan(40);
    }
  }

  // Select the second option and verify the closed trigger also keeps the text unclipped.
  await options.filter({ hasText: tokenSecondary }).click();
  await expect(versionCombo).toContainText(tokenSecondary);
  const triggerTruncated = await versionCombo.evaluate((el) =>
    Array.from(el.querySelectorAll("span")).filter((span) =>
      span.scrollWidth > span.clientWidth + 1 || getComputedStyle(span).textOverflow === "ellipsis",
    ).length,
  );
  expect(triggerTruncated, "selected Version trigger shows full text without ellipsis").toBe(0);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("Program scope peek scrolls by keyboard at 360 px and passes the accessibility scan without exceptions", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockScopeRoutes(page);

  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expectScrollableDrawerKeyboardAccessible(page, peek, "Program scope peek");
});

test("scrolling InfoDrawer content is reachable and scrollable by keyboard at 360 px", { tag: "@narrow" }, async ({ page }) => {
  const checkedAt = "2026-12-04T10:00:00Z";
  const manyObservations = Array.from({ length: 8 }, (_, index) => ({
    label: `DNS TXT observation ${index + 1}`,
    detail: `v=spf1 include:_spf${index + 1}.northwind.example include:mailgun${index + 1}.org ~all`,
    source: `DNS TXT northwind.example record ${index + 1} through the system resolver`,
    observedAt: checkedAt,
  }));
  const spfResult: EmailDomainResult = {
    ruleId: "email-domain-spf-record-published",
    title: "SPF record published",
    outcome: "insufficient_evidence",
    description: "SPF lookup returned multiple TXT records that require verification across sending services.",
    checkedAt,
    statement: "Every sending domain must publish exactly one SPF record listing all authorized mail senders.",
    howToFix: "Consolidate all approved mail senders into one SPF TXT record at the domain apex and remove duplicate v=spf1 entries so receiving mail servers evaluate authorization consistently.",
    coverage: "unknown",
    observations: manyObservations,
  };
  const state: EmailDomainsState = {
    access: operator,
    resolver: "the system resolver",
    domains: [{
      name: "northwind.example",
      sendsMail: true,
      selectors: ["google", "selector1"],
      dnssec: "not_signed",
      lastCheckedAt: checkedAt,
      addedAt: "2026-12-03T10:00:00Z",
      results: [spfResult],
    }],
    schedule: { intervalHours: 24, nextRunAt: "2026-12-05T10:00:00Z" },
    lastRun: { finishedAt: checkedAt, complete: false },
    running: false,
  };

  await mockSession(page);
  await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, (route) => route.fulfill({ json: state }));
  await page.goto("/email-domains");
  await page.getByRole("table", { name: "Email domain tests" }).getByRole("link", { name: "SPF record published" }).click();

  const drawer = page.getByRole("dialog", { name: "SPF record published" });
  await expectScrollableDrawerKeyboardAccessible(page, drawer, "Email domain ResultDrawer InfoDrawer");
});

test("StatementPeek Export statement dialog, running export, and ready file survive crossing 640 px", { tag: "@webkit" }, async ({ page }) => {
  type StatementHeader = components["schemas"]["StatementHeader"];
  type StatementEntry = components["schemas"]["StatementEntry"];

  const statementTimestamp = "2026-12-03T11:12:13.123456Z";
  const statement: StatementHeader = {
    id: "48",
    title: "Operating scope statement",
    entryCount: 1,
    createdAt: statementTimestamp,
    createdByMemberId: operator.memberId,
    createdBy: priya,
  };
  const statementEntries: StatementEntry[] = [{
    controlId: "12",
    controlRevision: 2,
    controlTitle: control.title,
    controlScope: control.scope,
    applicability: "applicable",
    controlApplicabilityRationale: null,
    rationale: null,
    implementationStatus: "implemented",
    frameworkCitations: [{ id: "19", framework: "soc2", edition: "2017", referenceCode: "CC6.1" }],
  }];
  const { createdBy: _author, ...exportedStatement } = statement;
  const expectedFilename = `applicability-statement-${statement.id}.json`;
  const exportBytes = `${JSON.stringify({ formatVersion: 1, statement: exportedStatement, entries: statementEntries }, null, 2)}\n`;

  let markExportRequested!: () => void;
  const exportRequested = new Promise<void>((resolve) => {
    markExportRequested = resolve;
  });
  let releaseExport!: () => void;
  const exportGate = new Promise<void>((resolve) => {
    releaseExport = resolve;
  });
  let exportAborted = false;
  page.on("requestfailed", (request) => {
    if (request.url().includes(`/api/program/applicability-statements/${statement.id}/export`)) {
      exportAborted = true;
    }
  });

  await mockSession(page);
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [statement], nextBefore: null } }));
  await page.route(`**/api/program/applicability-statements/${statement.id}`, (route) =>
    route.fulfill({ json: { access: operator, statement, entries: statementEntries, nextBefore: null } }));
  await page.route(`**/api/program/applicability-statements/${statement.id}/export`, async (route) => {
    markExportRequested();
    await exportGate;
    await route.fulfill({
      status: 200,
      headers: {
        "content-type": "application/json",
        "content-disposition": `attachment; filename=${expectedFilename}`,
      },
      body: exportBytes,
    });
  });

  await page.setViewportSize({ width: 768, height: 800 });
  await page.goto(`/applicability-statements?peek=statement%3A${statement.id}`);
  const statementPeek = page.getByRole("dialog", { name: statement.title, exact: true });
  await expect(statementPeek).toBeVisible();
  await waitForFiniteAnimations(page);
  const peekFooter = statementPeek.locator(".oc-actions").last();
  await expect.poll(() => actionDomLabels(peekFooter)).toEqual(["Open full record", "Export statement"]);

  await peekFooter.getByRole("button", { name: "Export statement", exact: true }).click();
  const exportDialog = page.getByRole("dialog", { name: "Export statement" });
  await expect(exportDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  const exportFooter = exportDialog.locator(".oc-actions");
  await expect.poll(() => actionDomLabels(exportFooter)).toEqual(["Cancel", "Download JSON"]);

  await page.setViewportSize({ width: 360, height: 800 });
  await expect.poll(() => actionDomLabels(exportFooter)).toEqual(["Download JSON", "Cancel"]);
  await expect.poll(() => actionDomLabels(peekFooter)).toEqual(["Open full record", "Export statement"]);
  await expect(exportDialog).toBeVisible();

  await page.setViewportSize({ width: 768, height: 800 });
  await expect.poll(() => actionDomLabels(exportFooter)).toEqual(["Cancel", "Download JSON"]);
  await expect.poll(() => actionDomLabels(peekFooter)).toEqual(["Open full record", "Export statement"]);
  await expect(exportDialog).toBeVisible();

  // Start export, resize 768 -> 360 while in flight, finish export, then resize 360 -> 768 with ready file.
  const downloadPromise = page.waitForEvent("download");
  await exportFooter.getByRole("button", { name: "Download JSON", exact: true }).click();
  await exportRequested;

  await page.setViewportSize({ width: 360, height: 800 });
  await expect.poll(() => actionDomLabels(exportFooter)).toEqual([expect.stringContaining("Download JSON"), "Cancel"]);
  await expect(exportDialog).toBeVisible();
  expect(exportAborted, "in-flight statement export must not abort across 640 px").toBe(false);

  releaseExport();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe(expectedFilename);

  const readyLink = exportDialog.getByRole("link", { name: `Download ${expectedFilename}`, exact: true });
  await expect(readyLink).toBeVisible();
  const readyHrefBefore = await readyLink.getAttribute("href");
  expect(readyHrefBefore).toMatch(/^blob:/);

  await page.setViewportSize({ width: 768, height: 800 });
  await expect.poll(() => actionDomLabels(peekFooter)).toEqual(["Open full record", "Export statement"]);
  await expect(exportDialog).toBeVisible();
  await expect(readyLink).toBeVisible();
  expect(await readyLink.getAttribute("href")).toBe(readyHrefBefore);

  await exportDialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(exportDialog).toBeHidden();
});

test("RetireScopeDialog and FormDrawer keep focus and button identity on Cancel when resizing across 640 px", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page);
  await mockScopeRoutes(page);

  // 1. RetireScopeDialog (custom children footer): focus and DOM node identity survive 768 -> 360 -> 768.
  await page.setViewportSize({ width: 768, height: 800 });
  await page.goto("/program-scope?entry=22");
  const scopePeek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expect(scopePeek).toBeVisible();
  await waitForFiniteAnimations(page);
  await scopePeek.getByRole("button", { name: `More actions for ${scopeEntry.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();

  const retireDialog = page.getByRole("dialog", { name: `Retire ${scopeEntry.name}?` });
  await expect(retireDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  const retireFooter = retireDialog.locator(".oc-actions");
  const retireCancel = retireFooter.getByRole("button", { name: "Cancel", exact: true });
  const retireConfirm = retireFooter.getByRole("button", { name: "Retire entry", exact: true });
  await expect(retireCancel).toBeFocused();
  await expect.poll(() => actionDomLabels(retireFooter)).toEqual(["Cancel", "Retire entry"]);

  const retireCancelHandle = await retireCancel.elementHandle();
  const retireConfirmHandle = await retireConfirm.elementHandle();
  expect(retireCancelHandle).not.toBeNull();
  expect(retireConfirmHandle).not.toBeNull();

  await page.setViewportSize({ width: 360, height: 800 });
  await expect.poll(() => actionDomLabels(retireFooter)).toEqual(["Retire entry", "Cancel"]);
  await expect(retireCancel, "Cancel stays focused when RetireScopeDialog shrinks below 640 px").toBeFocused();
  expect(await page.evaluate((el) => document.activeElement === el, retireCancelHandle!)).toBe(true);
  expect(await retireCancel.evaluate((node, orig) => node === orig, retireCancelHandle!)).toBe(true);
  expect(await retireConfirm.evaluate((node, orig) => node === orig, retireConfirmHandle!)).toBe(true);

  await page.setViewportSize({ width: 768, height: 800 });
  await expect.poll(() => actionDomLabels(retireFooter)).toEqual(["Cancel", "Retire entry"]);
  await expect(retireCancel, "Cancel stays focused when RetireScopeDialog widens past 640 px").toBeFocused();
  expect(await page.evaluate((el) => document.activeElement === el, retireCancelHandle!)).toBe(true);
  expect(await retireCancel.evaluate((node, orig) => node === orig, retireCancelHandle!)).toBe(true);
  expect(await retireConfirm.evaluate((node, orig) => node === orig, retireConfirmHandle!)).toBe(true);

  await retireConfirm.focus();
  await expect(retireConfirm).toBeFocused();
  await page.setViewportSize({ width: 360, height: 800 });
  await expect.poll(() => actionDomLabels(retireFooter)).toEqual(["Retire entry", "Cancel"]);
  await expect(retireConfirm, "Destructive action stays focused when shrinking below 640 px").toBeFocused();
  await page.setViewportSize({ width: 768, height: 800 });
  await expect.poll(() => actionDomLabels(retireFooter)).toEqual(["Cancel", "Retire entry"]);
  await expect(retireConfirm, "Destructive action stays focused when widening past 640 px").toBeFocused();

  await retireCancelHandle!.dispose();
  await retireConfirmHandle!.dispose();
  await retireCancel.click();
  await expect(retireDialog).toBeHidden();

  // 2. FormDrawer (structured mode): focusing Cancel and crossing 640 px keeps focus on the same Cancel button.
  await page.setViewportSize({ width: 768, height: 800 });
  await page.goto("/program-scope");
  await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
  const formDrawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(formDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  const drawerFooter = formDrawer.locator(".oc-actions");
  const drawerCancel = drawerFooter.getByRole("button", { name: "Cancel", exact: true });
  const drawerSave = drawerFooter.getByRole("button", { name: "Save scope entry", exact: true });
  await expect.poll(() => actionDomLabels(drawerFooter)).toEqual(["Cancel", "Save scope entry"]);

  await drawerCancel.focus();
  await expect(drawerCancel).toBeFocused();
  const drawerCancelHandle = await drawerCancel.elementHandle();
  const drawerSaveHandle = await drawerSave.elementHandle();
  expect(drawerCancelHandle).not.toBeNull();
  expect(drawerSaveHandle).not.toBeNull();

  await page.setViewportSize({ width: 360, height: 800 });
  await expect.poll(() => actionDomLabels(drawerFooter)).toEqual(["Save scope entry", "Cancel"]);
  await expect(drawerCancel, "Cancel stays focused when FormDrawer shrinks below 640 px").toBeFocused();
  expect(await page.evaluate((el) => document.activeElement === el, drawerCancelHandle!)).toBe(true);
  expect(await drawerCancel.evaluate((node, orig) => node === orig, drawerCancelHandle!)).toBe(true);
  expect(await drawerSave.evaluate((node, orig) => node === orig, drawerSaveHandle!)).toBe(true);

  await page.setViewportSize({ width: 768, height: 800 });
  await expect.poll(() => actionDomLabels(drawerFooter)).toEqual(["Cancel", "Save scope entry"]);
  await expect(drawerCancel, "Cancel stays focused when FormDrawer widens past 640 px").toBeFocused();
  expect(await page.evaluate((el) => document.activeElement === el, drawerCancelHandle!)).toBe(true);
  expect(await drawerCancel.evaluate((node, orig) => node === orig, drawerCancelHandle!)).toBe(true);
  expect(await drawerSave.evaluate((node, orig) => node === orig, drawerSaveHandle!)).toBe(true);

  await drawerCancelHandle!.dispose();
  await drawerSaveHandle!.dispose();
  await drawerCancel.click();
  await expect(formDrawer).toBeHidden();
});

test("VendorRecord header keeps Start review reachable and More actions on the title line at 360 px after tier is set", { tag: "@narrow" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const tieringWithQuestions: Tiering = {
    ...vendorTiering,
    questions: [
      {
        id: "system_access",
        text: "Does the vendor get access to your systems or networks?",
        source: "ISO/IEC 27001:2022 A.5.19",
        options: [
          { id: "no", label: "No system access", tier: "low" },
          { id: "yes", label: "Has system access", tier: "medium" },
        ],
      },
      {
        id: "operational_criticality",
        text: "Would an outage stop core operations?",
        source: "ISO/IEC 27001:2022 A.5.30",
        options: [
          { id: "low", label: "No operational impact", tier: "low" },
          { id: "high", label: "Stops core operations", tier: "high" },
        ],
      },
    ],
  };

  let currentVendor: Vendor = {
    ...payrollVendor,
    id: "19",
    name: "Relay Mail",
    status: "proposed",
    dataShared: "none",
    tier: null,
    tierAnswers: null,
    tierAssessedOn: null,
    lastReviewedOn: null,
    nextReviewOn: null,
    reviewState: "not_scheduled",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
    approvedOn: null,
    approvedByMemberId: null,
    approvedBy: null,
    approvalConditions: null,
    change: "created",
    revision: 1,
  };
  let releaseReload!: () => void;
  const reloadGate = new Promise<void>((resolve) => {
    releaseReload = resolve;
  });
  let detailCalls = 0;

  await mockSession(page);
  await page.route(`**/api/vendors/${currentVendor.id}`, async (route) => {
    detailCalls += 1;
    // Wait until TierDrawer finishes exiting before returning the tiered record so no exit-transition
    // re-render masks an inner unstretched <Actions> wiping data-oc-inline-with-compact.
    if (detailCalls >= 2) await reloadGate;
    await route.fulfill({
      json: {
        access: operator,
        tiering: tieringWithQuestions,
        vendor: currentVendor,
        reviews: [],
        revisions: [currentVendor],
        revisionsNextBefore: null,
      } satisfies VendorDetail,
    });
  });
  await page.route(`**/api/vendors/${currentVendor.id}/tier`, (route) => {
    const body = route.request().postDataJSON() as { answers: Record<string, string> };
    currentVendor = {
      ...currentVendor,
      tier: "high",
      tierAnswers: body.answers,
      tierAssessedOn: "2026-12-10",
      change: "tiered",
      revision: 2,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: currentVendor } });
  });

  await page.goto(`/?view=vendors&vendor=${currentVendor.id}`);
  const vendorHeader = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: currentVendor.name }) });
  await expect(vendorHeader.getByRole("button", { name: "Answer tier questions", exact: true })).toBeVisible();
  await expect(vendorHeader.getByRole("link", { name: "Start review", exact: true })).toHaveCount(0);

  await vendorHeader.getByRole("button", { name: "Answer tier questions", exact: true }).click();
  const tierDrawer = page.getByRole("dialog", { name: "Answer tier questions", exact: true });
  await expect(tierDrawer).toBeVisible();
  await tierDrawer.getByRole("radio", { name: "Has system access", exact: true }).check();
  await tierDrawer.getByRole("radio", { name: "Stops core operations", exact: true }).check();
  await tierDrawer.getByRole("button", { name: "Set tier", exact: true }).click();
  await expect(tierDrawer).toBeHidden();
  await waitForFiniteAnimations(page);

  releaseReload();

  const startReviewLink = vendorHeader.getByRole("link", { name: "Start review", exact: true });
  const vendorMoreBtn = vendorHeader.getByRole("button", { name: `More actions for ${currentVendor.name}`, exact: true });
  await expect(vendorMoreBtn).toBeVisible();
  await expect(startReviewLink).toBeVisible();
  if (viewportWidth < 640) {
    // Below 640 px the menu shares the title's line, and a review can still be recorded from it.
    const [titleBox, menuBox] = await Promise.all([
      vendorHeader.getByRole("heading", { level: 1 }).boundingBox(),
      vendorMoreBtn.boundingBox(),
    ]);
    expect(menuBox!.y, "More actions shares the title line").toBeLessThan(titleBox!.y + titleBox!.height);
    expect(menuBox!.y + menuBox!.height, "More actions shares the title line").toBeGreaterThan(titleBox!.y);
    await vendorMoreBtn.click();
    await expect(page.getByRole("menuitem", { name: "Record review", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
  }
});

test("Vulnerabilities header recovers from list unavailable and typing in a FormDrawer leaves Actions observer stable at 360 px", { tag: "@narrow" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const vulnFinding: Vulnerability = {
    id: "101",
    source: "scanner_import",
    title: "OpenSSL TLS heap overflow in payments gateway",
    description: "Scanner detected an unpatched OpenSSL library on the payments gateway container image.",
    affectedScopeId: "22",
    affectedScope: { id: "22", kind: "environment", name: "Production" },
    severity: "high",
    severityScale: "cvss_v3",
    cvssScore: 8.1,
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    foundAt: "2026-11-01",
    dueDate: "2026-12-01",
    policyDaysAtRecording: 30,
    ownerMemberId: priya.id,
    owner: priya,
    ownerActive: true,
    status: "open",
    timeliness: "open_past_due",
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
    scannerName: "Trivy",
    externalKey: "trivy:payments-api:CVE-2026-41001",
    importBatchId: "batch-7",
    acceptance: null,
    acceptanceExpired: false,
    falsePositiveProposal: null,
    createdAt: "2026-11-01T09:00:00Z",
    createdByMemberId: priya.id,
    createdBy: priya,
    updatedAt: "2026-11-01T09:00:00Z",
    updatedByMemberId: priya.id,
    updatedBy: priya,
  };
  const vulnSummary: VulnerabilitySummary = {
    total: 1,
    open: 1,
    inProgress: 0,
    openPastDue: 1,
    fixedOnTime: 0,
    fixedLate: 0,
    accepted: 0,
    falsePositive: 0,
  };
  let vulnCalls = 0;

  await mockSession(page);
  await mockScopeRoutes(page);
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    vulnCalls += 1;
    if (vulnCalls === 1) {
      return route.fulfill({
        json: {
          access: { ...operator, workspaceId: "stale-workspace" },
          vulnerabilities: [],
          nextBefore: null,
          summary: vulnSummary,
        },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        vulnerabilities: [vulnFinding],
        nextBefore: null,
        summary: vulnSummary,
      },
    });
  });

  // 1. Vulnerabilities header recovers from list.unavailable and keeps its actions in the shape page-header.md gives.
  await page.goto("/vulnerabilities");
  const vulnHeader = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "Vulnerabilities" }) });
  const addVulnBtn = vulnHeader.getByRole("button", { name: "Add vulnerability", exact: true });
  const vulnMoreBtn = vulnHeader.getByRole("button", { name: "More vulnerability register actions", exact: true });
  await expect(addVulnBtn).toBeVisible();
  await expect(vulnMoreBtn).toBeVisible();
  await expect.poll(() => vulnCalls).toBeGreaterThanOrEqual(2);

  if (viewportWidth < 640) {
    await expectHeaderActions(
      vulnHeader,
      { primary: "Add vulnerability", menu: "More vulnerability register actions", secondary: "Import CSV" },
      viewportWidth,
      "Vulnerabilities header after list.unavailable recovery",
    );

    // The header keeps its shape across 768 -> 360.
    await page.setViewportSize({ width: 768, height: 800 });
    await expectHeaderActions(
      vulnHeader,
      { primary: "Add vulnerability", menu: "More vulnerability register actions" },
      768,
      "Vulnerabilities header at 768",
    );
    await page.setViewportSize({ width: 360, height: 800 });
    await expectHeaderActions(
      vulnHeader,
      { primary: "Add vulnerability", menu: "More vulnerability register actions", secondary: "Import CSV" },
      360,
      "Vulnerabilities header after dynamic narrow mount",
    );

    // Typing in the register search re-renders the header without moving its actions.
    const menuBeforeTyping = await vulnMoreBtn.boundingBox();
    const searchInput = page.getByRole("searchbox", { name: "Search", exact: true });
    await searchInput.click();
    await searchInput.pressSequentially("tls");
    await expect(searchInput).toHaveValue("tls");
    expect(await vulnMoreBtn.boundingBox(), "typing in the search leaves the header actions in place").toEqual(menuBeforeTyping);

    // 2. Typing in a FormDrawer leaves the footer Actions observer and attribute stable.
    await page.goto("/program-scope");
    await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
    const formDrawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
    await expect(formDrawer).toBeVisible();
    await waitForFiniteAnimations(page);
    const drawerFooter = formDrawer.locator(".oc-actions-stretched");
    await expect(drawerFooter).toBeVisible();

    await drawerFooter.evaluate((footerEl) => {
      const state = { observeCalls: 0, attrCalls: 0, restore: () => {} };
      const origObserve = MutationObserver.prototype.observe;
      const origSetAttr = Element.prototype.setAttribute;
      const origRemoveAttr = Element.prototype.removeAttribute;
      MutationObserver.prototype.observe = function (target, options) {
        if (target === footerEl) state.observeCalls += 1;
        return origObserve.call(this, target, options);
      };
      Element.prototype.setAttribute = function (name, value) {
        if (this === footerEl && name === "data-oc-inline-with-compact") state.attrCalls += 1;
        return origSetAttr.call(this, name, value);
      };
      Element.prototype.removeAttribute = function (name) {
        if (this === footerEl && name === "data-oc-inline-with-compact") state.attrCalls += 1;
        return origRemoveAttr.call(this, name);
      };
      state.restore = () => {
        MutationObserver.prototype.observe = origObserve;
        Element.prototype.setAttribute = origSetAttr;
        Element.prototype.removeAttribute = origRemoveAttr;
      };
      (footerEl as HTMLElement & { __ocSpy?: typeof state }).__ocSpy = state;
    });

    const nameInput = formDrawer.getByRole("textbox", { name: "Name" });
    await nameInput.click();
    await nameInput.pressSequentially("Staging");
    await expect(nameInput).toHaveValue("Staging");

    const spyResult = await drawerFooter.evaluate((footerEl) => {
      const holder = footerEl as HTMLElement & {
        __ocSpy?: { observeCalls: number; attrCalls: number; restore: () => void };
      };
      const spy = holder.__ocSpy;
      spy?.restore();
      delete holder.__ocSpy;
      return { observeCalls: spy?.observeCalls ?? -1, attrCalls: spy?.attrCalls ?? -1 };
    });
    expect(spyResult.observeCalls, "typing in FormDrawer must not recreate Actions MutationObserver").toBe(0);
    expect(spyResult.attrCalls, "typing in FormDrawer must not churn data-oc-inline-with-compact").toBe(0);
  }
});

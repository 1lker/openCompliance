import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockPeriodPreview } from "./periodPreviewMock";
import { scanAccessibility } from "./support/accessibility";
import {
  check,
  digest,
  engagementRecord,
  memberRow,
  mockOperatorWorld,
  mockReviewerWorld,
  northwindWorld,
  operator,
  priya,
  reviewerRecord,
} from "./support/auditTeamMocks";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType, routeAssuranceChoices, routeContinuity } from "./support/engagementAssurance";
import {
  checkCandidate,
  manualEvidenceCandidate,
  policyCandidate,
  prowlerEvidenceCandidate,
  reportCandidate,
  routeEvidenceCandidates,
  showTrayItems,
  statementCandidate,
  trayCount,
  continueToEvidence,
  changeScopeStep,
  fillEngagement,
} from "./support/engagementPicker";
import { person } from "./support/people";
import { expectToastsClearedByForm, notifications } from "./support/toast";

type Schemas = components["schemas"];
type PolicySummary = Schemas["PolicySummary"];
type PolicyTimelineVersion = Schemas["PolicyTimelineVersion"];
type PolicyRosterResponse = Schemas["PolicyRosterResponse"];

const POLICY_ID = "49";
const POLICY_TITLE = "Example change approval policy (synthetic)";
const DIGEST_V1 = `sha256:${"1".repeat(64)}`;
const DIGEST_V2 = `sha256:${"2".repeat(64)}`;
const ROSTER_DIGEST_V1 = `sha256:${"a".repeat(64)}`;
const DIGEST_HELD = `sha256:${"5".repeat(64)}`;
const DIGEST_NEW = `sha256:${"6".repeat(64)}`;

const approvalV1: Schemas["PolicyApprovalRecord"] = {
  decision: "approved",
  reason: "Approved initial change management standard.",
  reviewedAt: "2025-01-01T09:00:00Z",
  reviewedByMemberId: operator.memberId,
  reviewedBy: person(operator.memberId, "Ilker Yoru"),
  singleOperator: false,
  publishedAt: "2025-01-01T09:00:00Z",
  publishedByMemberId: operator.memberId,
  publishedBy: person(operator.memberId, "Ilker Yoru"),
  approvalRecorded: true,
};

const approvalV2: Schemas["PolicyApprovalRecord"] = {
  decision: "approved",
  reason: "Added emergency change post-review window.",
  reviewedAt: "2025-06-01T09:00:00Z",
  reviewedByMemberId: operator.memberId,
  reviewedBy: person(operator.memberId, "Ilker Yoru"),
  singleOperator: false,
  publishedAt: "2025-06-01T09:00:00Z",
  publishedByMemberId: operator.memberId,
  publishedBy: person(operator.memberId, "Ilker Yoru"),
  approvalRecorded: true,
};

const publishedPolicy: PolicySummary = {
  id: POLICY_ID,
  title: POLICY_TITLE,
  currentRevision: 2,
  currentState: "in_force",
  latestPublishedRevision: 2,
  lastPublishedAt: "2025-06-01T09:00:00Z",
  createdAt: "2025-01-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Ilker Yoru"),
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Ilker Yoru"),
  reviewIntervalMonths: 12,
  inForceRevision: 2,
  effectiveFrom: "2025-06-01",
  nextReviewOn: "2026-06-01",
  reviewDue: false,
  retiredAt: null,
};

const timelineV1: PolicyTimelineVersion = {
  revision: 1,
  title: POLICY_TITLE,
  state: "superseded",
  change: null,
  revisionDigest: DIGEST_V1,
  effectiveFrom: "2025-01-01",
  supersededOn: "2025-06-01",
  inForceForQuery: true,
  approval: approvalV1,
};

const timelineV2: PolicyTimelineVersion = {
  revision: 2,
  title: POLICY_TITLE,
  state: "in_force",
  change: { class: "material", reason: "Added emergency change post-review window." },
  revisionDigest: DIGEST_V2,
  effectiveFrom: "2025-06-01",
  supersededOn: null,
  inForceForQuery: true,
  approval: approvalV2,
};

function makeRosterPreview(revision: number, asOfOn: string, access: WorkspaceAccess): PolicyRosterResponse {
  return {
    access,
    policyId: POLICY_ID,
    policyTitle: POLICY_TITLE,
    revision,
    revisionDigest: revision === 1 ? DIGEST_V1 : DIGEST_V2,
    effectiveFrom: revision === 1 ? "2025-01-01" : "2025-06-01",
    supersededOn: revision === 1 ? "2025-06-01" : null,
    asOfOn,
    roundId: revision === 1 ? "801" : "802",
    roundNumber: revision,
    rosterDigest: ROSTER_DIGEST_V1,
    counts: {
      total: 2,
      requiredTotal: 2,
      acknowledged: 2,
      pending: 0,
      overdue: 0,
      excluded: 0,
      notRequired: 0,
    },
    rows: [
      {
        personId: "501",
        memberId: "marco-alvarez",
        displayName: "Marco Alvarez",
        email: "marco@northwind.example",
        sourceKind: "group",
        sourceGroupName: "Engineering",
        addedAt: "2025-01-02T09:00:00Z",
        dueOn: "2025-01-16",
        state: "acknowledged",
        acknowledgedAt: "2025-01-10T11:30:00Z",
        revisionDigest: DIGEST_V1,
        reason: null,
      },
    ],
  };
}

function makeApprovedSoaHeader(id: "1" | "2"): Schemas["Iso27001SoaHeader"] {
  const actor = person(operator.memberId, "Ilker Yoru");
  return {
    id,
    versionNumber: Number(id),
    status: "approved",
    title: `ISO/IEC 27001:2022 SoA v${id}`,
    edition: "2022",
    revision: 2,
    applicableCount: 93,
    excludedCount: 0,
    missingJustificationCount: 0,
    implementedCount: 93,
    inProgressCount: 0,
    notImplementedCount: 0,
    unlinkedApplicableCount: 0,
    createdAt: "2025-04-01T10:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: actor,
    updatedAt: "2025-04-02T10:00:00Z",
    updatedByMemberId: operator.memberId,
    updatedBy: actor,
    approvedAt: "2025-04-03T10:00:00Z",
    approvedByMemberId: operator.memberId,
    approvedBy: actor,
    singleOperator: false,
    approvalNote: `Approved v${id} for audit.`,
    contentDigest: id === "1" ? "a".repeat(64) : "b".repeat(64),
    seededFromAdopted: id === "1",
  };
}

const tray = (scope: Locator) => scope.getByLabel("Selected items", { exact: true });
const trayItems = (scope: Locator) => tray(scope).getByRole("listitem");
const disabledStatus = (scope: Locator) => scope.locator("form").getByRole("status").filter({ hasText: /\S/ });

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const violations = await page.evaluate(() => {
    const issues: string[] = [];
    const contentLeft = (el: Element) => {
      const rect = el.getBoundingClientRect();
      return rect.left + el.clientLeft;
    };
    const contentRight = (el: Element) => {
      const rect = el.getBoundingClientRect();
      return rect.left + el.clientLeft + el.clientWidth;
    };
    const describeElement = (el: Element) => {
      const tag = el.tagName.toLowerCase();
      const id = el.id ? `#${el.id}` : "";
      const classes = typeof el.className === "string"
        ? el.className.trim().split(/\s+/).filter(Boolean).map((name) => `.${name}`).join("")
        : "";
      const label = el.getAttribute("aria-label");
      return `${tag}${id}${classes}${label ? `[aria-label="${label}"]` : ""}`;
    };

    const doc = document.documentElement;
    if (doc.scrollWidth > doc.clientWidth + 1) {
      issues.push(`documentElement overflow: scrollWidth=${doc.scrollWidth} > clientWidth=${doc.clientWidth}`);
    }

    for (const dialog of document.querySelectorAll<HTMLDialogElement>("dialog[open]")) {
      const dialogRect = dialog.getBoundingClientRect();
      const dialogName = describeElement(dialog);
      if (dialog.scrollWidth > dialog.clientWidth + 1) {
        issues.push(`${dialogName} overflow: scrollWidth=${dialog.scrollWidth} > clientWidth=${dialog.clientWidth}`);
      }
      if (dialogRect.left < -1 || dialogRect.right > window.innerWidth + 1) {
        issues.push(
          `${dialogName} outside viewport: left=${Math.round(dialogRect.left)} right=${Math.round(dialogRect.right)} viewport=${window.innerWidth}`,
        );
      }

      for (const node of dialog.querySelectorAll("*")) {
        if (!(node instanceof HTMLElement) || node instanceof HTMLInputElement) continue;
        if (node.closest(".oc-tray-folded")) continue;
        if (node.clientWidth <= 0 || node.clientHeight <= 0) continue;
        const style = window.getComputedStyle(node);
        if (style.display === "none" || style.visibility === "hidden") continue;
        const isScrollableX = style.overflowX === "auto" || style.overflowX === "scroll";
        const isLayoutRegion = node.tagName === "HEADER"
          || node.tagName === "FOOTER"
          || node.classList.contains("astryx-layout-header")
          || node.classList.contains("astryx-layout-content")
          || node.classList.contains("astryx-layout-footer");
        if (!isScrollableX && !isLayoutRegion) continue;
        if (node.scrollWidth > node.clientWidth + 1) {
          issues.push(
            `${dialogName} descendant ${describeElement(node)} overflow: scrollWidth=${node.scrollWidth} > clientWidth=${node.clientWidth}`,
          );
        }
      }

      const dialogBoundsLeft = Math.max(contentLeft(dialog), 0);
      const dialogBoundsRight = Math.min(contentRight(dialog), window.innerWidth);
      for (const button of dialog.querySelectorAll<HTMLButtonElement>("button")) {
        if (button.closest(".oc-tray-folded")) continue;
        const btnStyle = window.getComputedStyle(button);
        if (btnStyle.display === "none" || btnStyle.visibility === "hidden") continue;
        const btnRect = button.getBoundingClientRect();
        if (btnRect.width <= 1 || btnRect.height <= 1) continue;
        if (btnRect.left < dialogBoundsLeft - 1 || btnRect.right > dialogBoundsRight + 1) {
          const btnLabel = button.getAttribute("aria-label") ?? (button.textContent ?? "").trim().slice(0, 40);
          issues.push(
            `${dialogName} button "${btnLabel}" clipped: left=${Math.round(btnRect.left)} right=${Math.round(btnRect.right)} bounds=[${Math.round(dialogBoundsLeft)}, ${Math.round(dialogBoundsRight)}]`,
          );
        }
      }
    }

    for (const trayEl of document.querySelectorAll<HTMLElement>(".oc-tray-list, .oc-tray-line")) {
      if (trayEl.closest(".oc-tray-folded")) continue;
      if (trayEl.clientWidth <= 0 || trayEl.clientHeight <= 0) continue;
      const trayStyle = window.getComputedStyle(trayEl);
      if (trayStyle.display === "none" || trayStyle.visibility === "hidden") continue;

      const trayName = describeElement(trayEl);
      const trayRect = trayEl.getBoundingClientRect();
      const hostDialog = trayEl.closest<HTMLDialogElement>("dialog[open]");
      const hostRight = hostDialog ? contentRight(hostDialog) : window.innerWidth;
      const boundsLeft = Math.max(contentLeft(trayEl), hostDialog ? contentLeft(hostDialog) : 0, 0);
      const boundsRight = Math.min(contentRight(trayEl), hostRight, window.innerWidth);

      if (trayEl.scrollWidth > trayEl.clientWidth + 1) {
        issues.push(`${trayName} overflow: scrollWidth=${trayEl.scrollWidth} > clientWidth=${trayEl.clientWidth}`);
      }
      if (trayRect.right > hostRight + 1) {
        issues.push(
          `${trayName} exceeds host right edge: right=${Math.round(trayRect.right)} > hostRight=${Math.round(hostRight)}`,
        );
      }

      for (const item of trayEl.querySelectorAll<HTMLElement>('[role="listitem"]')) {
        const itemRect = item.getBoundingClientRect();
        const itemKey = item.getAttribute("data-tray-key") ?? (item.textContent ?? "").trim().slice(0, 40);
        if (itemRect.right > boundsRight + 1) {
          issues.push(
            `${trayName} listitem "${itemKey}" exceeds right bound: right=${Math.round(itemRect.right)} > boundsRight=${Math.round(boundsRight)}`,
          );
        }
        for (const button of item.querySelectorAll<HTMLButtonElement>("button")) {
          const btnRect = button.getBoundingClientRect();
          if (
            btnRect.width <= 0
            || btnRect.height <= 0
            || btnRect.left < boundsLeft - 1
            || btnRect.right > boundsRight + 1
          ) {
            issues.push(
              `${trayName} listitem "${itemKey}" button clipped: left=${Math.round(btnRect.left)} right=${Math.round(btnRect.right)} size=${Math.round(btnRect.width)}x${Math.round(btnRect.height)} bounds=[${Math.round(boundsLeft)}, ${Math.round(boundsRight)}]`,
            );
          }
        }
      }
    }

    return issues;
  });
  expect(violations).toEqual([]);
}

async function routePolicyTimelineAndRoster(page: Page, access: WorkspaceAccess) {
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, policies: [publishedPolicy], nextBefore: null } }));
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/timeline(?:\\?|$)`), (route) => {
    const url = new URL(route.request().url());
    const from = url.searchParams.get("from");
    const to = url.searchParams.get("to");
    const asOf = url.searchParams.get("asOf");
    const versions = [timelineV1, timelineV2].map((version) => {
      if (!version.effectiveFrom) return { ...version, inForceForQuery: false };
      if (asOf) {
        return {
          ...version,
          inForceForQuery: version.effectiveFrom <= asOf
            && (version.supersededOn === null || asOf < version.supersededOn),
        };
      }
      if (from && to) {
        return {
          ...version,
          inForceForQuery: version.effectiveFrom <= to
            && (version.supersededOn === null || from < version.supersededOn),
        };
      }
      return { ...version, inForceForQuery: version.state === "in_force" };
    });
    return route.fulfill({
      json: {
        access,
        policyId: POLICY_ID,
        query: { asOf, from, to },
        inForceRevisions: versions.filter((v) => v.inForceForQuery).map((v) => v.revision),
        versions,
      },
    });
  });
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/revisions/(\\d+)/roster\\?`), (route) => {
    const url = new URL(route.request().url());
    const parts = url.pathname.split("/");
    const revision = Number(parts[parts.length - 2]);
    const asOf = url.searchParams.get("asOf") ?? "2025-05-31";
    return route.fulfill({ json: makeRosterPreview(revision, asOf, access) });
  });
}

test("create engagement selection tray matches every chosen type, keeps policies in one section with a collapsible toggle, and warns when dates change", async ({ page }) => {
  const world = northwindWorld();
  const sampleCheck = { ...check, id: "check-1", checkedAt: "2025-05-15T10:15:00Z" };
  await mockOperatorWorld(page, world);
  await mockPeriodPreview(page, { "check-1": { date: "2025-05-15", kind: "checked" } });
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [sampleCheck] } }));
  await routeEvidenceCandidates(page, operator, [
    checkCandidate(sampleCheck),
    policyCandidate({
      id: POLICY_ID,
      title: POLICY_TITLE,
      latestPublishedRevision: 2,
      effectiveFrom: "2025-06-01",
      lastPublishedAt: "2025-06-01T09:00:00Z",
    }),
  ]);
  await routePolicyTimelineAndRoster(page, operator);

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(drawer).toBeVisible();

  await drawer.getByLabel("Engagement title").fill("FY2025 SOC 2 Type II");
  await chooseAuditType(page, "SOC 2 Type 2");
  await drawer.getByLabel("Audit period start").fill("2025-01-01");
  await drawer.getByLabel("Audit period end").fill("2025-07-01");
  await drawer.getByLabel("Access starts").fill("2025-07-05");
  await drawer.getByLabel("Access ends").fill("2027-07-05");
  await continueToEvidence(drawer);

  // Policies are picked inside one Evidence section without a competing top-level frozen-policy heading.
  await expect(drawer.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
  await expect(drawer.getByRole("heading", { name: /Frozen policy versions/i })).toHaveCount(0);

  // Select 1 check from the evidence records table.
  await drawer
    .getByRole("table", { name: "Evidence records", exact: true })
    .getByRole("checkbox", { name: sampleCheck.title, exact: true })
    .check();
  await expect(trayCount(drawer)).toHaveText("1 of 50 selected");

  // Expand and later collapse the policy versions and rosters browser via aria-expanded toggle.
  const policyToggle = drawer.getByRole("button", { name: /policy versions and rosters/i });
  await expect(policyToggle).toHaveAttribute("aria-expanded", "false");
  await policyToggle.click();
  await expect(policyToggle).toHaveAttribute("aria-expanded", "true");

  await drawer.getByRole("combobox", { name: /^Policy/ }).click();
  await page.getByRole("option", { name: POLICY_TITLE, exact: true }).click();
  await drawer.getByRole("button", { name: "Freeze version", exact: true }).first().click();
  await expect(drawer.getByRole("button", { name: "Add dated roster", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Add dated roster", exact: true }).click();

  // The sticky tray is the single source of truth; no duplicate selected-policy lists render inline.
  await expect(drawer.getByRole("list", { name: /Selected frozen policy versions|Selected policy acknowledgement rosters/i })).toHaveCount(0);

  // Collapse the policy browser back cleanly.
  await policyToggle.click();
  await expect(policyToggle).toHaveAttribute("aria-expanded", "false");
  await expect(drawer.getByRole("combobox", { name: /^Policy/ })).toHaveCount(0);

  // Tray count and removable chips match 1:1 across check + frozen policy version + dated roster.
  await expect(trayCount(drawer)).toHaveText("3 of 50 selected");
  await showTrayItems(drawer);
  await expect(trayItems(drawer)).toHaveCount(3);
  const checkToken = trayItems(drawer).filter({ hasText: sampleCheck.title });
  const versionToken = trayItems(drawer).filter({ hasText: POLICY_TITLE, hasNotText: /roster/i });
  const rosterToken = trayItems(drawer).filter({ hasText: POLICY_TITLE }).filter({ hasText: /roster/i });
  await expect(checkToken).toHaveCount(1);
  await expect(versionToken).toHaveCount(1);
  await expect(rosterToken).toHaveCount(1);

  // Narrowing the engagement period so version 1 (superseded 1 Jun 2025) and its 31 May roster fall outside
  // produces a live pre-submit attention warning directly on their tray items.
  await changeScopeStep(drawer, () => drawer.getByLabel("Audit period start").fill("2025-06-15"));
  await showTrayItems(drawer);
  await expect(versionToken.locator('[data-status-form="attention"]')).toBeVisible();
  await expect(rosterToken.locator('[data-status-form="attention"]')).toBeVisible();

  // Removing the frozen policy version chip reduces both count and rendered chip count to 2.
  await versionToken.getByRole("button").click();
  await expect(trayCount(drawer)).toHaveText("2 of 50 selected");
  await showTrayItems(drawer);
  await expect(trayItems(drawer)).toHaveCount(2);
  await expect(trayItems(drawer).filter({ hasText: POLICY_TITLE, hasNotText: /roster/i })).toHaveCount(0);
});

test("add evidence on a draft offers every type Create offers, disables held items, keeps tray count in sync, and submits all new evidence kinds", async ({ page }) => {
  const heldCheck = { ...check, id: "check-held", title: "Held production check", checkedAt: "2025-05-10T10:00:00Z" };
  const newCheck = { ...check, id: "check-new", title: "New production check", checkedAt: "2025-05-15T10:00:00Z" };
  const heldStatement = {
    id: "81",
    title: "Held FY2025 applicability statement",
    createdAt: "2025-03-01T10:00:00Z",
    createdByMemberId: operator.memberId,
    entryCount: 1,
  };
  const draftHeld = engagementRecord({
    id: "eng-held",
    title: "Draft with held check and SoA",
    periodFrom: "2025-01-01",
    periodUntil: "2025-07-01",
    state: "draft",
    accessStartsOn: "2025-07-05",
    accessEndsOn: "2027-07-05",
  });
  const draftAdd = engagementRecord({
    id: "eng-add",
    title: "Draft ready for all evidence kinds",
    periodFrom: "2025-01-01",
    periodUntil: "2025-07-01",
    state: "draft",
    accessStartsOn: "2025-07-05",
    accessEndsOn: "2027-07-05",
  });

  const soaV1 = makeApprovedSoaHeader("1");
  const soaV2 = makeApprovedSoaHeader("2");
  const draftSoaFull = engagementRecord({
    id: "eng-soa-limit",
    title: "Draft near limit with ISO 27001 SoA",
    periodFrom: "2025-01-01",
    periodUntil: "2025-07-01",
    state: "draft",
    accessStartsOn: "2025-07-05",
    accessEndsOn: "2027-07-05",
  });

  const addWrites: Array<Record<string, unknown>> = [];
  let engHeldGets = 0;
  let engAddGets = 0;
  let engSoaGets = 0;
  let engAddMissing = false;
  let engAddVendorIds: string[] = [];
  let engSoaVendorIds = Array.from({ length: 47 }, (_, index) => String(index + 1));
  let nextAddEvidenceAction:
    | "ok"
    | "statement_404"
    | "engagement_completed_409"
    | "selection_limit_409"
    | "engagement_missing_404" = "ok";

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeAssuranceChoices(page, operator);
  await routeContinuity(page, operator);
  await routePolicyTimelineAndRoster(page, operator);
  await mockPeriodPreview(page, {
    "check-held": { date: "2025-05-10", kind: "checked" },
    "check-new": { date: "2025-05-15", kind: "checked" },
    "report-1": { date: "2025-05-12", kind: "assessed" },
    "201": { date: "2025-05-11", kind: "evidence_dated" },
    "301": { date: "2025-05-14", kind: "observed" },
    [POLICY_ID]: { date: "2025-06-01", kind: "in_force" },
  });
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator,
      signInMethod: "accessCode",
      nextAfter: null,
      totals: { needsAction: 0, active: 2, deactivated: 0 },
      members: [
        memberRow(operator.memberId, "Ilker Yoru", "ilker@northwind.example", "operator"),
        memberRow(priya.memberId, "Priya Shah", "priya.shah@halden.example"),
      ],
    },
  }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [heldCheck, newCheck] } }));
  await page.route("**/api/checks/check-new/review", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      role: "operator",
      checkId: "check-new",
      evidenceRevisionDigest: DIGEST_NEW,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: newCheck,
    },
  }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await routeEvidenceCandidates(page, operator, [
    checkCandidate(heldCheck),
    checkCandidate(newCheck),
    reportCandidate({
      findingId: "finding-1",
      reportId: "report-1",
      findingTitle: "External API pentest report",
      assessedOn: "2025-05-12",
      outcome: "resolved",
    }),
    manualEvidenceCandidate({
      controlId: "101",
      controlTitle: "Access reviews",
      controlRevision: 1,
      manualEvidenceId: "201",
      title: "Q2 access review sign-off",
      evidenceOn: "2025-05-11",
      documentReference: "DOC-201",
    }),
    prowlerEvidenceCandidate({
      controlId: "101",
      controlTitle: "Access reviews",
      controlRevision: 2,
      prowlerEvidenceId: "301",
      prowlerCheckId: "s3_account_level_public_access_blocks",
      resourceId: "arn:aws:s3:::northwind",
      reportedVerdict: "pass",
      reportedCoverage: "complete",
      freshnessAtImport: "recent",
      observedAt: "2025-05-14T10:00:00Z",
      title: "AWS S3 public access block check",
    }),
    statementCandidate({
      id: heldStatement.id,
      title: heldStatement.title,
      entryCount: heldStatement.entryCount,
      createdAt: heldStatement.createdAt,
    }),
    statementCandidate({
      id: "82",
      title: "Updated FY2025 applicability statement",
      entryCount: 4,
      createdAt: "2025-05-01T10:00:00Z",
    }),
    policyCandidate({
      id: POLICY_ID,
      title: POLICY_TITLE,
      latestPublishedRevision: 2,
      effectiveFrom: "2025-06-01",
      lastPublishedAt: "2025-06-01T09:00:00Z",
    }),
  ]);
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: operator, engagements: [draftHeld, draftAdd, draftSoaFull], nextAfter: null },
  }));
  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, versions: [soaV2, soaV1], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-soa-limit$/, (route) => {
    engSoaGets += 1;
    return route.fulfill({
      json: {
        access: operator,
        engagement: draftSoaFull,
        reviewers: [reviewerRecord(priya.memberId, "Priya Shah", { lead: true })],
        selections: [{ kind: "check", checkId: "check-held", evidenceRevisionDigest: DIGEST_HELD, title: heldCheck.title }],
        vendorIds: engSoaVendorIds,
        iso27001Soa: soaV1,
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-soa-limit/evidence", (route) => {
    engSoaVendorIds = Array.from({ length: 48 }, (_, index) => String(index + 1));
    return route.fulfill({ status: 409, json: { error: "audit_selection_limit" } });
  });
  await page.route(/\/api\/audit-engagements\/eng-held$/, (route) => {
    engHeldGets += 1;
    return route.fulfill({
      json: {
        access: operator,
        engagement: draftHeld,
        reviewers: [reviewerRecord(priya.memberId, "Priya Shah", { lead: true })],
        selections: [{ kind: "check", checkId: "check-held", evidenceRevisionDigest: DIGEST_HELD, title: heldCheck.title }],
        applicabilityStatement: heldStatement,
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-held/evidence", (route) => {
    Object.assign(draftHeld, {
      revokedAt: "2025-07-11T12:00:00Z",
      revokedByMemberId: operator.memberId,
      revokedByDisplayName: "Ilker Yoru",
    });
    return route.fulfill({ status: 409, json: { error: "engagement_revoked" } });
  });
  await page.route("**/api/audit-engagements/eng-held/applicability-statement*", (route) => route.fulfill({
    json: {
      access: operator,
      statement: heldStatement,
      entries: [{
        controlId: "101",
        controlRevision: 1,
        controlTitle: "Access reviews",
        controlScope: "Production access",
        applicability: "applicable",
        controlApplicabilityRationale: null,
        rationale: null,
        implementationStatus: "implemented",
      }],
      nextBefore: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-add$/, (route) => {
    engAddGets += 1;
    if (engAddMissing) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        engagement: draftAdd,
        reviewers: [reviewerRecord(priya.memberId, "Priya Shah", { lead: true })],
        selections: [{ kind: "check", checkId: "check-held", evidenceRevisionDigest: DIGEST_HELD, title: heldCheck.title }],
        ...(engAddVendorIds.length > 0 ? { vendorIds: engAddVendorIds } : {}),
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-add/reopen", (route) => {
    Object.assign(draftAdd, { state: "in_review", completedAt: null });
    return route.fulfill({ json: draftAdd });
  });
  await page.route("**/api/audit-engagements/*/checks/*/revisions/*", (route) => route.fulfill({
    json: { access: operator, evidenceRevisionDigest: DIGEST_HELD, captureDigest: null, evidence: heldCheck, exception: null, coveredBy: null },
  }));
  await page.route("**/api/audit-engagements/*/feedback*", (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route("**/api/audit-engagements/eng-add/evidence", (route) => {
    const action = nextAddEvidenceAction;
    if (action === "statement_404") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (action === "engagement_completed_409") {
      Object.assign(draftAdd, {
        state: "completed",
        releasedAt: "2025-07-05T09:00:00Z",
        completedAt: "2025-07-10T11:00:00Z",
      });
      return route.fulfill({ status: 409, json: { error: "engagement_completed" } });
    }
    if (action === "selection_limit_409") {
      engAddVendorIds = Array.from({ length: 48 }, (_, index) => String(index + 1));
      return route.fulfill({ status: 409, json: { error: "audit_selection_limit" } });
    }
    if (action === "engagement_missing_404") {
      engAddMissing = true;
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    addWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: draftAdd });
  });

  // Read every evidence type Create offers so parity is proved dynamically.
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await fillEngagement(page);
  await createDrawer.getByRole("combobox", { name: "Type", exact: true }).click();
  await expect(page.getByRole("option").first()).toBeVisible();
  const createTypeOptions = (await page.getByRole("option").allTextContents()).map((text) => text.trim());
  await page.keyboard.press("Escape");
  await createDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(createDrawer).toHaveCount(0);
  expect(createTypeOptions.length).toBeGreaterThanOrEqual(10);

  // On a draft that already holds a check and an applicability statement, Add evidence offers every type Create offers
  // (plus Risk) and disables already-held checks and applicability statements.
  await page.goto("/?view=engagements&engagement=eng-held&section=evidence");
  await page.getByRole("button", { name: "Add evidence", exact: true }).click();
  const heldDrawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(heldDrawer).toBeVisible();

  await heldDrawer.getByRole("combobox", { name: "Type", exact: true }).click();
  await expect(page.getByRole("option").first()).toBeVisible();
  const addTypeOptions = (await page.getByRole("option").allTextContents()).map((text) => text.trim());
  await page.keyboard.press("Escape");
  for (const label of createTypeOptions) {
    expect(addTypeOptions).toContain(label);
  }
  expect(addTypeOptions).toContain("Risk");

  const heldTable = heldDrawer.getByRole("table", { name: "Evidence records", exact: true });
  await expect(heldTable.getByRole("checkbox", { name: heldCheck.title, exact: true })).toBeDisabled();
  await expect(heldTable.getByRole("checkbox", { name: heldStatement.title, exact: true })).toBeDisabled();
  await expect(heldTable.getByRole("checkbox", { name: "Updated FY2025 applicability statement", exact: true })).toBeDisabled();
  await expect(heldTable.getByRole("checkbox", { name: newCheck.title, exact: true })).toBeEnabled();
  await heldDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(heldDrawer).toHaveCount(0);

  // On a draft without an applicability statement, add all 5 newly supported types plus a frozen policy version.
  await page.goto("/?view=engagements&engagement=eng-add&section=evidence");
  await page.getByRole("button", { name: "Add evidence", exact: true }).click();
  const addDrawer = page.getByRole("dialog", { name: "Add evidence" });
  const addTable = addDrawer.getByRole("table", { name: "Evidence records", exact: true });
  await expect(addTable.getByRole("checkbox", { name: heldCheck.title, exact: true })).toBeDisabled();

  await addTable.getByRole("checkbox", { name: newCheck.title, exact: true }).check();
  await addTable.getByRole("checkbox", { name: "External API pentest report", exact: true }).check();
  await addTable.getByRole("checkbox", { name: "Q2 access review sign-off", exact: true }).check();
  await addTable.getByRole("checkbox", { name: "AWS S3 public access block check", exact: true }).check();
  await addTable.getByRole("checkbox", { name: "Updated FY2025 applicability statement", exact: true }).check();

  await addDrawer.getByRole("button", { name: /policy versions and rosters/i }).click();
  await addDrawer.getByRole("combobox", { name: /^Policy/ }).click();
  await page.getByRole("option", { name: POLICY_TITLE, exact: true }).click();
  await addDrawer.getByRole("button", { name: "Freeze version", exact: true }).first().click();

  await expect(trayCount(addDrawer)).toHaveText("6 of 49 selected");
  await showTrayItems(addDrawer);
  await expect(trayItems(addDrawer)).toHaveCount(6);
  await expect(addDrawer.locator("form").getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);

  const postAddRefresh = page.waitForResponse(
    (response) => /\/api\/audit-engagements\/eng-add$/.test(response.url()) && response.status() === 200,
  );
  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toHaveCount(0);
  await postAddRefresh;

  expect(addWrites).toHaveLength(1);
  expect(addWrites[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    selections: expect.arrayContaining([
      { kind: "check", checkId: "check-new", evidenceRevisionDigest: DIGEST_NEW },
      { kind: "report", findingId: "finding-1", reportId: "report-1" },
    ]),
    manualEvidenceSelections: [{ controlId: "101", manualEvidenceId: "201" }],
    prowlerEvidenceSelections: [{ controlId: "101", controlRevision: 2, prowlerEvidenceId: "301" }],
    applicabilityStatementId: "82",
    policyVersionSelections: [{ policyId: POLICY_ID, revision: 1 }],
  });

  const detail = page.locator("#engagement-detail");

  // 404 applicability statement probe (Sub-case A): statement gone while engagement exists keeps drawer open with alert and no eviction.
  nextAddEvidenceAction = "statement_404";
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toBeVisible();
  await addTable.getByRole("checkbox", { name: "Updated FY2025 applicability statement", exact: true }).check();
  await expect(addDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  const statementProbeGetsBefore = engAddGets;
  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect.poll(() => engAddGets).toBeGreaterThan(statementProbeGetsBefore);
  await expect(addDrawer).toBeVisible();
  await expect(addDrawer.locator("form").getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(page.getByText("Engagement unavailable")).toHaveCount(0);
  await addDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(addDrawer).toHaveCount(0);

  // 409 engagement_completed with committedSteps === 0 refreshes detail, keeps drawer open with closed alert & disabled submit,
  // closes cleanly without Discard confirmation, shows completed state on detail, and reopening does not ghost-reopen the drawer.
  nextAddEvidenceAction = "engagement_completed_409";
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toBeVisible();
  await addTable.getByRole("checkbox", { name: newCheck.title, exact: true }).check();
  await expect(addDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  const completedGetsBefore = engAddGets;
  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect.poll(() => engAddGets).toBeGreaterThan(completedGetsBefore);
  await expect(addDrawer).toBeVisible();
  const completedAlert = addDrawer.locator("form").getByRole("alert").filter({ hasText: /\S/ });
  await expect(completedAlert).toBeVisible();
  await expect(completedAlert).toContainText(/closed|completed/i);
  await expect(addDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();
  await addDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(addDrawer).toHaveCount(0);
  await expect(detail.locator('time[datetime="2025-07-10T11:00:00Z"]').first()).toBeVisible();
  await expect(detail.getByRole("button", { name: "Add evidence", exact: true })).toHaveCount(0);

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Reopen" }).click();
  const reopenDialog = page.getByRole("dialog", { name: /Reopen / });
  await reopenDialog.getByLabel("Reason").fill("Reopening to add late evidence.");
  const postReopenRefresh = page.waitForResponse(
    (response) => /\/api\/audit-engagements\/eng-add$/.test(response.url()) && response.status() === 200,
  );
  await reopenDialog.getByRole("button", { name: "Reopen", exact: true }).click();
  await expect(reopenDialog).toHaveCount(0);
  await postReopenRefresh;
  await expect(detail.getByRole("button", { name: "Add evidence", exact: true })).toBeVisible();
  await expect(addDrawer).toHaveCount(0);

  // 409 audit_selection_limit with committedSteps === 0 refreshes held count and remaining capacity while keeping drawer open.
  nextAddEvidenceAction = "selection_limit_409";
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toBeVisible();
  await addTable.getByRole("checkbox", { name: newCheck.title, exact: true }).check();
  await addTable.getByRole("checkbox", { name: "External API pentest report", exact: true }).check();
  await expect(trayCount(addDrawer)).toHaveText("2 of 49 selected");
  await expect(addDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  const limitGetsBefore = engAddGets;
  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect.poll(() => engAddGets).toBeGreaterThan(limitGetsBefore);
  await expect(addDrawer).toBeVisible();
  await expect(addDrawer.locator("form").getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(trayCount(addDrawer)).toHaveText("2 of 1 selected");
  await expect(tray(addDrawer)).toContainText("49 already in this engagement");
  await expect(addDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();
  await addDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(addDrawer).toHaveCount(0);

  // 404 applicability statement probe (Sub-case B): engagement itself gone closes drawer and shows Engagement unavailable.
  nextAddEvidenceAction = "engagement_missing_404";
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toBeVisible();
  await addTable.getByRole("checkbox", { name: "Updated FY2025 applicability statement", exact: true }).check();
  await expect(addDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();

  // 409 engagement_revoked with committedSteps === 0 refreshes detail, keeps drawer open with closed alert, and reveals revoked state on close.
  await page.goto("/?view=engagements&engagement=eng-held&section=evidence");
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(heldDrawer).toBeVisible();
  await heldTable.getByRole("checkbox", { name: newCheck.title, exact: true }).check();
  await expect(heldDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  const revokedGetsBefore = engHeldGets;
  await heldDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect.poll(() => engHeldGets).toBeGreaterThan(revokedGetsBefore);
  await expect(heldDrawer).toBeVisible();
  const revokedAlert = heldDrawer.locator("form").getByRole("alert").filter({ hasText: /\S/ });
  await expect(revokedAlert).toBeVisible();
  await expect(revokedAlert).toContainText(/closed|revoked/i);
  await expect(heldDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();
  await heldDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(heldDrawer).toHaveCount(0);
  await expect(detail.locator('time[datetime="2025-07-11T12:00:00Z"]').first()).toBeVisible();
  await expect(detail.getByRole("button", { name: "Add evidence", exact: true })).toHaveCount(0);

  // 49->50 audit_selection_limit with an existing ISO 27001 SoA clears stale non-SoA selections, refreshes held count to 50,
  // keeps SoA replacement submittable, and closes cleanly once cleared with no discard confirmation.
  await page.goto("/?view=engagements&engagement=eng-soa-limit&section=evidence");
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  const soaDrawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(soaDrawer).toBeVisible();
  const soaTable = soaDrawer.getByRole("table", { name: "Evidence records", exact: true });
  await soaTable.getByRole("checkbox", { name: newCheck.title, exact: true }).check();
  await expect(trayCount(soaDrawer)).toHaveText("1 of 1 selected");
  await expect(soaDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  const soaGetsBefore = engSoaGets;
  await soaDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect.poll(() => engSoaGets).toBeGreaterThan(soaGetsBefore);
  await expect(soaDrawer).toBeVisible();
  await expect(soaDrawer.locator("form").getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(trayCount(soaDrawer)).toHaveText("0 of 1 selected");
  await expect(tray(soaDrawer)).toContainText("50 already in this engagement");
  await expect(soaDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();

  const soaReplaceCombo = soaDrawer.getByRole("combobox", { name: /^Approved ISO 27001 Statement of Applicability/ });
  await expect(soaReplaceCombo).toBeEnabled();
  await soaReplaceCombo.click();
  await page.getByRole("option", { name: /Version 2/ }).click();
  await expect(trayCount(soaDrawer)).toHaveText("1 of 1 selected");
  await expect(soaDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();

  await showTrayItems(soaDrawer);
  await trayItems(soaDrawer).filter({ hasText: /Version 2/ }).getByRole("button").click();
  await expect(trayCount(soaDrawer)).toHaveText("0 of 1 selected");
  await expect(soaDrawer.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();
  await soaDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(soaDrawer).toHaveCount(0);
});

test("completed and revoked engagements make follow-up threads read-only for operators and reviewers and show closed access status", async ({ page }) => {
  const completedEngagement = engagementRecord({
    id: "eng-completed",
    title: "Completed SOC 2 Audit",
    state: "completed",
    releasedAt: "2026-10-05T09:00:00Z",
    completedAt: "2026-11-20T15:00:00Z",
    accessStartsOn: "2026-10-05",
    accessEndsOn: "2027-03-31",
  });
  const revokedEngagement = engagementRecord({
    id: "eng-revoked",
    title: "Revoked ISO Audit",
    state: "released",
    releasedAt: "2026-10-05T09:00:00Z",
    revokedAt: "2026-11-25T12:00:00Z",
    revokedByMemberId: operator.memberId,
    revokedByDisplayName: "Ilker Yoru",
    accessStartsOn: "2026-10-05",
    accessEndsOn: "2027-06-30",
  });
  const raceEngagement = engagementRecord({
    id: "eng-race",
    title: "Concurrently Completed Audit",
    state: "in_review",
    releasedAt: "2026-10-05T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-10-05",
    accessEndsOn: "2027-03-31",
  });
  const openFollowUp: Schemas["AuditFeedbackEvent"] = {
    id: "10",
    kind: "follow_up",
    selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: digest },
    followUpId: null,
    disposition: null,
    message: "Please clarify the deployment approval ticket.",
    authorMemberId: priya.memberId,
    author: person(priya.memberId, "Priya Shah"),
    authorDisplayName: "Priya Shah",
    authorRole: "reviewer",
    recordedAt: "2026-11-10T10:00:00Z",
  };

  const world = {
    engagements: [completedEngagement, revokedEngagement, raceEngagement],
    reviewers: {
      "eng-completed": [reviewerRecord(priya.memberId, "Priya Shah", { lead: true, signedIn: true })],
      "eng-revoked": [reviewerRecord(priya.memberId, "Priya Shah", { lead: true, signedIn: true })],
      "eng-race": [reviewerRecord(priya.memberId, "Priya Shah", { lead: true, signedIn: true })],
    },
    writes: [],
  };
  let racePostMode: "complete" | "reopen_race" = "complete";
  let failNextRaceDetailGet = false;
  let pendingRaceGet: { promise: Promise<void>; release: () => void } | null = null;
  function holdNextRaceDetailGet() {
    let release!: () => void;
    const promise = new Promise<void>((resolve) => {
      release = resolve;
    });
    pendingRaceGet = { promise, release };
    return () => {
      release();
      pendingRaceGet = null;
    };
  }

  await mockOperatorWorld(page, world);
  await page.route(/\/api\/audit-engagements\/eng-race$/, async (route) => {
    if (pendingRaceGet) {
      const gate = pendingRaceGet;
      pendingRaceGet = null;
      await gate.promise;
    }
    if (failNextRaceDetailGet) {
      failNextRaceDetailGet = false;
      try {
        await route.fulfill({ status: 503, json: { error: "unavailable" } });
      } catch {
        // Page closed during cleanup.
      }
      return;
    }
    try {
      await route.fulfill({
        json: {
          access: operator,
          engagement: raceEngagement,
          reviewers: world.reviewers["eng-race"] ?? [],
          selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digest, title: check.title }],
        },
      });
    } catch {
      // Page closed during cleanup.
    }
  });
  await page.route(/\/api\/audit-engagements\/eng-(?:completed|revoked|race)\/feedback(?:\?|$)/, (route) => {
    if (route.request().method() === "POST" && route.request().url().includes("/eng-race/")) {
      if (racePostMode === "complete") {
        Object.assign(raceEngagement, { state: "completed", completedAt: "2026-11-21T10:00:00Z" });
      }
      return route.fulfill({ status: 409, json: { error: "engagement_completed" } });
    }
    return route.fulfill({ json: { access: operator, entries: [openFollowUp], nextBefore: null } });
  });
  await page.route(/\/api\/audit-engagements\/eng-(?:completed|revoked|race)\/feedback\/10(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, followUp: openFollowUp, resolved: false, entries: [], nextBefore: null },
    }));
  await page.route("**/api/audit-engagements/eng-race/reopen", (route) => {
    Object.assign(raceEngagement, { state: "in_review", completedAt: null });
    return route.fulfill({ json: raceEngagement });
  });

  // 1. Completed engagement as Operator: closed access in the record facts on every tab, and read-only follow-up thread.
  await page.goto("/?view=engagements&engagement=eng-completed&followUp=10");
  const detail = page.locator("#engagement-detail");
  await expect(detail.getByRole("heading", { name: "Completed SOC 2 Audit" })).toBeVisible();
  await expect(detail.locator('time[datetime="2027-03-31"]')).toHaveCount(0);
  await expect(detail.locator('time[datetime="2026-10-05"]')).toHaveCount(0);
  await expect(detail.locator('time[datetime="2026-11-20T15:00:00Z"]').first()).toBeVisible();

  const operatorCompletedThread = detail.getByRole("region", { name: "Follow-up thread" });
  await expect(operatorCompletedThread).toContainText(openFollowUp.message!);
  await expect(operatorCompletedThread.getByRole("textbox")).toHaveCount(0);
  await expect(operatorCompletedThread.getByRole("button", { name: "Send response" })).toHaveCount(0);
  await expect(operatorCompletedThread).toContainText(/closed/i);

  const engagementNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });
  await engagementNav.getByRole("link", { name: "Audit team", exact: true }).click();
  await expect(detail.getByRole("region", { name: "Audit team" })).toBeVisible();
  const accessFact = detail.getByRole("term").filter({ hasText: /^Access$/ }).locator("+ dd");
  await expect(accessFact.locator('time[datetime="2026-11-20T15:00:00Z"]')).toBeVisible();
  await expect(accessFact).toContainText(/closed/i);

  // 2. Revoked engagement as Operator: closed/revoked access status and read-only follow-up thread.
  await page.goto("/?view=engagements&engagement=eng-revoked&followUp=10");
  await expect(detail.getByRole("heading", { name: "Revoked ISO Audit" })).toBeVisible();
  await expect(detail.locator('time[datetime="2027-06-30"]')).toHaveCount(0);
  await expect(detail.locator('time[datetime="2026-10-05"]')).toHaveCount(0);
  await expect(detail.locator('time[datetime="2026-11-25T12:00:00Z"]').first()).toBeVisible();

  const revokedThread = detail.getByRole("region", { name: "Follow-up thread" });
  await expect(revokedThread).toContainText(openFollowUp.message!);
  await expect(revokedThread.getByRole("textbox")).toHaveCount(0);
  await expect(revokedThread.getByRole("button", { name: "Send response" })).toHaveCount(0);
  await expect(revokedThread).toContainText(/closed/i);

  await engagementNav.getByRole("link", { name: "Audit team", exact: true }).click();
  await expect(detail.getByRole("region", { name: "Audit team" })).toBeVisible();
  await expect(accessFact.locator('time[datetime="2026-11-25T12:00:00Z"]')).toBeVisible();
  await expect(accessFact).toContainText(/closed/i);

  // 3. Completed engagement as Reviewer: follow-up resolution controls are hidden and access reads closed.
  const reviewerPage = await page.context().newPage();
  await mockReviewerWorld(reviewerPage, [completedEngagement]);
  await reviewerPage.route(/\/api\/audit-engagements\/eng-completed\/feedback(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: priya, entries: [openFollowUp], nextBefore: null } }));
  await reviewerPage.route(/\/api\/audit-engagements\/eng-completed\/feedback\/10(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: priya, followUp: openFollowUp, resolved: false, entries: [], nextBefore: null },
    }));

  await reviewerPage.goto("/?view=engagements&engagement=eng-completed&followUp=10");
  const reviewerDetail = reviewerPage.locator("#engagement-detail");
  await expect(reviewerDetail.getByRole("heading", { name: "Completed SOC 2 Audit" })).toBeVisible();
  await expect(reviewerDetail.locator('time[datetime="2027-03-31"]')).toHaveCount(0);
  const reviewerThread = reviewerDetail.getByRole("region", { name: "Follow-up thread" });
  await expect(reviewerThread).toContainText(openFollowUp.message!);
  await expect(reviewerThread.getByRole("textbox")).toHaveCount(0);
  await expect(reviewerThread.getByRole("button", { name: "Resolve follow-up" })).toHaveCount(0);
  await expect(reviewerThread).toContainText(/closed/i);
  await reviewerPage.close();

  // 4. Concurrent 409 engagement_completed on reply refreshes to read-only, and reopening restores the active composer with no stale error banner.
  await page.goto("/?view=engagements&engagement=eng-race&followUp=10");
  const raceThread = detail.getByRole("region", { name: "Follow-up thread" });
  await expect(raceThread.getByLabel("Operator response")).toBeVisible();
  await raceThread.getByLabel("Operator response").fill("Uploaded the missing deployment ticket.");
  await raceThread.getByRole("button", { name: "Send response" }).click();
  await expect(raceThread.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(raceThread.getByRole("textbox")).toHaveCount(0);
  await expect(raceThread).toContainText(/closed/i);
  await expect(detail.locator('time[datetime="2026-11-21T10:00:00Z"]').first()).toBeVisible();

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Reopen" }).click();
  const reopenDialog = page.getByRole("dialog", { name: /Reopen / });
  await reopenDialog.getByLabel("Reason").fill("Reopening to allow follow-up resolution.");
  await reopenDialog.getByRole("button", { name: "Reopen", exact: true }).click();
  await expect(reopenDialog).toHaveCount(0);
  await expect(raceThread.getByLabel("Operator response")).toBeVisible();
  await expect(raceThread.getByLabel("Operator response")).toHaveValue("Uploaded the missing deployment ticket.");
  await expect(raceThread.getByRole("alert")).toHaveCount(0);

  // 5a. Mid-edit reopen before refresh GET resolves unlocks composer, preserves draft, and clears the 409 alert.
  racePostMode = "reopen_race";
  await raceThread.getByLabel("Operator response").fill("Draft preserved across fast reopen.");
  const releaseGet = holdNextRaceDetailGet();
  const refreshRequest = page.waitForRequest(/\/api\/audit-engagements\/eng-race$/);
  try {
    await raceThread.getByRole("button", { name: "Send response" }).click();
    await refreshRequest;
    await expect(raceThread.getByRole("textbox")).toHaveCount(0);
    await expect(raceThread.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  } finally {
    releaseGet();
  }
  await expect(raceThread.getByLabel("Operator response")).toBeVisible();
  await expect(raceThread.getByLabel("Operator response")).toHaveValue("Draft preserved across fast reopen.");
  await expect(raceThread.getByRole("alert")).toHaveCount(0);

  // 5b. Transient 503 on refresh GET stays locked while stale, then Retry after reopen unlocks composer, preserves draft, and clears alert.
  await raceThread.getByLabel("Operator response").fill("Draft preserved across 503 retry.");
  failNextRaceDetailGet = true;
  await raceThread.getByRole("button", { name: "Send response" }).click();
  const retryRefresh = detail.getByRole("button", { name: "Retry", exact: true });
  await expect(retryRefresh).toBeVisible();
  await expect(raceThread.getByRole("textbox")).toHaveCount(0);
  await expect(raceThread.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();

  await retryRefresh.click();
  await expect(retryRefresh).toHaveCount(0);
  await expect(raceThread.getByLabel("Operator response")).toBeVisible();
  await expect(raceThread.getByLabel("Operator response")).toHaveValue("Draft preserved across 503 retry.");
  await expect(raceThread.getByRole("alert")).toHaveCount(0);
});

test("signed-in reviewers show signed-in status on the team, and ReviewerStartList shows open follow-ups, review counts, and closed access", async ({ page }) => {
  const openFollowUpsEngagement = engagementRecord({
    id: "eng-open",
    title: "FY2026 SOC 2 Type II",
    state: "in_review",
    releasedAt: "2026-11-01T09:00:00Z",
    invitedByDisplayName: "Ilker Yoru",
    reviewItems: 5,
    itemsToReview: 0,
    openFollowUps: 2,
    accessStartsOn: "2026-11-01",
    accessEndsOn: "2027-03-31",
  });
  const mixedWorkEngagement = engagementRecord({
    id: "eng-mixed",
    title: "Q4 PCI DSS Review",
    state: "in_review",
    releasedAt: "2026-11-05T09:00:00Z",
    invitedByDisplayName: "Ilker Yoru",
    reviewItems: 4,
    itemsToReview: 2,
    openFollowUps: 1,
    accessStartsOn: "2026-11-05",
    accessEndsOn: "2027-04-30",
  });
  const manualFollowUpEngagement = engagementRecord({
    id: "eng-manual",
    title: "Manual Evidence Follow-up Review",
    state: "in_review",
    releasedAt: "2026-11-08T09:00:00Z",
    invitedByDisplayName: "Ilker Yoru",
    reviewItems: 0,
    itemsToReview: 0,
    openFollowUps: 1,
    accessStartsOn: "2026-11-08",
    accessEndsOn: "2027-05-31",
  });
  const completedEngagement = engagementRecord({
    id: "eng-done",
    title: "Completed surveillance audit",
    state: "completed",
    releasedAt: "2026-10-01T09:00:00Z",
    completedAt: "2026-11-20T15:00:00Z",
    invitedByDisplayName: "Ilker Yoru",
    reviewItems: 3,
    itemsToReview: 0,
    openFollowUps: 1,
    accessStartsOn: "2026-10-01",
    accessEndsOn: "2027-06-30",
  });

  // 1. Operator view of Audit team: signedIn true shows signed-in state, signedIn false keeps invited/not-signed-in state.
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  const team = page.getByRole("region", { name: "Audit team" });
  const priyaRow = team.getByRole("listitem").filter({ hasText: "Priya Shah" });
  const minaRow = team.getByRole("listitem").filter({ hasText: "Mina Kaya" });
  await expect(priyaRow).toContainText(/signed in/i);
  await expect(priyaRow).not.toContainText(/not signed in/i);
  await expect(minaRow).toContainText(/not signed in/i);

  // 2. Reviewer start list with 4 engagements (open follow-ups only, mixed review + follow-ups, manual-evidence-only follow-up, and completed).
  const reviewerPage = await page.context().newPage();
  await mockReviewerWorld(reviewerPage, [
    openFollowUpsEngagement,
    mixedWorkEngagement,
    manualFollowUpEngagement,
    completedEngagement,
  ]);
  await reviewerPage.goto("/?view=engagements");

  const start = reviewerPage.getByRole("region", { name: "Your engagements" });
  await expect(start).toBeVisible();

  const completedRow = start.getByRole("listitem").filter({ hasText: "Completed surveillance audit" });
  await expect(completedRow.locator('time[datetime="2026-11-20T15:00:00Z"]')).toBeVisible();
  await expect(completedRow.locator('time[datetime="2027-06-30"]')).toHaveCount(0);
  await expect(completedRow).not.toContainText(/open follow-up|to review/i);

  const mixedRow = start.getByRole("listitem").filter({ hasText: "Q4 PCI DSS Review" });
  await expect(mixedRow).toContainText(/2 items to review/i);
  await expect(mixedRow).toContainText(/1 open follow-up/i);

  const manualRow = start.getByRole("listitem").filter({ hasText: "Manual Evidence Follow-up Review" });
  await expect(manualRow).toContainText(/1 open follow-up/i);
  await expect(manualRow).not.toContainText(/nothing to review/i);

  const openRow = start.getByRole("listitem").filter({ hasText: "FY2026 SOC 2 Type II" });
  await expect(openRow).toContainText(/2 open follow-ups/i);
  await expect(openRow).not.toContainText(/dispositioned/i);
  await openRow.getByRole("link", { name: "FY2026 SOC 2 Type II", exact: true }).click();
  await expect(reviewerPage).toHaveURL(/engagement=eng-open/);
  await expect(reviewerPage.getByRole("heading", { name: "FY2026 SOC 2 Type II" })).toBeVisible();
  await reviewerPage.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Audit team", exact: true }).click();
  const reviewerTeam = reviewerPage.getByRole("region", { name: "Audit team" });
  await expect(reviewerTeam.getByRole("listitem").filter({ hasText: "Priya Shah" })).toContainText(/signed in/i);
  await reviewerPage.close();
});

test("command dialogs and Raise nonconformity validate inline with disabled reasons, dismiss stale toasts, and show the default due date once", async ({ page }) => {
  const world = northwindWorld();
  const engagement = world.engagements[0]!;
  Object.assign(engagement, {
    assuranceType: "unspecified",
    state: "draft",
    releasedAt: null,
    accessStartsOn: "2026-12-01",
    accessEndsOn: "2027-03-31",
  });
  const exceptionEvent: Schemas["AuditFeedbackEvent"] = {
    id: "88",
    kind: "disposition",
    selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: digest },
    followUpId: null,
    disposition: "exception_noted",
    message: "Production change ticket lacked a second reviewer sign-off.",
    authorMemberId: priya.memberId,
    author: person(priya.memberId, "Priya Shah"),
    authorDisplayName: "Priya Shah",
    authorRole: "reviewer",
    recordedAt: "2026-12-09T10:00:00Z",
  };

  await mockOperatorWorld(page, world);
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [exceptionEvent], nextBefore: null } }));
  let assuranceAttempts = 0;
  await page.route("**/api/audit-engagements/eng-1/assurance", (route) => {
    assuranceAttempts += 1;
    if (assuranceAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "engagement_completed" } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    Object.assign(engagement, { assuranceType: body.assuranceType });
    return route.fulfill({ json: engagement });
  });
  await page.route("**/api/audit-engagements/eng-1/export-restrictions", (route) => {
    const body = route.request().postDataJSON() as { restrictedExportClasses: string[] };
    Object.assign(engagement, { restrictedExportClasses: body.restrictedExportClasses });
    return route.fulfill({
      json: { access: operator, engagementId: "eng-1", restrictedExportClasses: body.restrictedExportClasses },
    });
  });
  await page.route("**/api/nonconformities*", (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [], total: 0, nextBefore: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        memberIds: [operator.memberId],
        members: [{ memberId: operator.memberId, displayName: "Ilker Yoru", contactEmail: "ilker@northwind.example" }],
        nextAfter: null,
      },
    }));

  await page.goto("/?view=engagements&engagement=eng-1");
  const detail = page.locator("#engagement-detail");

  // Trigger a status toast by releasing the engagement.
  await detail.getByRole("button", { name: "Release to audit team" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Release" }).click();
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);

  // 1. Extend access: dismisses toast, disables submit with status reason, validates inline on invalid input/blur.
  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Extend access" }).click();
  const extend = page.getByRole("dialog", { name: "Extend access" });
  await expect(extend).toBeVisible();
  await expectToastsClearedByForm(page);
  await expect(extend.getByRole("button", { name: "Extend access" })).toBeDisabled();
  await expect(disabledStatus(extend)).toBeVisible();
  const extendDate = extend.getByLabel("New last day of access");
  const extendReason = extend.getByLabel("Reason");
  await expect(extendDate).not.toHaveAttribute("aria-invalid", "true");
  await expect(extendReason).not.toHaveAttribute("aria-invalid", "true");

  // Unparseable date text marks the field invalid inline and resets cleanly after cancel + reopen.
  await extendDate.fill("not-a-date");
  await extendDate.blur();
  await expect(extendDate).toHaveAttribute("aria-invalid", "true");
  await expect(extend.getByRole("button", { name: "Extend access" })).toBeDisabled();
  await extend.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(extend).toHaveCount(0);

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Extend access" }).click();
  await expect(extend).toBeVisible();
  await expect(extendDate).toHaveValue("");
  await expect(extendDate).not.toHaveAttribute("aria-invalid", "true");
  await expect(extendReason).not.toHaveAttribute("aria-invalid", "true");

  await extendDate.fill("2027-01-10");
  await expect(extendDate).toHaveAttribute("aria-invalid", "true");
  await expect(extend.getByRole("button", { name: "Extend access" })).toBeDisabled();
  await extendDate.fill("2027-04-30");
  await expect(extendDate).not.toHaveAttribute("aria-invalid", "true");

  await extendReason.focus();
  await extendReason.blur();
  await expect(extendReason).toHaveAttribute("aria-invalid", "true");
  await extendReason.fill("Fieldwork extended by two weeks.");
  await expect(extendReason).not.toHaveAttribute("aria-invalid", "true");
  await expect(disabledStatus(extend)).toHaveCount(0);
  await expect(extend.getByRole("button", { name: "Extend access" })).toBeEnabled();
  await extend.getByRole("button", { name: "Extend access" }).click();
  await expect(extend).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);

  // 2. Set audit type (on released engagement): dismisses toast, disables submit until type + reason set, validates inline.
  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Set audit type" }).click();
  const setType = page.getByRole("dialog", { name: "Set audit type" });
  await expect(setType).toBeVisible();
  await expectToastsClearedByForm(page);
  const typeSubmit = setType.getByRole("button", { name: "Set audit type", exact: true });
  await expect(typeSubmit).toBeDisabled();
  await expect(disabledStatus(setType)).toBeVisible();
  const typeReason = setType.getByLabel("Reason");
  await expect(typeReason).not.toHaveAttribute("aria-invalid", "true");

  await setType.getByRole("combobox", { name: /^Audit type/ }).click();
  await page.getByRole("option", { name: /^SOC 2 Type 2/ }).click();
  await expect(typeSubmit).toBeDisabled();
  await expect(disabledStatus(setType)).toBeVisible();
  await typeReason.focus();
  await typeReason.blur();
  await expect(typeReason).toHaveAttribute("aria-invalid", "true");
  await typeReason.fill("Engagement letter specifies SOC 2 Type 2.");
  await expect(typeReason).not.toHaveAttribute("aria-invalid", "true");
  await expect(typeSubmit).toBeEnabled();
  await typeSubmit.click();
  const typeAlert = setType.locator("form").getByRole("alert").filter({ hasText: /\S/ });
  await expect(typeAlert).toBeVisible();
  await expect(typeAlert).toContainText(/closed|completed/i);
  await expect(typeAlert).not.toContainText(/Try again\./i);
  await expect(setType).toBeVisible();

  await typeSubmit.click();
  await expect(setType).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);

  // 3. Edit export restrictions: dismisses toast, disables submit with status reason, validates Reason inline.
  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Edit export restrictions" }).click();
  const restrict = page.getByRole("dialog", { name: "Edit export restrictions" });
  await expect(restrict).toBeVisible();
  await expectToastsClearedByForm(page);
  const restrictSubmit = restrict.getByRole("button", { name: "Save export restrictions" });
  await expect(restrictSubmit).toBeDisabled();
  await expect(disabledStatus(restrict)).toBeVisible();
  const restrictReason = restrict.getByLabel("Reason");
  await expect(restrictReason).not.toHaveAttribute("aria-invalid", "true");
  await restrictReason.focus();
  await restrictReason.blur();
  await expect(restrictReason).toHaveAttribute("aria-invalid", "true");
  await restrictReason.fill("Redacted derivatives required by client NDA.");
  await expect(restrictReason).not.toHaveAttribute("aria-invalid", "true");
  await expect(restrictSubmit).toBeEnabled();
  await restrict.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(restrict).toHaveCount(0);

  // 4. Complete engagement (triggers toast), then open Reopen: dismisses toast, disables submit with reason, validates inline.
  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Complete engagement" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Complete engagement" }).click();
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Reopen" }).click();
  const reopen = page.getByRole("dialog", { name: /Reopen / });
  await expect(reopen).toBeVisible();
  await expectToastsClearedByForm(page);
  const reopenSubmit = reopen.getByRole("button", { name: "Reopen", exact: true });
  await expect(reopenSubmit).toBeDisabled();
  await expect(disabledStatus(reopen)).toBeVisible();
  const reopenReason = reopen.getByLabel("Reason");
  await expect(reopenReason).not.toHaveAttribute("aria-invalid", "true");
  await reopenReason.focus();
  await reopenReason.blur();
  await expect(reopenReason).toHaveAttribute("aria-invalid", "true");
  await reopenReason.fill("Auditor requested one additional evidence check.");
  await expect(reopenReason).not.toHaveAttribute("aria-invalid", "true");
  await expect(reopenSubmit).toBeEnabled();
  await reopen.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(reopen).toHaveCount(0);

  // 5. Raise nonconformity (ExceptionToNonconformityDrawer): default due date shown ONCE, inline validation + disabled reason.
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Feedback/ }).click();
  const ledger = detail.getByRole("region", { name: "Reviewer feedback" });
  await ledger.getByRole("button", { name: /^Actions for / }).first().click();
  await page.getByRole("menuitem", { name: "Raise nonconformity" }).click();
  const ncDrawer = page.getByRole("dialog", { name: "Raise nonconformity" });
  await expect(ncDrawer).toBeVisible();

  const dueDate = ncDrawer.getByLabel(/^Due date/);
  await expect(dueDate).toHaveValue("8 Jan 2027");
  // Default date appears inside the Due date input only, never repeated in field descriptions.
  await expect(ncDrawer.getByText(/8 Jan 2027/)).toHaveCount(0);

  // Invalid date text marks Due date invalid; switching between equal-default severities (High -> Critical)
  // resets the field cleanly to the valid default date and clears aria-invalid.
  await dueDate.fill("not-a-date");
  await dueDate.blur();
  await expect(dueDate).toHaveAttribute("aria-invalid", "true");
  await ncDrawer.getByRole("combobox", { name: /^Severity/ }).click();
  await page.getByRole("option", { name: /^Critical/ }).click();
  await expect(dueDate).toHaveValue("8 Jan 2027");
  await expect(dueDate).not.toHaveAttribute("aria-invalid", "true");

  await ncDrawer.getByRole("combobox", { name: /^Severity/ }).click();
  await page.getByRole("option", { name: /^Medium/ }).click();
  await expect(dueDate).toHaveValue("9 Mar 2027");
  await expect(ncDrawer.getByText(/9 Mar 2027/)).toHaveCount(0);

  const ncSubmit = ncDrawer.getByRole("button", { name: "Raise nonconformity", exact: true });
  await expect(ncSubmit).toBeDisabled();
  await expect(disabledStatus(ncDrawer)).toBeVisible();

  const titleInput = ncDrawer.getByLabel("Title");
  const descInput = ncDrawer.getByLabel("Description");
  await expect(titleInput).not.toHaveAttribute("aria-invalid", "true");
  await expect(descInput).not.toHaveAttribute("aria-invalid", "true");

  await titleInput.fill("");
  await expect(titleInput).toHaveAttribute("aria-invalid", "true");
  await titleInput.fill("Missing independent approval on production deploy");
  await expect(titleInput).not.toHaveAttribute("aria-invalid", "true");

  await descInput.fill("");
  await expect(descInput).toHaveAttribute("aria-invalid", "true");
  await descInput.fill("Production change ticket lacked a second reviewer sign-off.");
  await expect(descInput).not.toHaveAttribute("aria-invalid", "true");

  await dueDate.fill("2027-02-01");
  const overrideReason = ncDrawer.getByLabel("Reason for due date override");
  await expect(overrideReason).toBeVisible();
  await overrideReason.focus();
  await overrideReason.blur();
  await expect(overrideReason).toHaveAttribute("aria-invalid", "true");
  await overrideReason.fill("Target remediation before Q1 retest window.");
  await expect(overrideReason).not.toHaveAttribute("aria-invalid", "true");

  await ncDrawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /^Ilker Yoru/ }).click();
  await expect(disabledStatus(ncDrawer)).toHaveCount(0);
  await expect(ncSubmit).toBeEnabled();
});

test(
  "engagement creation tray, completed follow-up thread, command dialog, and reviewer start list have no horizontal overflow or WCAG AA violations across desktop, tablet, and mobile viewports",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    const sampleCheck = { ...check, id: "check-1", checkedAt: "2025-05-15T10:15:00Z" };
    const completedEngagement = engagementRecord({
      id: "eng-completed",
      title: "Completed SOC 2 Audit",
      periodFrom: "2025-01-01",
      periodUntil: "2025-07-01",
      state: "completed",
      releasedAt: "2025-07-05T09:00:00Z",
      completedAt: "2025-11-20T15:00:00Z",
      accessStartsOn: "2025-07-05",
      accessEndsOn: "2027-03-31",
    });
    const openFollowUp: Schemas["AuditFeedbackEvent"] = {
      id: "10",
      kind: "follow_up",
      selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: digest },
      followUpId: null,
      disposition: null,
      message: "Confirm approval evidence for release 2025.05.",
      authorMemberId: priya.memberId,
      author: person(priya.memberId, "Priya Shah"),
      authorDisplayName: "Priya Shah",
      authorRole: "reviewer",
      recordedAt: "2025-11-10T10:00:00Z",
    };

    const world = {
      engagements: [completedEngagement],
      reviewers: {
        "eng-completed": [reviewerRecord(priya.memberId, "Priya Shah", { lead: true, signedIn: true })],
      },
      writes: [],
    };
    await mockOperatorWorld(page, world);
    await mockPeriodPreview(page, { "check-1": { date: "2025-05-15", kind: "checked" } });
    await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [sampleCheck] } }));
    await routeEvidenceCandidates(page, operator, [
      checkCandidate(sampleCheck),
      policyCandidate({
        id: POLICY_ID,
        title: POLICY_TITLE,
        latestPublishedRevision: 2,
        effectiveFrom: "2025-06-01",
        lastPublishedAt: "2025-06-01T09:00:00Z",
      }),
    ]);
    await routePolicyTimelineAndRoster(page, operator);
    await page.route(/\/api\/audit-engagements\/eng-completed\/feedback(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, entries: [openFollowUp], nextBefore: null } }));
    await page.route(/\/api\/audit-engagements\/eng-completed\/feedback\/10(?:\?|$)/, (route) =>
      route.fulfill({
        json: { access: operator, followUp: openFollowUp, resolved: false, entries: [], nextBefore: null },
      }));

    // 1. Create drawer with mixed tray (check + frozen policy version + dated roster).
    await page.goto("/?view=engagements");
    await page.getByRole("button", { name: "New engagement", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
    await drawer.getByLabel("Engagement title").fill("FY2025 SOC 2 Audit");
    await chooseAuditType(page, "SOC 2 Type 2");
    await drawer.getByLabel("Audit period start").fill("2025-01-01");
    await drawer.getByLabel("Audit period end").fill("2025-07-01");
    await drawer.getByLabel("Access starts").fill("2025-07-05");
    await drawer.getByLabel("Access ends").fill("2027-07-05");
    await continueToEvidence(drawer);
    await drawer
      .getByRole("table", { name: "Evidence records", exact: true })
      .getByRole("checkbox", { name: sampleCheck.title, exact: true })
      .check();
    await drawer.getByRole("button", { name: /policy versions and rosters/i }).click();
    await drawer.getByRole("combobox", { name: /^Policy/ }).click();
    await page.getByRole("option", { name: POLICY_TITLE, exact: true }).click();
    await drawer.getByRole("button", { name: "Freeze version", exact: true }).first().click();
    await expect(drawer.getByRole("button", { name: "Add dated roster", exact: true })).toBeEnabled();
    await drawer.getByRole("button", { name: "Add dated roster", exact: true }).click();
    await showTrayItems(drawer);
    await expect(trayItems(drawer)).toHaveCount(3);
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(drawer).toHaveCount(0);

    // 2. Completed engagement with read-only follow-up thread.
    await page.goto("/?view=engagements&engagement=eng-completed&followUp=10");
    const thread = page.getByRole("region", { name: "Follow-up thread" });
    await expect(thread).toContainText(openFollowUp.message!);
    await expect(thread.getByRole("textbox")).toHaveCount(0);
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);

    // 3. Command dialog (Reopen) with disabled submit and status reason.
    await page.locator("#engagement-detail").getByRole("button", { name: "More engagement actions" }).click();
    await page.getByRole("menuitem", { name: "Reopen" }).click();
    const reopen = page.getByRole("dialog", { name: /Reopen / });
    await expect(reopen.getByRole("button", { name: "Reopen", exact: true })).toBeDisabled();
    await expect(disabledStatus(reopen)).toBeVisible();
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);

    // 4. Reviewer start list with multiple engagements including open follow-ups and closed access.
    const reviewerPage = await page.context().newPage();
    await mockReviewerWorld(reviewerPage, [
      engagementRecord({
        id: "eng-open",
        title: "FY2026 SOC 2 Type II",
        state: "in_review",
        releasedAt: "2026-11-01T09:00:00Z",
        invitedByDisplayName: "Ilker Yoru",
        reviewItems: 4,
        itemsToReview: 0,
        openFollowUps: 1,
      }),
      completedEngagement,
    ]);
    await reviewerPage.goto("/?view=engagements");
    const reviewerStart = reviewerPage.getByRole("region", { name: "Your engagements" });
    await expect(reviewerStart).toBeVisible();
    await expect(reviewerStart.getByRole("listitem").filter({ hasText: "FY2026 SOC 2 Type II" })).toContainText(/1 open follow-up/i);
    await expectNoHorizontalOverflow(reviewerPage);
    await expectAccessible(reviewerPage);
    await reviewerPage.close();
  },
);

import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { routeContinuity } from "./support/engagementAssurance";
import { connections, mockOperatorWorkspace, operator } from "./support/headerViews";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { mockReadiness } from "./support/readiness";

type ActivityEvent = components["schemas"]["ActivityEvent"];

const priya = person(operator.memberId, "Priya Shah");

const reviewControl: Control = {
  id: "16",
  title: "Periodic access review",
  objective: "System owners review access on a regular schedule.",
  scope: "Production services and cloud accounts",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-12-02",
  reviewDueOn: "2026-12-02",
  reviewState: "overdue",
  freshness: { state: "never_provided", date: null },
  evidenceCadence: "periodic_manual",
  createdAt: "2026-06-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 2,
  revisedAt: "2026-11-20T09:00:00Z",
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
};

const failedCheck: Check = {
  id: "chk-104",
  title: "Change approval for release 4.2",
  description: "An independent reviewer approves the final pull request head.",
  repository: "northwind/payments-api",
  checkedAt: "2026-12-03T09:20:00Z",
  status: "failed",
  rule: "An independent reviewer approves the final head.",
  observations: [
    {
      id: "obs-1",
      label: "Pull request review",
      detail: "Merged without an independent approving review.",
      recordedAt: "2026-12-03T09:15:00Z",
      source: "GitHub pull request #104",
    },
  ],
};

function makeWorkItem(
  overrides: Partial<WorkItem> & Pick<WorkItem, "kind" | "primaryAction" | "id" | "title">,
): WorkItem {
  return {
    parentId: null,
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    detail: null,
    dueOn: null,
    waitingSince: null,
    count: 1,
    ...overrides,
  };
}

function makeWorkGroup(items: WorkItem[]): WorkGroup {
  return { total: items.length, items, nextCursor: null };
}

const homeMyWork: MyWork = {
  access: operator,
  asOf: "2026-12-09T09:30:00Z",
  dueSoonDays: 7,
  asked: ["control_review", "evidence_request", "remediation_task", "failed_check"],
  groups: {
    overdue: makeWorkGroup([
      makeWorkItem({
        kind: "control_review",
        primaryAction: "review_control",
        id: reviewControl.id,
        revision: reviewControl.revision,
        title: reviewControl.title,
        dueOn: "2026-12-02",
      }),
      makeWorkItem({
        kind: "evidence_request",
        primaryAction: "upload_evidence",
        id: "301",
        parentId: "21",
        title: "Independent approval of production changes",
        detail: "Export the approval history for merged pull requests.",
        dueOn: "2026-12-01",
      }),
      makeWorkItem({
        kind: "remediation_task",
        primaryAction: "open_check",
        id: "rem-9",
        parentId: reviewControl.id,
        revision: reviewControl.revision,
        title: "Update quarterly access review checklist",
        dueOn: "2026-12-04",
      }),
    ]),
    waiting: makeWorkGroup([
      makeWorkItem({
        kind: "failed_check",
        primaryAction: "open_check",
        id: failedCheck.id,
        checkId: failedCheck.id,
        title: failedCheck.title,
        detail: failedCheck.repository,
        waitingSince: "2026-12-03",
      }),
    ]),
    dueToday: makeWorkGroup([]),
    dueSoon: makeWorkGroup([]),
    upcoming: makeWorkGroup([]),
    noDate: makeWorkGroup([]),
  },
};

function buildActivityEvents(count: number): ActivityEvent[] {
  return Array.from({ length: count }, (_, index) => ({
    id: String(100 - index),
    kind: "check_exception_proposed",
    actor: null,
    memberId: operator.memberId,
    recordedAt: `2026-12-03T09:${String(59 - (index % 59)).padStart(2, "0")}:00Z`,
    member: { id: operator.memberId, displayName: "Priya Shah", active: true },
    previousMember: null,
    reviewer: null,
    controlId: null,
    controlRevision: null,
    checkId: failedCheck.id,
    checkTitle: index === 18 ? failedCheck.title : `Change approval event #${index + 1}`,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
  }));
}

async function readBreadcrumbSegments(nav: Locator): Promise<string[]> {
  return nav.getByRole("listitem").evaluateAll((items) =>
    items
      .map((item) => {
        const clone = item.cloneNode(true) as HTMLElement;
        clone.querySelectorAll('[aria-hidden="true"]').forEach((el) => el.remove());
        return (clone.textContent ?? "").replace(/^\s*\/\s*|\s*\/\s*$/g, "").trim();
      })
      .filter(Boolean),
  );
}

async function readActiveScrollTop(page: Page): Promise<{ activeTop: number; maxScroll: number }> {
  return page.evaluate(() => {
    const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const pageEl = shell
      ? [...shell.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
          (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
        ) ?? null
      : null;
    const shellMax = shell ? Math.max(0, shell.scrollHeight - shell.clientHeight) : 0;
    const pageMax = pageEl ? Math.max(0, pageEl.scrollHeight - pageEl.clientHeight) : 0;
    const activeEl = pageMax > shellMax ? pageEl : shell;
    return {
      activeTop: activeEl?.scrollTop ?? 0,
      maxScroll: Math.max(shellMax, pageMax),
    };
  });
}

async function scrollActiveContainer(page: Page, top: number): Promise<void> {
  await page.evaluate((targetTop) => {
    const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const pageEl = shell
      ? [...shell.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
          (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
        ) ?? null
      : null;
    const shellMax = shell ? Math.max(0, shell.scrollHeight - shell.clientHeight) : 0;
    const pageMax = pageEl ? Math.max(0, pageEl.scrollHeight - pageEl.clientHeight) : 0;
    const activeEl = pageMax > shellMax ? pageEl : shell;
    if (!activeEl) return;
    activeEl.scrollTo({ top: targetTop, behavior: "instant" });
    activeEl.dispatchEvent(new Event("scroll"));
  }, top);
}

test(
  "direct visit to a deep rail item scrolls the selected outer rail link into the visible viewport above the dock",
  { tag: ["@webkit"] },
  async ({ page }) => {
    await mockOperatorWorkspace(page);
    await page.setViewportSize({ width: 1440, height: 560 });

    await page.goto("/trust-center");
    await expect(page.getByRole("heading", { level: 1, name: "Trust Center", exact: true })).toBeVisible();

    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const trustLink = nav.getByRole("link", { name: "Trust Center", exact: true });
    await expect(trustLink).toHaveAttribute("aria-current", "page");

    await expect.poll(async () => {
      return trustLink.evaluate((el) => {
        let scroller: HTMLElement | null = el.parentElement;
        while (scroller && scroller !== document.body) {
          const style = window.getComputedStyle(scroller);
          if (
            (style.overflowY === "auto" || style.overflowY === "scroll")
            && scroller.scrollHeight > scroller.clientHeight + 4
          ) {
            break;
          }
          scroller = scroller.parentElement;
        }
        const dock = document.querySelector<HTMLElement>(".workspace-rail-dock");
        const rect = el.getBoundingClientRect();
        const scrollerRect = scroller?.getBoundingClientRect();
        const dockRect = dock?.getBoundingClientRect();
        return {
          hasOverflowingScroller: Boolean(scroller && scroller.scrollHeight > scroller.clientHeight + 4),
          scrollTop: scroller?.scrollTop ?? 0,
          insideScrollerTop: scrollerRect ? rect.top >= scrollerRect.top - 1 : false,
          insideScrollerBottom: scrollerRect ? rect.bottom <= scrollerRect.bottom + 1 : false,
          aboveDock: dockRect ? rect.bottom <= dockRect.top + 1 : false,
        };
      });
    }).toMatchObject({
      hasOverflowingScroller: true,
      insideScrollerTop: true,
      insideScrollerBottom: true,
      aboveDock: true,
    });

    const scrollTop = await trustLink.evaluate((el) => {
      let scroller: HTMLElement | null = el.parentElement;
      while (scroller && scroller !== document.body) {
        const style = window.getComputedStyle(scroller);
        if (
          (style.overflowY === "auto" || style.overflowY === "scroll")
          && scroller.scrollHeight > scroller.clientHeight + 4
        ) {
          return scroller.scrollTop;
        }
        scroller = scroller.parentElement;
      }
      return 0;
    });
    expect(scrollTop).toBeGreaterThan(0);
  },
);

async function mockControl16(page: Page) {
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }),
  );
  await page.route("**/api/controls/16/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [reviewControl], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/evidence-periods*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-03T09:15:00Z",
        revision: reviewControl.revision,
        evidenceCadence: "periodic_manual",
        evidenceInterval: "quarterly",
        periods: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/controls/16/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }),
  );
  await page.route("**/api/controls/16/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }),
  );
  await page.route("**/api/controls/16/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }),
  );
  await page.route("**/api/controls/16/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: reviewControl.id,
        catalogRuleIds: [],
        summary: {
          passingCount: 0,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/controls/16/reviews*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        reviews: [],
        nextBefore: null,
        schedule: {
          intervalMonths: 12,
          dueOn: reviewControl.reviewDueOn ?? null,
          state: null,
          revision: reviewControl.revision,
          intervalMonthsMax: 95_676,
        },
      },
    }),
  );
  await page.route("**/api/controls/16/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }),
  );
  await page.route("**/api/framework-packs/controls/16/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/16/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
}

test("area-down breadcrumbs name the areas above the current page, never the page itself, across Controls, Connectors, Settings, and Audits", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await routeContinuity(page, operator);
  await mockControl16(page);
  await page.route("**/api/audit-engagements/eng-1", (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement: {
          id: "eng-1",
          workspaceId: operator.workspaceId,
          title: "FY2026 SOC 2 Type II",
          ...releasedTeam,
          periodFrom: "2026-01-01",
          periodUntil: "2026-12-31",
          periodState: "in_progress",
          createdByMemberId: operator.memberId,
          createdBy: priya,
          createdAt: "2026-11-01T09:00:00Z",
          revokedAt: null,
          revokedByMemberId: null,
        },
        reviewers: [],
        selections: [],
        reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
      },
    }),
  );
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, events: [], nextAfter: null } }),
  );

  // Program / Controls above the control's title (exact segment array, no duplicates)
  await page.goto("/controls/16");
  await expect(page.getByRole("heading", { level: 1, name: reviewControl.title, exact: true })).toBeVisible();
  const controlCrumb = page.getByRole("navigation", { name: "Control navigation", exact: true });
  expect(await readBreadcrumbSegments(controlCrumb)).toEqual(["Program", "Controls"]);

  // Evidence / Connectors above GitHub
  await page.goto("/github");
  await expect(page.getByRole("heading", { level: 1, name: "GitHub", exact: true })).toBeVisible();
  const githubCrumb = page.getByRole("navigation", { name: "Page location", exact: true });
  expect(await readBreadcrumbSegments(githubCrumb)).toEqual(["Evidence", "Connectors"]);

  // Settings above Activity log: a page from the foot of the Settings list (sections in the Settings dialog have none)
  await page.goto("/settings/activity");
  await expect(page.getByRole("heading", { level: 1, name: "Activity log", exact: true })).toBeVisible();
  const settingsCrumb = page.getByRole("navigation", { name: "Page location", exact: true });
  expect(await readBreadcrumbSegments(settingsCrumb)).toEqual(["Settings"]);

  // Audits / Audit engagements above FY2026 SOC 2 Type II
  await page.goto("/audits/engagements?engagement=eng-1");
  await expect(page.getByRole("heading", { level: 1, name: "FY2026 SOC 2 Type II", exact: true })).toBeVisible();
  const auditCrumb = page.getByRole("navigation", { name: "Audit engagement navigation", exact: true });
  expect(await readBreadcrumbSegments(auditCrumb)).toEqual(["Audits", "Audit engagements"]);

  // Single-segment Evidence list suppresses the lone breadcrumb above <h1>Evidence</h1>.
  await page.goto("/evidence");
  await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Page location", exact: true })).toHaveCount(0);
});

test("Home Needs attention titles open record peeks with Open full record while Action buttons navigate directly with a Home arrival back link", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  await page.route("**/api/my-work*", (route) => route.fulfill({ json: homeMyWork }));
  await routeChecks(page, (route) =>
    route.fulfill({ json: { access: operator, checks: [failedCheck] } }),
  );
  await page.route(`**/api/checks/${failedCheck.id}`, (route) =>
    route.fulfill({ json: { access: operator, check: failedCheck } }),
  );
  await mockControl16(page);
  await page.route("**/api/controls/21/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/evidence-requests/301", (route) =>
    route.fulfill({
      json: {
        access: operator,
        request: {
          id: "301",
          controlId: "21",
          controlRevision: 1,
          controlTitle: "Independent approval of production changes",
          prompt: "Export the approval history for merged pull requests.",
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

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const needsAttention = page.getByRole("region", { name: "Needs attention", exact: true });

  // Path 1: Click control row title -> stays on "/" with Control peek open, and forwards revision on Open full record!
  await needsAttention.getByRole("link", { name: reviewControl.title, exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  expect(new URL(page.url()).searchParams.get("peek")).toBe(`control_review:${reviewControl.id}`);
  const controlPeek = page.getByRole("dialog", { name: reviewControl.title });
  await expect(controlPeek).toBeVisible();
  const openFullRecord = controlPeek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFullRecord).toHaveAttribute("href", new RegExp(`revision=${reviewControl.revision}\\b`));

  // J/K stepping moves cleanly between work-list peeks without leaving Home.
  await page.keyboard.press("j");
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBe("evidence_request:301");
  await expect(page.getByRole("dialog", { name: "Independent approval of production changes" })).toBeVisible();
  await page.keyboard.press("k");
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBe(`control_review:${reviewControl.id}`);
  await expect(controlPeek).toBeVisible();

  // Leaving purposefully via "Open full record" lands on Controls with revision and "Home · Needs attention" back link.
  await openFullRecord.click();
  await expect.poll(() => new URL(page.url()).pathname).toMatch(/^\/controls/);
  expect(new URL(page.url()).searchParams.get("revision")).toBe(String(reviewControl.revision));
  await expect(page.getByRole("heading", { level: 1, name: reviewControl.title, exact: true })).toBeVisible();
  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");
  await expect(
    page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Controls", exact: true }),
  ).toHaveAttribute("aria-current", "page");

  // Clicking the arrival back link returns directly to Home with the peek restored.
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/");
  await expect(page.getByRole("dialog", { name: reviewControl.title })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: reviewControl.title })).toHaveCount(0);

  // Path 2: Click check row title -> stays on "/" with Check peek open! Waiting work starts folded.
  await needsAttention.getByRole("button", { name: /^Waiting\b/ }).click();
  await needsAttention.getByRole("link", { name: failedCheck.title, exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  expect(new URL(page.url()).searchParams.get("peek")).toBe(`failed_check:${failedCheck.id}`);
  const checkPeek = page.getByRole("dialog", { name: failedCheck.title });
  await expect(checkPeek).toBeVisible();

  // Leaving purposefully via "Open full record" lands on Evidence with "Home · Needs attention" back link.
  await checkPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  expect(new URL(page.url()).searchParams.get("check")).toBe(failedCheck.id);
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");
  await expect(
    page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Evidence", exact: true }),
  ).toHaveAttribute("aria-current", "page");

  // Path 3: Return to Home, verify control_review remediation task action navigates directly to its control record
  // (no dead-end task drawer and no sparse summary peek), and transient form drawer (Upload evidence) does not write ?peek=.
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/");
  await page.keyboard.press("Escape");

  let taskDrawerReads = 0;
  await page.route("**/api/remediations/rem-9*", (route) => {
    taskDrawerReads += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.getByRole("link", { name: "Update quarterly access review checklist", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toMatch(/^\/controls/);
  expect(new URL(page.url()).searchParams.get("revision")).toBe(String(reviewControl.revision));
  expect(taskDrawerReads).toBe(0);
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/");

  // Evidence request title opens peek over Home, then Upload evidence unwinds ?peek= and opens submission drawer cleanly.
  await page.getByRole("link", { name: "Independent approval of production changes", exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  expect(new URL(page.url()).searchParams.get("peek")).toBe("evidence_request:301");
  const requestPeek = page.getByRole("dialog", { name: "Independent approval of production changes" });
  await expect(requestPeek).toBeVisible();
  await requestPeek.getByRole("button", { name: "Upload evidence", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBeNull();
  expect(new URL(page.url()).pathname).toBe("/");
  const submitFromPeek = page.getByRole("dialog", { name: "Submit evidence" });
  await expect(submitFromPeek).toBeVisible();
  await expect(requestPeek).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(submitFromPeek).toHaveCount(0);
  await expect(requestPeek).toHaveCount(0);
});

test("My work setup_evidence peek resolves its control from parentId, and clicking active container rail item clears arrival origin", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await routeContinuity(page, operator);
  await mockControl16(page);

  const myWorkWithSetupAndAudit: MyWork = {
    access: operator,
    asOf: "2026-12-09T09:30:00Z",
    dueSoonDays: 7,
    asked: ["setup_evidence", "engagement"],
    groups: {
      overdue: makeWorkGroup([]),
      dueToday: makeWorkGroup([]),
      dueSoon: makeWorkGroup([]),
      upcoming: makeWorkGroup([
        makeWorkItem({
          kind: "engagement",
          primaryAction: "review_audit",
          id: "eng-1",
          title: "FY2026 SOC 2 Type II",
          dueOn: "2026-12-20",
        }),
      ]),
      waiting: makeWorkGroup([]),
      noDate: makeWorkGroup([
        makeWorkItem({
          kind: "setup_evidence",
          primaryAction: "collect_evidence",
          id: "setup-item-99",
          parentId: reviewControl.id,
          title: "Collect quarterly access review export",
        }),
      ]),
    },
  };

  await page.route("**/api/my-work*", (route) => route.fulfill({ json: myWorkWithSetupAndAudit }));
  await page.route("**/api/audit-engagements/eng-1", (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement: {
          id: "eng-1",
          workspaceId: operator.workspaceId,
          title: "FY2026 SOC 2 Type II",
          ...releasedTeam,
          periodFrom: "2026-01-01",
          periodUntil: "2026-12-31",
          periodState: "in_progress",
          createdByMemberId: operator.memberId,
          createdBy: priya,
          createdAt: "2026-11-01T09:00:00Z",
          revokedAt: null,
          revokedByMemberId: null,
        },
        reviewers: [],
        selections: [],
        reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
      },
    }),
  );
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, events: [], nextAfter: null } }),
  );

  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();

  // setup_evidence title opens ControlPeek resolved from parentId ("16") and preserves ?tab=evidence on Open full record.
  await page.getByRole("link", { name: "Collect quarterly access review export", exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/my-work");
  expect(new URL(page.url()).searchParams.get("peek")).toBe("setup_evidence:setup-item-99");
  const setupControlPeek = page.getByRole("dialog", { name: reviewControl.title });
  await expect(setupControlPeek).toBeVisible();
  await expect(setupControlPeek.getByRole("link", { name: "Open full record", exact: true }))
    .toHaveAttribute("href", `/controls/${reviewControl.id}?tab=evidence`);
  // Clicking Open full record from the peek navigates straight to the control's Evidence tab (?tab=evidence).
  await setupControlPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toBe(`/controls/${reviewControl.id}`);
  expect(new URL(page.url()).searchParams.get("tab")).toBe("evidence");
  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("My work");
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/my-work");

  // Arrive cross-area on /audits/engagements?engagement=eng-1 directly from My work, then click the active container rail item "Audits".
  await page.getByRole("link", { name: "FY2026 SOC 2 Type II", exact: true }).click();

  await expect.poll(() => new URL(page.url()).pathname).toBe("/audits/engagements");
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("My work");

  const outerAuditsLink = page
    .getByRole("navigation", { name: "Workspace navigation", exact: true })
    .getByRole("link", { name: "Audits", exact: true });
  await expect(outerAuditsLink).toHaveAttribute("aria-current", "page");
  await outerAuditsLink.click();

  await expect.poll(() => new URL(page.url()).pathname).toBe("/audits/engagements");
  await expect(arrivalNav).toHaveCount(0);

  // Clean canonical child path (/audits/engagements with no query params) also clears arrival origin via matchesCurrentLocation fast-path.
  await page.goto("/settings/members");
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  await page.evaluate(() => {
    const anchor = document.createElement("a");
    anchor.id = "clean-audits-link";
    anchor.href = "/audits/engagements";
    anchor.textContent = "Open audits list";
    (document.querySelector('[role="dialog"][aria-modal="true"]') ?? document.querySelector("main") ?? document.body).prepend(anchor);
  });
  await page.locator("#clean-audits-link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/audits/engagements");
  expect(new URL(page.url()).search).toBe("");
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Members");
  await outerAuditsLink.click();
  await expect(arrivalNav).toHaveCount(0);
});

test("arrival back link restores exact filtered, paged, scrolled register and clears on outer rail click", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const events = buildActivityEvents(30);

  await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, events, nextBefore: events.at(-1)?.id ?? null } }),
  );
  await routeChecks(page, (route) =>
    route.fulfill({ json: { access: operator, checks: [failedCheck] } }),
  );
  await page.route(`**/api/checks/${failedCheck.id}`, (route) =>
    route.fulfill({ json: { access: operator, check: failedCheck } }),
  );

  // Open filtered & paged Activity log under Settings and scroll down to row #19.
  await page.goto("/settings/activity?q=change&before=101");
  await expect(page.getByRole("heading", { level: 1, name: "Activity log", exact: true })).toBeVisible();
  const targetLink = page.getByRole("link", { name: failedCheck.title, exact: true });
  await expect(targetLink).toBeVisible();

  await expect.poll(async () => (await readActiveScrollTop(page)).maxScroll).toBeGreaterThan(120);
  await scrollActiveContainer(page, 150);
  await expect.poll(async () => (await readActiveScrollTop(page)).activeTop).toBeGreaterThanOrEqual(120);

  // Cross-area jump from Settings/Activity log -> Evidence check detail.
  await targetLink.click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  expect(new URL(page.url()).searchParams.get("check")).toBe(failedCheck.id);

  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Activity log");

  // Reloading in the same session preserves the arrival back link and still restores filters, cursor, and scroll.
  await page.reload();
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Activity log");

  // Click the arrival back link -> restores exact URL filters, page cursor, AND scroll position!
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/settings/activity");
  const restoredUrl = new URL(page.url());
  expect(restoredUrl.searchParams.get("q")).toBe("change");
  expect(restoredUrl.searchParams.get("before")).toBe("101");
  await expect.poll(async () => (await readActiveScrollTop(page)).activeTop).toBeGreaterThanOrEqual(110);

  // Jump again, then click an outer rail item -> arrival back link clears completely.
  await targetLink.click();
  await expect(arrivalNav).toBeVisible();
  await page.getByRole("navigation", { name: "Workspace navigation", exact: true })
    .getByRole("link", { name: "Controls", exact: true })
    .click();
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
});

test("arrival back link stays on the arrival page only and clears on the next in-area navigation (IAN-772)", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: homeMyWork }));
  await mockControl16(page);
  await page.route(connections.aws.path, (route) => route.fulfill({ json: connections.aws.connected }));

  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  const readOriginState = () =>
    page.evaluate(() => (window.history.state as { ocArrivalOrigin?: unknown } | null)?.ocArrivalOrigin);

  // 1. Settings › Server health -> Manage connectors (/connectors) -> AWS (/aws): clears on second click.
  await page.goto("/settings/workspace?section=server-health");
  await expect(page.getByRole("heading", { level: 1, name: "Server health", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Show full check", exact: true }).click();
  await page.getByRole("link", { name: "Manage connectors", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/connectors");
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Settings · Server health");

  await page.getByRole("link", { name: /^AWS\b/ }).first().click();
  const openConn = page.getByRole("link", { name: "Open connection", exact: true });
  if (await openConn.isVisible().catch(() => false)) {
    await openConn.click();
  }
  await expect.poll(() => new URL(page.url()).pathname).toBe("/aws");
  await expect(page.getByRole("heading", { level: 1, name: "AWS", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
  expect(await readOriginState()).toBeUndefined();

  // 2. AWS -> Server health -> Members (/settings/members): clears on sidebar click.
  // A connected connection offers Workspace settings in its menu; an unconnected one offers its setup guide.
  await page.getByRole("button", { name: "AWS connection actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Open Workspace settings", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/workspace\?section=server-health$/);
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("AWS");

  await page
    .getByRole("navigation", { name: "Settings sections", exact: true })
    .getByRole("link", { name: "Members", exact: true })
    .click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/settings/members");
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
  expect(await readOriginState()).toBeUndefined();

  // 3. Home -> remediation row (/controls/16) keeps arrival across same-record tab switch, clears on Controls breadcrumb.
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Update quarterly access review checklist", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toMatch(/^\/controls/);
  await expect(page.getByRole("heading", { level: 1, name: reviewControl.title, exact: true })).toBeVisible();
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");

  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("tab")).toBe("details");
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");

  await page
    .getByRole("navigation", { name: "Control navigation", exact: true })
    .getByRole("link", { name: "Controls", exact: true })
    .click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/controls");
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
  expect(await readOriginState()).toBeUndefined();
});

test("opening Upload evidence from Home while ControlPeek is open clears ?peek= and closing submission does not re-pop ControlPeek", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  await page.route("**/api/my-work*", (route) => route.fulfill({ json: homeMyWork }));
  await mockControl16(page);
  await page.route("**/api/controls/21/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/evidence-requests/301", (route) =>
    route.fulfill({
      json: {
        access: operator,
        request: {
          id: "301",
          controlId: "21",
          controlRevision: 1,
          controlTitle: "Independent approval of production changes",
          prompt: "Export the approval history for merged pull requests.",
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

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

  await page.getByRole("link", { name: reviewControl.title, exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBe(`control_review:${reviewControl.id}`);
  const controlPeek = page.getByRole("dialog", { name: reviewControl.title });
  await expect(controlPeek).toBeVisible();

  // Switch from ControlPeek to EvidenceRequestPeek behind the non-modal drawer, then trigger Upload evidence.
  await page.getByRole("link", { name: "Independent approval of production changes", exact: true }).click();
  const requestPeek = page.getByRole("dialog", { name: "Independent approval of production changes" });
  await expect(requestPeek).toBeVisible();
  await requestPeek.getByRole("button", { name: "Upload evidence", exact: true }).click();

  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBeNull();
  const submitDialog = page.getByRole("dialog", { name: "Submit evidence" });
  await expect(submitDialog).toBeVisible();
  await expect(controlPeek).toHaveCount(0);

  // Closing Submit evidence leaves Home clean with no lingering ?peek= and does NOT re-pop ControlPeek.
  await page.keyboard.press("Escape");
  await expect(submitDialog).toHaveCount(0);
  await expect(controlPeek).toHaveCount(0);
  expect(new URL(page.url()).searchParams.get("peek")).toBeNull();
});

test("arrival origin is scoped to the active session and scrubbed on sign-out, 401 expiry, and workspace/role switch", async ({ page }) => {
  const operatorB: WorkspaceAccess = {
    workspaceId: "contoso",
    memberId: "sam-contoso",
    role: "operator",
  };
  const reviewerA: WorkspaceAccess = {
    workspaceId: operator.workspaceId,
    memberId: "daniel-okafor",
    role: "reviewer",
  };

  let currentAccess: WorkspaceAccess | null = operator;
  let forceCheck401 = false;
  const events = buildActivityEvents(20);

  await mockOperatorWorkspace(page);
  await page.route("**/api/session", (route) => {
    const method = route.request().method();
    if (method === "DELETE") {
      currentAccess = null;
      return route.fulfill({ status: 204 });
    }
    if (method === "POST") {
      currentAccess = operatorB;
      return route.fulfill({ json: operatorB });
    }
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: currentAccess });
  });
  await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: currentAccess ?? operator, events, nextBefore: null } }),
  );
  await routeChecks(page, (route) => {
    if (forceCheck401 || !currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: { access: currentAccess, checks: [failedCheck] } });
  });
  await page.route(`**/api/checks/${failedCheck.id}`, (route) => {
    if (forceCheck401 || !currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: { access: currentAccess, check: failedCheck } });
  });

  // 1. Operator A in Workspace A arrives cross-area from /settings/activity?q=acme-breach to /evidence?check=chk-104.
  await page.goto("/settings/activity?q=acme-breach");
  await expect(page.getByRole("heading", { level: 1, name: "Activity log", exact: true })).toBeVisible();
  await page.getByRole("link", { name: failedCheck.title, exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  expect(new URL(page.url()).searchParams.get("check")).toBe(failedCheck.id);

  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Activity log");
  expect(await page.evaluate(() => (window.history.state as { ocArrivalOrigin?: unknown } | null)?.ocArrivalOrigin)).toBeTruthy();

  // 2. Operator A signs out in place -> history.state.ocArrivalOrigin is scrubbed immediately.
  await page.getByRole("navigation", { name: "Workspace navigation", exact: true })
    .getByRole("button", { name: /Operator|priya-shah/i })
    .click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window.history.state as { ocArrivalOrigin?: unknown } | null)?.ocArrivalOrigin)).toBeUndefined();

  // 3. Operator B in Workspace B signs in on the same browser tab -> never sees Operator A's arrival link or query URL.
  await page.getByLabel("Sign-in link or code").fill("operator-b-code");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
  expect(await page.evaluate(() => (window.history.state as { ocArrivalOrigin?: unknown } | null)?.ocArrivalOrigin)).toBeUndefined();

  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);

  // 4. Role switch across reload (Operator A -> Reviewer in Workspace A) rejects & scrubs Operator A's foreign ocArrivalOrigin.
  currentAccess = operator;
  await page.goto("/settings/activity?q=acme-breach");
  await expect(page.getByRole("heading", { level: 1, name: "Activity log", exact: true })).toBeVisible();
  await page.getByRole("link", { name: failedCheck.title, exact: true }).click();
  await expect(arrivalNav).toBeVisible();

  currentAccess = reviewerA;
  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
  expect(await page.evaluate(() => (window.history.state as { ocArrivalOrigin?: unknown } | null)?.ocArrivalOrigin)).toBeUndefined();

  // 5. 401 session expiry on an arrival page scrubs history.state.ocArrivalOrigin as well.
  currentAccess = operator;
  await page.goto("/settings/activity?q=acme-breach");
  await expect(page.getByRole("heading", { level: 1, name: "Activity log", exact: true })).toBeVisible();
  await page.getByRole("link", { name: failedCheck.title, exact: true }).click();
  await expect(arrivalNav).toBeVisible();

  forceCheck401 = true;
  currentAccess = null;
  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Sign in to view evidence", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
  expect(await page.evaluate(() => (window.history.state as { ocArrivalOrigin?: unknown } | null)?.ocArrivalOrigin)).toBeUndefined();
});

test("CheckPeek and EvidenceRequestPeek omit the Open full record footer CTA on 404 and 500 responses", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: homeMyWork }));

  let status = 404;
  await page.route(`**/api/checks/${failedCheck.id}`, (route) =>
    route.fulfill({ status, json: { error: status === 404 ? "not_found" : "internal" } }),
  );
  await page.route("**/api/controls/21/evidence-requests/301", (route) =>
    route.fulfill({ status, json: { error: status === 404 ? "not_found" : "internal" } }),
  );

  for (const code of [404, 500]) {
    status = code;

    await page.goto(`/?peek=failed_check:${failedCheck.id}`);
    const checkDialog = page.getByRole("dialog", { name: failedCheck.title });
    await expect(checkDialog).toBeVisible();
    await expect(checkDialog.getByRole("alert")).toBeVisible();
    await expect(checkDialog.getByRole("link", { name: "Open full record", exact: true })).toHaveCount(0);
    await expect(checkDialog.getByRole("button", { name: "Open full record", exact: true })).toHaveCount(0);

    await page.goto("/?peek=evidence_request:301");
    const requestDialog = page.getByRole("dialog", { name: "Independent approval of production changes" });
    await expect(requestDialog).toBeVisible();
    await expect(requestDialog.getByRole("alert")).toBeVisible();
    await expect(requestDialog.getByRole("link", { name: "Open full record", exact: true })).toHaveCount(0);
    await expect(requestDialog.getByRole("button", { name: "Open full record", exact: true })).toHaveCount(0);
  }
});

test("RemediationTaskDrawer stamps caller origin on FixDocumentFact and RemediationHistoryList links", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  const taskWork: MyWork = {
    ...homeMyWork,
    groups: {
      overdue: makeWorkGroup([
        makeWorkItem({
          kind: "remediation_task",
          primaryAction: "verify_fix",
          id: "rem-77",
          title: "Verify TLS configuration fix",
          dueOn: "2026-12-04",
        }),
      ]),
      dueToday: makeWorkGroup([]),
      dueSoon: makeWorkGroup([]),
      upcoming: makeWorkGroup([]),
      waiting: makeWorkGroup([]),
      noDate: makeWorkGroup([]),
    },
  };
  const fixDocument = { id: "88", version: 1, title: "TLS scan verification PDF" };

  await page.route("**/api/my-work*", (route) => route.fulfill({ json: taskWork }));
  await page.route("**/api/remediations/rem-77", (route) =>
    route.fulfill({
      json: {
        id: "rem-77",
        sourceKind: "external_finding",
        sourceId: "ef-1",
        checkId: null,
        title: "Verify TLS configuration fix",
        targetName: null,
        provider: null,
        failedAt: "2026-12-01T09:00:00Z",
        owner: priya,
        unowned: false,
        severity: "high",
        defaultDueOn: "2026-12-31",
        dueOn: "2026-12-04",
        dueReason: null,
        overdue: true,
        status: "fixed",
        closedBy: null,
        proofCheckId: null,
        proofCheckedAt: null,
        fixDocument,
        fixedAt: "2026-12-02T10:00:00Z",
        fixedBy: priya,
        selfVerified: false,
        fixerMayVerify: true,
        closureNote: null,
        vendor: null,
        verifiedAt: null,
        verifiedBy: null,
        checkDetail: null,
        history: [
          { kind: "fixed", actor: priya, owner: null, recordedAt: "2026-12-02T10:00:00Z", fixDocument },
        ],
      },
    }),
  );

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

  // Open RemediationTaskDrawer from Home Needs attention and click the Fix document fact link.
  await page.getByRole("link", { name: "Verify TLS configuration fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Verify TLS configuration fix" });
  await expect(drawer).toBeVisible();
  await drawer.locator("dl").getByRole("link", { name: fixDocument.title, exact: true }).click();

  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");
  await expect(arrivalNav).not.toContainText("Task history");

  // Return to Home, re-open the drawer, and click the link inside Task history (RemediationHistoryList).
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/");
  await page.getByRole("link", { name: "Verify TLS configuration fix", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("list", { name: "Task history" }).getByRole("link", { name: fixDocument.title, exact: true }).click();

  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");
  await expect(arrivalNav).not.toContainText("Task history");
});

test("Home record peeks keep loaded data and footer actions with a refresh notice when a refetch fails, and recover on Retry", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  let failCheck = false;
  let failRequest = false;
  let failControl = false;

  await page.route("**/api/my-work*", (route) => route.fulfill({ json: homeMyWork }));
  await routeChecks(page, (route) =>
    route.fulfill({ json: { access: operator, checks: [failedCheck] } }),
  );
  await page.route(`**/api/checks/${failedCheck.id}`, (route) =>
    failCheck
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: { access: operator, check: failedCheck } }),
  );
  await mockControl16(page);
  await page.route("**/api/controls/16/revisions*", (route) =>
    failControl
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: { access: operator, revisions: [reviewControl], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/evidence-requests/301", (route) =>
    failRequest
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({
          json: {
            access: operator,
            request: {
              id: "301",
              controlId: "21",
              controlRevision: 1,
              controlTitle: "Independent approval of production changes",
              prompt: "Export the approval history for merged pull requests.",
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

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const needsAttention = page.getByRole("region", { name: "Needs attention", exact: true });

  // 1. CheckPeek keeps loaded check content and Open full record CTA on a failed refetch, showing the shared refresh notice.
  await needsAttention.getByRole("button", { name: /^Waiting\b/ }).click();
  await needsAttention.getByRole("link", { name: failedCheck.title, exact: true }).click();
  const checkPeek = page.getByRole("dialog", { name: failedCheck.title });
  await expect(checkPeek).toBeVisible();
  await expect(checkPeek).toContainText(failedCheck.rule);
  await expect(checkPeek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();

  failCheck = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes(`/api/checks/${failedCheck.id}`) && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);
  const checkNotice = checkPeek.getByRole("status").filter({ has: page.locator("time") });
  await expect(checkNotice).toBeVisible();
  await expect(checkNotice.locator("time")).toHaveCount(1);
  const checkRetry = checkPeek.getByRole("button", { name: "Retry", exact: true });
  await expect(checkRetry).toBeVisible();
  await expect(checkPeek.getByRole("alert")).toHaveCount(0);
  await expect(checkPeek).toContainText(failedCheck.rule);
  await expect(checkPeek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();

  failCheck = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes(`/api/checks/${failedCheck.id}`) && res.status() === 200),
    checkRetry.click(),
  ]);
  await expect(checkNotice).toHaveCount(0);
  await expect(checkPeek).toContainText(failedCheck.rule);
  await page.keyboard.press("Escape");
  await expect(checkPeek).toHaveCount(0);

  // 2. EvidenceRequestPeek keeps loaded prompt and footer actions on a failed refetch.
  await page.getByRole("link", { name: "Independent approval of production changes", exact: true }).click();
  const requestPeek = page.getByRole("dialog", { name: "Independent approval of production changes" });
  await expect(requestPeek).toBeVisible();
  await expect(requestPeek).toContainText("Export the approval history for merged pull requests.");
  await expect(requestPeek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();
  await expect(requestPeek.getByRole("button", { name: "Upload evidence", exact: true })).toBeVisible();

  failRequest = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/controls/21/evidence-requests/301") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);
  const requestNotice = requestPeek.getByRole("status").filter({ has: page.locator("time") });
  await expect(requestNotice).toBeVisible();
  await expect(requestNotice.locator("time")).toHaveCount(1);
  const requestRetry = requestPeek.getByRole("button", { name: "Retry", exact: true });
  await expect(requestRetry).toBeVisible();
  await expect(requestPeek.getByRole("alert")).toHaveCount(0);
  await expect(requestPeek).toContainText("Export the approval history for merged pull requests.");
  await expect(requestPeek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();
  await expect(requestPeek.getByRole("button", { name: "Upload evidence", exact: true })).toBeVisible();

  failRequest = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/controls/21/evidence-requests/301") && res.status() === 200),
    requestRetry.click(),
  ]);
  await expect(requestNotice).toHaveCount(0);
  await expect(requestPeek).toContainText("Export the approval history for merged pull requests.");
  await page.keyboard.press("Escape");
  await expect(requestPeek).toHaveCount(0);

  // 3. ControlWorkItemPeek (ControlPeek) keeps loaded control facts and footer on a failed refetch.
  await page.getByRole("link", { name: reviewControl.title, exact: true }).click();
  const controlPeek = page.getByRole("dialog", { name: reviewControl.title });
  await expect(controlPeek).toBeVisible();
  await expect(controlPeek).toContainText(reviewControl.objective);
  await expect(controlPeek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();

  failControl = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/controls/16/revisions") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);
  const controlNotice = controlPeek.getByRole("status").filter({ has: page.locator("time") });
  await expect(controlNotice).toBeVisible();
  await expect(controlNotice.locator("time")).toHaveCount(1);
  const controlRetry = controlPeek.getByRole("button", { name: "Retry", exact: true });
  await expect(controlRetry).toBeVisible();
  await expect(controlPeek.getByRole("alert")).toHaveCount(0);
  await expect(controlPeek).toContainText(reviewControl.objective);
  await expect(controlPeek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();

  failControl = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/controls/16/revisions") && res.status() === 200),
    controlRetry.click(),
  ]);
  await expect(controlNotice).toHaveCount(0);
  await expect(controlPeek).toContainText(reviewControl.objective);
});

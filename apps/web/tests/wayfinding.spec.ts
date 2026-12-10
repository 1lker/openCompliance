import { expect, test, type Page } from "@playwright/test";
import type { Check } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { routeContinuity } from "./support/engagementAssurance";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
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
  asked: ["control_review", "evidence_request", "failed_check"],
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

test("area-down breadcrumbs name the area down to the current record across Controls, Connectors, Settings, and Audits", async ({ page }) => {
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

  // Program / Controls / Periodic access review
  await page.goto("/controls/16");
  await expect(page.getByRole("heading", { level: 1, name: reviewControl.title, exact: true })).toBeVisible();
  const controlCrumb = page.getByRole("navigation", { name: "Control navigation", exact: true });
  await expect(controlCrumb).toContainText("Program");
  await expect(controlCrumb).toContainText("Controls");
  await expect(controlCrumb).toContainText(reviewControl.title);

  // Evidence / Connectors / GitHub
  await page.goto("/github");
  await expect(page.getByRole("heading", { level: 1, name: /GitHub/ })).toBeVisible();
  const githubCrumb = page.getByRole("navigation", { name: "Connector navigation", exact: true });
  await expect(githubCrumb).toContainText("Evidence");
  await expect(githubCrumb).toContainText("Connectors");

  // Settings / Members
  await page.goto("/settings/members");
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  const settingsCrumb = page.getByRole("navigation", { name: "Page location", exact: true });
  await expect(settingsCrumb).toContainText("Settings");
  await expect(settingsCrumb).toContainText("Members");

  // Audits / Audit engagements / FY2026 SOC 2 Type II
  await page.goto("/audits/engagements?engagement=eng-1");
  await expect(page.getByRole("heading", { level: 1, name: "FY2026 SOC 2 Type II", exact: true })).toBeVisible();
  const auditCrumb = page.getByRole("navigation", { name: "Audit engagement navigation", exact: true });
  await expect(auditCrumb).toContainText("Audits");
  await expect(auditCrumb).toContainText("Audit engagements");
  await expect(auditCrumb).toContainText("FY2026 SOC 2 Type II");
});

test("Home Needs attention items open in place in record peeks and leave Home only via Open with a Home arrival back link", async ({ page }) => {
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

  // Path 1: Click "Review control" -> stays on "/" with Control peek open!
  await page.getByRole("link", { name: "Review control", exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  expect(new URL(page.url()).searchParams.get("peek")).toBe(`control_review:${reviewControl.id}`);
  const controlPeek = page.getByRole("dialog", { name: reviewControl.title });
  await expect(controlPeek).toBeVisible();

  // Leaving purposefully via "Open full record" lands on Controls with "Home · Needs attention" back link.
  await controlPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toMatch(/^\/controls/);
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

  // Path 2: Click "Open check" -> stays on "/" with Check peek open!
  await page.getByRole("link", { name: "Open check", exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  expect(new URL(page.url()).searchParams.get("peek")).toBe(`failed_check:${failedCheck.id}`);
  const checkPeek = page.getByRole("dialog", { name: failedCheck.title });
  await expect(checkPeek).toBeVisible();

  // Leaving purposefully via "Open" lands on Evidence with "Home · Needs attention" back link.
  await checkPeek.getByRole("link", { name: "Open", exact: true }).click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  expect(new URL(page.url()).searchParams.get("check")).toBe(failedCheck.id);
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Home · Needs attention");
  await expect(
    page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Evidence", exact: true }),
  ).toHaveAttribute("aria-current", "page");

  // Path 3: Return to Home, click evidence request title -> opens peek over Home; Upload evidence opens form drawer in place.
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/");
  await page.keyboard.press("Escape");

  await page.getByRole("link", { name: "Independent approval of production changes", exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  expect(new URL(page.url()).searchParams.get("peek")).toBe("evidence_request:301");
  const requestPeek = page.getByRole("dialog", { name: "Independent approval of production changes" });
  await expect(requestPeek).toBeVisible();
  await requestPeek.getByRole("button", { name: "Upload evidence", exact: true }).click();
  expect(new URL(page.url()).pathname).toBe("/");
  await expect(page.getByRole("dialog", { name: "Submit evidence" })).toBeVisible();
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

  await expect.poll(async () => (await readActiveScrollTop(page)).maxScroll).toBeGreaterThan(250);
  await scrollActiveContainer(page, 260);
  await expect.poll(async () => (await readActiveScrollTop(page)).activeTop).toBeGreaterThanOrEqual(220);

  // Cross-area jump from Settings/Activity log -> Evidence check detail.
  await targetLink.click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/evidence");
  expect(new URL(page.url()).searchParams.get("check")).toBe(failedCheck.id);

  const arrivalNav = page.getByRole("navigation", { name: "Back to previous location", exact: true });
  await expect(arrivalNav).toBeVisible();
  await expect(arrivalNav).toContainText("Activity log");

  // Click the arrival back link -> restores exact URL filters, page cursor, AND scroll position!
  await arrivalNav.getByRole("link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/settings/activity");
  const restoredUrl = new URL(page.url());
  expect(restoredUrl.searchParams.get("q")).toBe("change");
  expect(restoredUrl.searchParams.get("before")).toBe("101");
  await expect.poll(async () => (await readActiveScrollTop(page)).activeTop).toBeGreaterThanOrEqual(200);

  // Jump again, then click an outer rail item -> arrival back link clears completely.
  await targetLink.click();
  await expect(arrivalNav).toBeVisible();
  await page.getByRole("navigation", { name: "Workspace navigation", exact: true })
    .getByRole("link", { name: "Controls", exact: true })
    .click();
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await expect(arrivalNav).toHaveCount(0);
});

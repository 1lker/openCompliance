import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { RemediationTask } from "../src/connector-remediation/transport";
import type { ControlReview, ControlReviewPage, ControlReviewSchedule } from "../src/control-reviews/transport";
import type { Control } from "../src/controls/transport";
import type { MyWork, WorkItem } from "../src/my-work/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const control: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Changes to production are approved by someone other than the author.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: person("priya-shah", "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2026-11-20",
  createdByMemberId: "priya-shah",
  createdAt: "2025-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: "priya-shah",
  revisedBy: person("priya-shah", "Priya Shah"),
  revisedAt: "2025-06-01T09:00:00Z",
};
const earlier: ControlReview = {
  id: "7",
  revision: 2,
  outcome: "confirmed_unchanged",
  note: "Walked through the release log with the release manager.",
  resultRevision: null,
  remediationTaskId: null,
  reviewedAt: "2025-11-20T10:30:00Z",
  reviewedBy: person("tomas-reyes", "Tomás Reyes"),
};
/** Whole months from December 2026 to December 9999: the longest interval the server accepts this month. */
const INTERVAL_MAX = 95_676;
const overdue: ControlReviewSchedule = {
  intervalMonths: 12, dueOn: "2026-11-20", state: "overdue", revision: 2, intervalMonthsMax: INTERVAL_MAX,
};

/** "Set interval" changes one fact, so it is an item of the region's menu. */
async function openIntervalDialog(page: Page, reviews: Locator) {
  await reviews.getByRole("button", { name: "More review actions" }).click();
  await page.getByRole("menuitem", { name: "Set interval" }).click();
  return page.getByRole("dialog", { name: "Set review interval" });
}

async function mockControl(page: Page, reviews: () => ControlReviewPage, shown: Control = control) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: ["priya-shah", "tomas-reyes"], nextAfter: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [shown], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [shown], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/reviews", (route) =>
    route.request().method() === "GET" ? route.fulfill({ json: reviews() }) : route.fallback());
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

async function openControl(page: Page) {
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: control.title }).first().click();
  await expect(page.getByRole("region", { name: control.title, exact: true })).toBeVisible();
}

test("records a review that confirms the control and clears the overdue state", { tag: "@matrix" }, async ({ page }) => {
  let page1: ControlReviewPage = { access: operator, schedule: overdue, reviews: [earlier], nextBefore: null };
  await mockControl(page, () => page1);
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
    posted.push(body);
    const review: ControlReview = {
      id: "8", revision: 2, outcome: body.outcome, note: body.note, resultRevision: null, remediationTaskId: null,
      reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
    };
    const schedule: ControlReviewSchedule = {
      intervalMonths: 12, dueOn: "2027-12-05", state: null, revision: 2, intervalMonthsMax: INTERVAL_MAX,
    };
    page1 = { access: operator, schedule, reviews: [review, earlier], nextBefore: null };
    return route.fulfill({ status: 201, json: { access: operator, review, schedule } });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await expect(reviews.getByText("Overdue · due 20 Nov 2026")).toBeVisible();
  await expect(reviews.getByText("Every year")).toBeVisible();
  await expect(reviews.getByText("Tomás Reyes")).toBeVisible();

  await reviews.getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await expect(drawer.getByRole("radio", { name: /Confirmed unchanged/ })).toBeChecked();
  await drawer.getByLabel("Note").fill("Releases still need a second approver; the rule matches what we do.");
  await drawer.getByRole("button", { name: "Record review" }).click();

  await expect(notifications(page).getByText("Review recorded.")).toBeVisible();
  expect(posted).toHaveLength(1);
  expect(posted[0]).toMatchObject({
    workspaceId: "northwind", memberId: "priya-shah", expectedRevision: 2, outcome: "confirmed_unchanged",
    note: "Releases still need a second approver; the rule matches what we do.",
  });
  expect(posted[0]!.definition).toBeUndefined();
  await expect(reviews.getByText("Overdue · due 20 Nov 2026")).toHaveCount(0);
  await expect(reviews.locator('time[datetime="2027-12-05"]')).toBeVisible();
  const detail = page.getByRole("region", { name: control.title, exact: true });
  // The control's own "Next review" field moves with the Reviews section.
  await expect(detail.locator('time[datetime="2027-12-05"]')).toHaveCount(2);
  await expect(reviews.getByRole("list", { name: "Recorded reviews" }).getByRole("listitem")).toHaveCount(2);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a needs-work review names the owner and severity of the fix", async ({ page }) => {
  await mockControl(page, () => ({ access: operator, schedule: overdue, reviews: [], nextBefore: null }));
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
    posted.push(body);
    const review: ControlReview = {
      id: "9", revision: 2, outcome: body.outcome, note: body.note, resultRevision: null, remediationTaskId: "31",
      reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
    };
    return route.fulfill({ status: 201, json: { access: operator, review, schedule: overdue } });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await expect(reviews.getByRole("heading", { name: "No reviews recorded yet" })).toBeVisible();
  await reviews.getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByRole("radio", { name: /Needs work/ }).check();
  await drawer.getByLabel("Note").fill("Two releases last month went out with a single approval.");
  await expect(drawer.getByRole("status").filter({ hasText: "Choose how urgent the fix is." })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Record review" })).toHaveAttribute("aria-disabled", "true");
  expect(posted).toHaveLength(0);
  await drawer.getByRole("radio", { name: "High" }).check();
  await drawer.getByRole("button", { name: "Record review" }).click();

  await expect(notifications(page).getByText("Review recorded. Remediation item opened.")).toBeVisible();
  expect(posted[0]).toMatchObject({
    outcome: "needs_work", expectedRevision: 2,
    remediation: { ownerMemberId: "priya-shah", severity: "high" },
  });
});

const needsWork: ControlReview = {
  id: "9",
  revision: 2,
  outcome: "needs_work",
  note: "Two releases last month went out with a single approval.",
  resultRevision: null,
  remediationTaskId: "31",
  reviewedAt: "2026-12-01T10:00:00Z",
  reviewedBy: person("priya-shah", "Priya Shah"),
};

function remediationTask(overrides: Partial<RemediationTask> = {}): RemediationTask {
  return {
    id: "31", sourceKind: "control_review", sourceId: "9", checkId: null, title: control.title, targetName: null,
    provider: null, failedAt: "2026-12-01T10:00:00Z", owner: person("tomas-reyes", "Tomás Reyes"), unowned: false,
    severity: "high", defaultDueOn: "2026-12-31", dueOn: "2026-12-31", dueReason: null, overdue: false, status: "open",
    closedBy: null, proofCheckId: null, proofCheckedAt: null, fixDocument: null, fixedAt: null, fixedBy: null, selfVerified: false,
    fixerMayVerify: false, closureNote: null,
    vendor: null, verifiedAt: null, verifiedBy: null, history: [],
    ...overrides,
  };
}

function reviewsPage(reviews: ControlReview[], schedule: ControlReviewSchedule = overdue, nextBefore: string | null = null): ControlReviewPage {
  return { access: operator, schedule, reviews, nextBefore };
}

test("a needs-work review shows its remediation item, which closes by decision", async ({ page }) => {
  await mockControl(page, () => reviewsPage([needsWork, earlier]));
  let task = remediationTask();
  const closed: unknown[] = [];
  await page.route("**/api/remediations?*", (route) => {
    const query = new URL(route.request().url()).searchParams;
    expect(Object.fromEntries(query)).toEqual({ sourceKind: "control_review", sourceId: "9" });
    return route.fulfill({ json: { workspaceId: "northwind", memberId: "priya-shah", tasks: [task], nextBefore: null } });
  });
  await page.route("**/api/remediations/31/close", (route) => {
    closed.push(route.request().postDataJSON());
    task = remediationTask({
      status: "verified", closedBy: "decision", closureNote: "A second approver is now required on the release job.",
      verifiedAt: "2026-12-05T09:00:00Z", verifiedBy: person("priya-shah", "Priya Shah"),
    });
    return route.fulfill({ json: task });
  });

  await openControl(page);
  const item = page.getByRole("region", { name: "Reviews", exact: true }).getByRole("group", { name: "Remediation item" });
  await expect(item.getByText("Tomás Reyes")).toBeVisible();
  await expect(item.locator('time[datetime="2026-12-31"]')).toBeVisible();
  const itemMenu = item.getByRole("button", { name: "More actions for the remediation item" });
  await itemMenu.click();
  await expect(page.getByRole("menuitem", { name: "Change owner" })).toBeVisible();
  await page.getByRole("menuitem", { name: "Close item" }).click();
  const drawer = page.getByRole("dialog", { name: "Close item" });
  await drawer.getByLabel("Note").fill("A second approver is now required on the release job.");
  await drawer.getByRole("button", { name: "Close item" }).click();

  await expect(notifications(page).getByText("Remediation item closed.")).toBeVisible();
  expect(closed).toEqual([{
    workspaceId: "northwind", memberId: "priya-shah", note: "A second approver is now required on the release job.",
  }]);
  await expect(itemMenu).toHaveCount(0);
  await expect(item.getByText("A second approver is now required on the release job.")).toBeVisible();
});

test("My work opens a control review's remediation item on its control", async ({ page }) => {
  const remediation: WorkItem = {
    kind: "remediation_task", primaryAction: "open_check", id: "31", parentId: "12", revision: 2, checkId: null,
    evidenceRevisionDigest: null, title: control.title, detail: null, dueOn: "2026-12-31", waitingSince: null, count: 1,
  };
  const empty = { total: 0, items: [], nextCursor: null };
  const work: MyWork = {
    access: operator, asOf: "2026-12-05T09:00:00Z", dueSoonDays: 7,
    asked: ["control_review", "evidence_request", "remediation_task", "expired_exception", "vendor_review", "vendor_certificate", "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
    groups: { overdue: empty, dueSoon: empty, upcoming: { total: 1, items: [remediation], nextCursor: null }, waiting: empty, noDate: empty },
  };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: work }));

  await page.goto("/my-work");
  const upcoming = page.getByRole("region", { name: "Upcoming" });
  await expect(upcoming.getByRole("link", { name: "Open item", exact: true })).toHaveAttribute("href", "/controls?control=12&revision=2");
  await expect(upcoming.getByRole("link", { name: "Open check", exact: true })).toHaveCount(0);
});

test("a changed review saves the edited control through the control form", async ({ page }) => {
  let latest: Control = control;
  await mockControl(page, () => reviewsPage([]));
  await page.unroute("**/api/controls/12/revisions*");
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [latest], nextBefore: null } }));
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
    posted.push(body);
    latest = { ...control, ...body.definition!, revision: 3, reviewDueOn: "2027-12-05" };
    const review: ControlReview = {
      id: "10", revision: 2, outcome: "changed", note: body.note, resultRevision: 3, remediationTaskId: null,
      reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
    };
    const schedule: ControlReviewSchedule = { ...overdue, dueOn: "2027-12-05", state: null, revision: 3 };
    return route.fulfill({ status: 201, json: { access: operator, review, schedule } });
  });

  await page.goto("/controls?control=12&revision=2");
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await reviews.getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByRole("radio", { name: /Changed/ }).check();
  await drawer.getByLabel("Note").fill("Releases now need two approvers from different teams.");
  await drawer.getByRole("button", { name: "Continue" }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Title").fill("Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();

  await expect(notifications(page).getByText("Review recorded with the changed control.")).toBeVisible();
  expect(posted).toHaveLength(1);
  expect(posted[0]).toMatchObject({ outcome: "changed", expectedRevision: 2, definition: { title: "Approve production releases twice" } });
  await expect(page.getByRole("heading", { name: "Approve production releases twice" }).first()).toBeVisible();
});

test("a changed review recovers from a newer revision and refuses an unchanged definition", async ({ page }) => {
  const newer: Control = { ...control, title: "Approve production releases with two people", revision: 3 };
  let current: Control = control;
  await mockControl(page, () => reviewsPage([], { ...overdue, revision: current.revision }));
  await page.unroute("**/api/controls/12/revisions*");
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } }));
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
    posted.push(body);
    if (body.expectedRevision === 2) {
      current = newer;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    return route.fulfill({ status: 409, json: { error: "control_unchanged" } });
  });

  await page.goto("/controls?control=12&revision=2");
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await reviews.getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByRole("radio", { name: /Changed/ }).check();
  await drawer.getByLabel("Note").fill("Releases now need two approvers.");
  await drawer.getByRole("button", { name: "Continue" }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Title").fill("Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();

  // Another operator saved revision 3 first: the form loads it and the review continues on it.
  await form.getByRole("button", { name: "Load latest revision" }).click();
  await expect(form.getByLabel("Title")).toHaveValue(newer.title);
  await form.getByRole("button", { name: "Save revision" }).click();
  await expect(form.getByRole("alert").filter({ hasText: /same as the current revision/ })).toBeVisible();
  await expect(form).toBeVisible();
  expect(posted.map((body) => body.expectedRevision)).toEqual([2, 3]);
});

test("a review that cannot load says so and retries, and focus returns to the button that opened a drawer", async ({ page }) => {
  let fail = true;
  const older: ControlReview = { ...earlier, id: "3", note: "First review after the control was adopted." };
  await mockControl(page, () => reviewsPage([earlier], overdue, "7"));
  await page.unroute("**/api/controls/12/reviews");
  await page.route("**/api/controls/12/reviews*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    // The first read fails on the server (retried, then shown); an older page fails as a bad request.
    if (fail) return route.fulfill(before ? { status: 400, json: { error: "invalid_request" } } : { status: 500, json: { error: "access_unavailable" } });
    return route.fulfill({ json: before ? reviewsPage([older]) : reviewsPage([earlier], overdue, "7") });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await expect(reviews.getByRole("alert")).toBeVisible({ timeout: 20_000 });
  fail = false;
  await reviews.getByRole("button", { name: "Retry" }).click();
  await expect(reviews.getByRole("alert")).toHaveCount(0);
  await expect(reviews.getByRole("list", { name: "Recorded reviews" }).getByRole("listitem")).toHaveCount(1);

  fail = true;
  await reviews.getByRole("button", { name: "Load older reviews" }).click();
  await expect(reviews.getByRole("alert")).toBeVisible();
  fail = false;
  await reviews.getByRole("button", { name: "Retry" }).click();
  await expect(reviews.getByRole("list", { name: "Recorded reviews" }).getByRole("listitem")).toHaveCount(2);
  await expect(reviews.getByRole("alert")).toHaveCount(0);

  await expect(await openIntervalDialog(page, reviews)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(reviews.getByRole("button", { name: "More review actions" })).toBeFocused();
});

test("the interval dialog keeps the next review within the date range", { tag: "@matrix" }, async ({ page }) => {
  // The interval fitted the range when it was set; a month later it reaches past December 9999.
  await mockControl(page, () => reviewsPage([earlier], { ...overdue, intervalMonths: INTERVAL_MAX + 1 }));
  const sent: unknown[] = [];
  await page.route("**/api/controls/12/review-interval", (route) => {
    sent.push(route.request().postDataJSON());
    return route.fulfill({ status: 400, json: { error: "review_interval_too_long" } });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  const dialog = await openIntervalDialog(page, reviews);
  const months = dialog.getByRole("spinbutton", { name: /Review every/ });
  const save = dialog.getByRole("button", { name: "Save interval" });
  await expect(months).toHaveAttribute("aria-valuemax", String(INTERVAL_MAX));
  await expect(save).toHaveAttribute("aria-disabled", "true");
  await months.press("Enter");
  expect(sent).toHaveLength(0);

  // A longer interval typed in the field comes back to the longest the range allows.
  await months.fill(String(INTERVAL_MAX + 100));
  await months.press("Tab");
  await expect(months).toHaveAttribute("aria-valuenow", String(INTERVAL_MAX));

  // The server holds the same bound: a refusal shows in the dialog, which stays open.
  await save.click();
  // The error banner, not the dialog's live region that announced the field's limit. It sits above the
  // field, and says what to do with the interval rather than where to find it.
  const refusal = dialog.locator('[role="alert"]:not([aria-live])');
  await expect(refusal).toContainText("after 31 Dec 9999");
  await expect(refusal).not.toContainText("Shorten the interval first");
  expect((await refusal.boundingBox())!.y).toBeLessThan((await months.boundingBox())!.y);
  expect(sent).toEqual([{ workspaceId: "northwind", memberId: "priya-shah", intervalMonths: INTERVAL_MAX }]);
});

test("a malformed review is refused at the transport, not rendered", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (failure) => errors.push(failure.message));
  const malformed = { ...earlier, reviewedBy: {}, outcome: "skipped" } as unknown as ControlReview;
  await mockControl(page, () => reviewsPage([malformed]));

  await page.goto("/controls?control=12&revision=2");
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable." })).toBeVisible();
  expect(errors).toEqual([]);
});

test("a retried review keeps its request ID, and a changed review gets a new one", async ({ page }) => {
  await mockControl(page, () => reviewsPage([earlier]));
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posted.push(route.request().postDataJSON() as components["schemas"]["RecordControlReview"]);
    return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
  });

  await openControl(page);
  await page.getByRole("region", { name: "Reviews", exact: true }).getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByLabel("Note").fill("Releases still need a second approver.");
  await drawer.getByRole("button", { name: "Record review" }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: /already sent with other details/ })).toBeVisible();
  await drawer.getByRole("button", { name: "Record review" }).click();
  await expect.poll(() => posted.length).toBe(2);
  await drawer.getByLabel("Note").fill("Releases still need a second approver from another team.");
  await drawer.getByRole("button", { name: "Record review" }).click();
  await expect.poll(() => posted.length).toBe(3);
  expect(posted[1]!.requestId).toBe(posted[0]!.requestId);
  expect(posted[2]!.requestId).not.toBe(posted[0]!.requestId);
});

test("not applicable any more excludes the control with the note as its reason, and an interval moves the schedule", async ({ page }) => {
  let latest: Control = control;
  let schedule: ControlReviewSchedule = overdue;
  await mockControl(page, () => reviewsPage([earlier], schedule));
  await page.unroute("**/api/controls/12/revisions*");
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [latest], nextBefore: null } }));
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
    posted.push(body);
    latest = { ...control, applicability: "excluded", applicabilityRationale: body.note, revision: 3 };
    schedule = { ...overdue, revision: 3 };
    const review: ControlReview = {
      id: "11", revision: 2, outcome: "not_applicable", note: body.note, resultRevision: 3, remediationTaskId: null,
      reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
    };
    return route.fulfill({ status: 201, json: { access: operator, review, schedule } });
  });
  const intervals: unknown[] = [];
  await page.route("**/api/controls/12/review-interval", (route) => {
    intervals.push(route.request().postDataJSON());
    schedule = { ...schedule, intervalMonths: 6, dueOn: "2026-05-20", state: "overdue" };
    return route.fulfill({ json: { access: operator, schedule } });
  });

  await page.goto("/controls?control=12&revision=2");
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await reviews.getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByRole("radio", { name: /Not applicable any more/ }).check();
  await drawer.getByLabel("Reason").fill("Releases moved to the vendor's platform, which approves them.");
  await drawer.getByRole("button", { name: "Record review" }).click();
  await expect(notifications(page).getByText("Review recorded.")).toBeVisible();
  expect(posted[0]).toMatchObject({ outcome: "not_applicable", expectedRevision: 2 });
  expect(posted[0]!.definition).toBeUndefined();
  await expect(page.getByText("Releases moved to the vendor's platform, which approves them.").first()).toBeVisible();

  const interval = await openIntervalDialog(page, reviews);
  await interval.getByRole("spinbutton", { name: /Review every/ }).fill("6");
  await interval.getByRole("button", { name: "Save interval" }).click();
  await expect(notifications(page).getByText("Review interval saved.")).toBeVisible();
  expect(intervals).toEqual([{ workspaceId: "northwind", memberId: "priya-shah", intervalMonths: 6 }]);
  await expect(reviews.getByText("Every 6 months")).toBeVisible();
  await expect(reviews.getByRole("button", { name: "More review actions" })).toBeFocused();
});

test("the Reviews section reads as a heading row with its action, a facts strip, then the history", { tag: "@matrix" }, async ({ page }) => {
  const needsWork: ControlReview = {
    ...earlier, id: "9", outcome: "needs_work", note: "Two releases went out with a single approval.", remediationTaskId: "31",
    reviewedAt: "2026-12-01T10:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
  };
  await mockControl(page, () => reviewsPage([needsWork, earlier], overdue));
  await page.unroute("**/api/remediations?*");
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: {
    workspaceId: "northwind", memberId: "priya-shah", tasks: [remediationTask()], nextBefore: null,
  } }));

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  const heading = reviews.getByRole("heading", { name: "Reviews", exact: true });
  // The region's action and its menu sit in the heading's row; nothing else in the region is a button.
  const headingRow = heading.locator("xpath=..");
  await expect(headingRow.getByRole("button", { name: "Record review" })).toBeVisible();
  await expect(headingRow.getByRole("button", { name: "More review actions" })).toBeVisible();
  // The schedule is one metadata list of two facts, between the heading row and the history.
  const facts = reviews.locator("dl");
  await expect(facts).toHaveCount(1);
  await expect(facts.locator("dt")).toHaveCount(2);
  const history = reviews.getByRole("list", { name: "Recorded reviews" });
  const entries = history.getByRole("listitem");
  await expect(entries).toHaveCount(2);
  const headingBox = (await heading.boundingBox())!;
  const factsBox = (await facts.boundingBox())!;
  const historyBox = (await history.boundingBox())!;
  expect(factsBox.y).toBeGreaterThan(headingBox.y);
  expect(historyBox.y).toBeGreaterThanOrEqual(factsBox.y + factsBox.height);

  // Each entry: the outcome first, then one line with who, when and which revision, then the note.
  for (const [index, review] of [needsWork, earlier].entries()) {
    const entry = entries.nth(index);
    const who = entry.getByText(review.reviewedBy.displayName).first();
    const note = entry.getByText(review.note);
    const whoBox = (await who.boundingBox())!;
    const noteBox = (await note.boundingBox())!;
    const entryBox = (await entry.boundingBox())!;
    expect(whoBox.y).toBeGreaterThan(entryBox.y + 1);
    expect(noteBox.y).toBeGreaterThan(whoBox.y);
    await expect(entry.locator(`time[datetime^="${review.reviewedAt.slice(0, 10)}"]`)).toBeVisible();
  }
  // The remediation item is its own row under its review, with the actions in a row menu.
  const item = entries.first().getByRole("group", { name: "Remediation item" });
  const itemBox = (await item.boundingBox())!;
  const noteBox = (await entries.first().getByText(needsWork.note).boundingBox())!;
  expect(itemBox.y).toBeGreaterThanOrEqual(noteBox.y + noteBox.height);
  expect(itemBox.x).toBeGreaterThan(noteBox.x);
  await expect(item.getByRole("button")).toHaveCount(1);
  await expect(item.getByRole("button", { name: "More actions for the remediation item" })).toBeVisible();
});

test("the Reviews section holds its layout while it loads", async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = () => resolve(); });
  await mockControl(page, () => reviewsPage([earlier]));
  await page.unroute("**/api/controls/12/reviews");
  await page.route("**/api/controls/12/reviews", async (route) => {
    await held;
    return route.fulfill({ json: reviewsPage([earlier]) });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  // A skeleton of the facts strip and the history, announced once, and no text of its own.
  const pending = reviews.locator('[aria-busy="true"]');
  await expect(pending).toBeVisible();
  await expect(reviews.getByRole("status")).toHaveCount(1);
  await expect(reviews.locator("dl")).toHaveCount(0);
  release();
  await expect(pending).toHaveCount(0);
  await expect(reviews.getByRole("list", { name: "Recorded reviews" }).getByRole("listitem")).toHaveCount(1);
});

const unscheduled: Control = { ...control, reviewIntervalMonths: null, reviewDueOn: "2026-11-20" };
const unscheduledOverdue: ControlReviewSchedule = {
  intervalMonths: null, dueOn: "2026-11-20", state: "overdue", revision: 2, intervalMonthsMax: INTERVAL_MAX,
};

test("a review of a control without an interval asks when the next review is due, and an empty date clears it", async ({ page }) => {
  let schedule = unscheduledOverdue;
  await mockControl(page, () => reviewsPage([earlier], schedule), unscheduled);
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
    posted.push(body);
    schedule = { ...unscheduledOverdue, dueOn: body.nextReviewOn ?? null, state: null };
    const review: ControlReview = {
      id: String(20 + posted.length), revision: 2, outcome: body.outcome, note: body.note, resultRevision: null,
      remediationTaskId: null, reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
    };
    return route.fulfill({ status: 201, json: { access: operator, review, schedule } });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  const detail = page.getByRole("region", { name: control.title, exact: true });
  await expect(reviews.getByText("Overdue · due 20 Nov 2026")).toBeVisible();

  // The old date is overdue, so the field starts empty: recording the review as it is clears the date.
  await reviews.getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  const next = drawer.getByLabel("Next review");
  await expect(next).toHaveValue("");
  await drawer.getByLabel("Note").fill("Releases still need a second approver.");
  await drawer.getByRole("button", { name: "Record review" }).click();
  await expect(notifications(page).getByText("Review recorded.")).toBeVisible();
  expect(posted[0]).toMatchObject({ outcome: "confirmed_unchanged", nextReviewOn: null });
  await expect(reviews.getByText("Overdue · due 20 Nov 2026")).toHaveCount(0);
  // The schedule and the control's own Next review field read the same: no date.
  await expect(reviews.getByText("No review date")).toBeVisible();
  await expect(detail.getByText("No review date")).toHaveCount(2);

  // A date sets the next review.
  await reviews.getByRole("button", { name: "Record review" }).click();
  await drawer.getByLabel("Next review").fill("2027-03-01");
  await drawer.getByLabel("Note").fill("Walked through the release log again.");
  await drawer.getByRole("button", { name: "Record review" }).click();
  await expect.poll(() => posted.length).toBe(2);
  expect(posted[1]).toMatchObject({ nextReviewOn: "2027-03-01" });
  await expect(reviews.locator('time[datetime="2027-03-01"]')).toBeVisible();

  // A next review that is still ahead is offered again, so recording a review does not drop it.
  await reviews.getByRole("button", { name: "Record review" }).click();
  await expect(drawer.getByLabel("Next review")).toHaveValue("1 Mar 2027");
});

test("a review of a control with an interval does not ask for a next review date", async ({ page }) => {
  await mockControl(page, () => reviewsPage([earlier], overdue));
  const posted: components["schemas"]["RecordControlReview"][] = [];
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posted.push(route.request().postDataJSON() as components["schemas"]["RecordControlReview"]);
    return route.fulfill({ status: 409, json: { error: "review_interval_set" } });
  });

  await openControl(page);
  await page.getByRole("region", { name: "Reviews", exact: true }).getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await expect(drawer.getByLabel("Next review")).toHaveCount(0);
  await drawer.getByLabel("Note").fill("Releases still need a second approver.");
  await drawer.getByRole("button", { name: "Record review" }).click();
  // An interval set after the drawer opened is answered in the drawer, which stays open.
  await expect(drawer.getByRole("alert").filter({ hasText: /has a review interval now/ })).toBeVisible();
  expect(posted).toHaveLength(1);
  expect(posted[0]).not.toHaveProperty("nextReviewOn");
});

for (const [when, state, dueOn, offered] of [
  ["is due today", "due", "2026-12-05", ""],
  ["falls due within the due-soon window but still ahead", "due_soon", "2026-12-09", "9 Dec 2026"],
] as const) {
  // A date that has come is not "still ahead": offered again, recording the review would leave it due the same day.
  test(`a control without an interval that ${when} records ${offered ? "the date it keeps" : "no next review"} unless the reviewer says otherwise`, async ({ page }) => {
    const schedule: ControlReviewSchedule = { ...unscheduledOverdue, dueOn, state };
    await mockControl(page, () => reviewsPage([earlier], schedule), { ...unscheduled, reviewDueOn: dueOn });
    const posted: components["schemas"]["RecordControlReview"][] = [];
    await page.route("**/api/controls/12/reviews", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
      posted.push(body);
      const review: ControlReview = {
        id: "21", revision: 2, outcome: body.outcome, note: body.note, resultRevision: null, remediationTaskId: null,
        reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
      };
      return route.fulfill({ status: 201, json: { access: operator, review, schedule } });
    });

    await openControl(page);
    const reviews = page.getByRole("region", { name: "Reviews", exact: true });
    await reviews.getByRole("button", { name: "Record review" }).click();
    const drawer = page.getByRole("dialog", { name: "Record review" });
    await expect(drawer.getByLabel("Next review")).toHaveValue(offered);
    await drawer.getByLabel("Note").fill("Releases still need a second approver.");
    await drawer.getByRole("button", { name: "Record review" }).click();
    await expect.poll(() => posted.length).toBe(1);
    expect(posted[0]).toMatchObject({ nextReviewOn: offered ? dueOn : null });
  });
}

for (const [rejected, typed] of [["a date the calendar does not have", "2027-02-30"], ["text that is not a date", "Mar 2027"]] as const) {
  test(`${rejected} in the next review keeps the review from being recorded`, async ({ page }) => {
    let schedule: ControlReviewSchedule = { ...unscheduledOverdue, dueOn: "2027-06-01", state: null };
    await mockControl(page, () => reviewsPage([earlier], schedule), { ...unscheduled, reviewDueOn: "2027-06-01" });
    const posted: components["schemas"]["RecordControlReview"][] = [];
    await page.route("**/api/controls/12/reviews", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      const body = route.request().postDataJSON() as components["schemas"]["RecordControlReview"];
      posted.push(body);
      schedule = { ...unscheduledOverdue, dueOn: body.nextReviewOn ?? null, state: null };
      const review: ControlReview = {
        id: "21", revision: 2, outcome: body.outcome, note: body.note, resultRevision: null, remediationTaskId: null,
        reviewedAt: "2026-12-05T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
      };
      return route.fulfill({ status: 201, json: { access: operator, review, schedule } });
    });

    await openControl(page);
    const reviews = page.getByRole("region", { name: "Reviews", exact: true });
    await reviews.getByRole("button", { name: "Record review" }).click();
    const drawer = page.getByRole("dialog", { name: "Record review" });
    const next = drawer.getByLabel("Next review");
    const submit = drawer.getByRole("button", { name: "Record review" });
    await expect(next).toHaveValue("1 Jun 2027");
    await drawer.getByLabel("Note").fill("Releases still need a second approver.");

    // The field keeps what was typed and the date behind it is the old one: neither may be recorded as the answer.
    await next.fill(typed);
    await next.press("Enter");
    await expect(next).toHaveAttribute("aria-invalid", "true");
    await expect(submit).toBeDisabled();
    expect(posted).toEqual([]);

    // Clearing the text leaves no date, and that is a date the review can record.
    await next.fill("");
    await expect(next).not.toHaveAttribute("aria-invalid", "true");
    await expect(submit).toBeEnabled();
    await next.fill("2027-03-01");
    await submit.click();
    await expect.poll(() => posted.length).toBe(1);
    expect(posted[0]).toMatchObject({ nextReviewOn: "2027-03-01" });
  });
}

/** What the revision history answers once a changed review asks for the latest revision, and where the page ends up. */
const unloadable: { name: string; reply: Parameters<Route["fulfill"]>[0]; ends: (page: Page) => Locator }[] = [
  { name: "401", reply: { status: 401, json: { error: "sign_in_required" } },
    ends: (page) => page.getByRole("heading", { name: "Sign in to view controls" }) },
  { name: "403", reply: { status: 403, json: { error: "role_not_allowed" } },
    ends: (page) => page.getByRole("alert").filter({ hasText: "View unavailable" }) },
  { name: "404", reply: { status: 404, json: { error: "not_found" } },
    ends: (page) => page.getByRole("alert").filter({ hasText: "Control unavailable." }) },
  { name: "a history that is not valid", reply: { json: { access: operator, revisions: [{ id: "12" }], nextBefore: null } },
    ends: (page) => page.getByRole("alert").filter({ hasText: "Control unavailable." }) },
];

for (const { name, reply, ends } of unloadable) {
  test(`a changed review whose latest revision cannot be loaded (${name}) ends in the access path, not the form`, async ({ page }) => {
    const newer: Control = { ...control, title: "Approve production releases with two people", revision: 3 };
    let reloads = false;
    await mockControl(page, () => reviewsPage([], overdue));
    await page.unroute("**/api/controls/12/revisions*");
    await page.route("**/api/controls/12/revisions*", (route) => {
      if (!reloads) return route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } });
      return route.fulfill(reply);
    });
    await page.route("**/api/controls/12/reviews", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      reloads = true;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    });

    await page.goto("/controls?control=12&revision=2");
    const reviews = page.getByRole("region", { name: "Reviews", exact: true });
    await reviews.getByRole("button", { name: "Record review" }).click();
    const drawer = page.getByRole("dialog", { name: "Record review" });
    await drawer.getByRole("radio", { name: /Changed/ }).check();
    await drawer.getByLabel("Note").fill("Releases now need two approvers.");
    await drawer.getByRole("button", { name: "Continue" }).click();
    const form = page.getByRole("dialog", { name: "Edit control definition" });
    await form.getByLabel("Title").fill(newer.title);
    await form.getByRole("button", { name: "Save revision" }).click();
    await form.getByRole("button", { name: "Load latest revision" }).click();

    // The session, the access or the control is gone: the page says so, and the form does not claim a retry will help.
    await expect(ends(page)).toBeVisible();
    await expect(page.getByText("Could not load the latest revision")).toHaveCount(0);
    await expect(form).toHaveCount(0);
  });
}

test("a review's remediation item holds its place while it loads, and says when it cannot refresh", { tag: "@matrix" }, async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = () => resolve(); });
  let task = remediationTask();
  let fail = false;
  await mockControl(page, () => reviewsPage([needsWork, earlier]));
  await page.unroute("**/api/remediations?*");
  await page.route("**/api/remediations?*", async (route) => {
    await held;
    if (fail) return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
    return route.fulfill({ json: { workspaceId: "northwind", memberId: "priya-shah", tasks: [task], nextBefore: null } });
  });
  await page.route("**/api/remediations/31/close", (route) => {
    task = remediationTask({
      status: "verified", closedBy: "decision", closureNote: "A second approver is now required on the release job.",
      verifiedAt: "2026-12-05T09:00:00Z", verifiedBy: person("priya-shah", "Priya Shah"),
    });
    fail = true;
    return route.fulfill({ json: task });
  });

  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  const entries = reviews.getByRole("list", { name: "Recorded reviews" }).getByRole("listitem");
  // While the item loads, its row is a skeleton in the row's place: the review under it does not move.
  const loading = entries.first().locator('[aria-busy="true"]');
  await expect(loading).toBeVisible();
  const before = (await entries.nth(1).boundingBox())!.y;
  const placeholder = (await loading.boundingBox())!.height;
  release();
  const item = entries.first().getByRole("group", { name: "Remediation item" });
  await expect(item.getByText("Tomás Reyes")).toBeVisible();
  await expect(loading).toHaveCount(0);
  // The row is one line from 768 px up, so the review under it must not move. On a phone its dates wrap by the
  // font's own metrics, which a placeholder cannot match to the pixel.
  const row = (await item.boundingBox())!.height;
  if (page.viewportSize()!.width >= 768) {
    expect(Math.abs((await entries.nth(1).boundingBox())!.y - before), `skeleton ${placeholder}px, row ${row}px`).toBeLessThanOrEqual(1);
  }

  // Closing the item reloads it. When that reload fails, the row stays as it was and a banner offers Retry.
  await item.getByRole("button", { name: "More actions for the remediation item" }).click();
  await page.getByRole("menuitem", { name: "Close item" }).click();
  const drawer = page.getByRole("dialog", { name: "Close item" });
  await drawer.getByLabel("Note").fill("A second approver is now required on the release job.");
  await drawer.getByRole("button", { name: "Close item" }).click();
  await expect(notifications(page).getByText("Remediation item closed.")).toBeVisible();
  const refresh = reviews.getByRole("alert").filter({ hasText: "Could not refresh the remediation item." });
  await expect(refresh).toBeVisible({ timeout: 20_000 });
  await expect(item.getByText("Tomás Reyes")).toBeVisible();
  fail = false;
  await reviews.getByRole("button", { name: "Retry" }).click();
  await expect(refresh).toHaveCount(0);
  await expect(item.getByText("A second approver is now required on the release job.")).toBeVisible();
});

test("a control with no reviews recorded shows a compact empty state under the Reviews heading", async ({ page }) => {
  await mockControl(page, () => reviewsPage([]));
  await openControl(page);
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  // One level below the region's own heading (DESIGN.md 4.2), and the next step is the sentence under it.
  const empty = reviews.getByRole("heading", { name: "No reviews recorded yet", level: 4 });
  await expect(empty).toBeVisible();
  await expect(reviews.getByRole("list", { name: "Recorded reviews" })).toHaveCount(0);
  await expect(reviews.getByText("Record one when the owner has checked the control.")).toBeVisible();
});

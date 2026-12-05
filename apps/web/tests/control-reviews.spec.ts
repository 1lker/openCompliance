import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { ControlReview, ControlReviewPage, ControlReviewSchedule } from "../src/control-reviews/transport";
import type { Control } from "../src/controls/transport";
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
const overdue: ControlReviewSchedule = { intervalMonths: 12, dueOn: "2026-11-20", state: "overdue", revision: 2 };

async function mockControl(page: Page, reviews: () => ControlReviewPage) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: ["priya-shah", "tomas-reyes"], nextAfter: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/reviews", (route) =>
    route.request().method() === "GET" ? route.fulfill({ json: reviews() }) : route.fallback());
}

async function openControl(page: Page) {
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: control.title }).first().click();
  await expect(page.getByRole("region", { name: control.title, exact: true })).toBeVisible();
}

test("records a review that confirms the control and clears the overdue state", async ({ page }) => {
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
    const schedule: ControlReviewSchedule = { intervalMonths: 12, dueOn: "2027-12-05", state: null, revision: 2 };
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
  await expect(reviews.getByText("No reviews recorded yet.", { exact: false })).toBeVisible();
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

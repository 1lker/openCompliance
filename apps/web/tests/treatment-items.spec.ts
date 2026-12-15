import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Risk, RiskTreatmentItem } from "../src/risk-register/transport";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

const risksPath = /\/api\/program\/risks(?:\?|$)/;
const itemsPath = /\/api\/program\/risks\/22\/treatment-items(?:\?|$)/;
const operator = { workspaceId: "treatment-items-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-03T11:12:13.123456Z";
const priya = person(operator.memberId, "Priya Shah");
const risk: Risk = {
  id: "22", title: "Payments can stall", riskStatement: "A stalled processing job delays settlements.",
  ownerMemberId: operator.memberId, ownerActive: true, scopeEntries: [], likelihood: "medium", impact: "high",
  treatment: { strategy: "mitigate", rationale: "Require explicit approvals." },
  createdAt: timestamp, createdByMemberId: operator.memberId, revision: 2, revisedAt: timestamp, revisedByMemberId: operator.memberId,
  exceptions: [], acceptance: null, ownerAcceptance: null,
};

function item(id: string, title: string, dueOn: string, ended = false): RiskTreatmentItem {
  return {
    id, riskId: risk.id, title, description: null, ownerMemberId: operator.memberId, owner: priya, ownerActive: true,
    dueOn, status: "open", overdue: false, controlId: null, controlTitle: null, revision: 1,
    createdAt: timestamp, createdByMemberId: operator.memberId, createdBy: priya,
    updatedAt: timestamp, updatedByMemberId: operator.memberId, updatedBy: priya, completedAt: null,
    cancelledAt: ended ? "2026-12-04T15:30:00Z" : null,
    cancelledByMemberId: ended ? operator.memberId : null,
    cancelledBy: ended ? priya : null,
  };
}

async function sessions(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/program/risks/22/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
}

async function openTreatmentItems(page: Page) {
  await page.goto("/risk-register?risk=22");
  const section = page.getByRole("region", { name: "Treatment plan items", exact: true });
  await expect(section).toBeVisible();
  return section;
}

/** Whether `second` comes after `first` in the page. */
async function follows(first: Locator, second: Locator) {
  const target = await second.elementHandle();
  return first.evaluate((node, other) => Boolean(other && node.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING), target);
}

/** Answers the list as the server does: by due date, then ID, a page after the item the cursor names. */
function listByDueDate(listed: RiskTreatmentItem[], pageSize: number, reads: Array<string | null> = []) {
  const key = ({ dueOn, id }: RiskTreatmentItem) => `${dueOn}:${id}`;
  return (after: string | null) => {
    reads.push(after);
    const ordered = [...listed].sort((left, right) => key(left).localeCompare(key(right), "en", { numeric: true }));
    const rest = after === null ? ordered : ordered.slice(ordered.findIndex((entry) => key(entry) === after) + 1);
    const items = rest.slice(0, pageSize);
    return { access: operator, items, nextAfter: rest.length > pageSize ? key(items[pageSize - 1]!) : null };
  };
}

test("treatment plan items page by number, count the risk's active items, and page under the last row", async ({ page }) => {
  await sessions(page);
  const first = item("11", "Enable branch protection", "2026-12-20");
  const second = item("12", "Rotate signing keys", "2027-01-05");
  const droppedA = item("13", "Retire the old VPN", "2027-01-10", true);
  const droppedB = item("14", "Replace the pager rota", "2027-01-20", true);
  const droppedC = item("15", "Move to managed secrets", "2027-01-25", true);
  const droppedD = item("17", "Drop the legacy exporter", "2027-02-01", true);
  const last = item("16", "Test restores quarterly", "2027-02-10");
  const list = listByDueDate([first, second, droppedA, droppedB, droppedC, droppedD, last], 3);
  await page.route(risksPath, (route) => route.fulfill({
    json: { access: operator, risks: [{ ...risk, treatmentItemCounts: { total: 3, open: 3, inProgress: 0, completed: 0, overdue: 0 } }], nextBefore: null },
  }));
  await page.route(itemsPath, (route) => route.fulfill({ json: list(new URL(route.request().url()).searchParams.get("after")) }));

  const section = await openTreatmentItems(page);
  const count = section.locator(".oc-region-title-group").first();
  const earlier = section.getByRole("list", { name: "Cancelled treatment items" });
  const pager = section.getByRole("navigation", { name: "Treatment item pages" });
  const next = section.getByRole("button", { name: "Go to next page" });
  const previous = section.getByRole("button", { name: "Go to previous page" });
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  await expect(section.getByText(second.title, { exact: true })).toBeVisible();
  await expect(earlier).toContainText(droppedA.title);
  await expect(count).toHaveText(/\D3$/);
  await expect(previous).toBeDisabled();
  expect(await follows(earlier, pager)).toBe(true);

  // A page that holds only cancelled items keeps the risk's count and makes no claim that nothing is planned.
  await next.click();
  await expect(earlier).toContainText(droppedB.title);
  await expect(earlier).toContainText(droppedC.title);
  await expect(earlier).toContainText(droppedD.title);
  await expect(section.getByText(first.title, { exact: true })).toHaveCount(0);
  await expect(count).toHaveText(/\D3$/);
  await expect(section.getByRole("heading", { name: "No treatment plan items yet" })).toHaveCount(0);
  await expect(section.getByRole("heading", { name: "No active treatment plan items on this page" })).toBeVisible();
  expect(await follows(earlier, pager)).toBe(true);

  await next.click();
  await expect(section.getByText(last.title, { exact: true })).toBeVisible();
  await expect(earlier).toHaveCount(0);
  await expect(section.getByRole("heading", { name: "No active treatment plan items on this page" })).toHaveCount(0);
  await expect(next).toBeDisabled();

  await previous.click();
  await previous.click();
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  await expect(section.getByText(last.title, { exact: true })).toHaveCount(0);
});

test("a treatment plan items page that fails offers Retry where the pager is, with the page read last above it", async ({ page }) => {
  await sessions(page);
  const first = item("11", "Enable branch protection", "2026-12-20");
  const second = item("12", "Rotate signing keys", "2027-01-05");
  const third = item("13", "Test restores quarterly", "2027-02-10");
  const reads: Array<string | null> = [];
  const list = listByDueDate([first, second, third], 2, reads);
  let laterFailures = 1;
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(itemsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after !== null && laterFailures-- > 0) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: list(after) });
  });

  const section = await openTreatmentItems(page);
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  await section.getByRole("button", { name: "Go to next page" }).click();
  const retry = section.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  await retry.click();
  await expect(section.getByText(third.title, { exact: true })).toBeVisible();
  await expect(section.getByText(first.title, { exact: true })).toHaveCount(0);
  await expect(retry).toHaveCount(0);

  await section.getByRole("button", { name: "Go to previous page" }).click();
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  expect(reads.filter((cursor) => cursor !== null)).toEqual(["2027-01-05:12"]);
});

test("an item added to a list of several pages shows once, on the page that holds it", async ({ page }) => {
  await sessions(page);
  const first = item("11", "Enable branch protection", "2026-12-20");
  const second = item("12", "Rotate signing keys", "2027-01-05");
  const third = item("13", "Test restores quarterly", "2027-02-10");
  const listed = [first, second, third];
  const list = listByDueDate(listed, 2);
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route(itemsPath, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as { title: string; dueOn: string };
      const created = item(String(20 + listed.length), body.title, body.dueOn);
      listed.push(created);
      return route.fulfill({ status: 201, json: { access: operator, item: created } });
    }
    return route.fulfill({ json: list(new URL(route.request().url()).searchParams.get("after")) });
  });

  const section = await openTreatmentItems(page);
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(section.getByText(third.title, { exact: true })).toBeVisible();

  // Its due date puts the new item first, so the pages move: the list shows the page that holds it.
  await section.getByRole("button", { name: "Add treatment item", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add treatment item" });
  await drawer.getByLabel("Title").fill("Review vendor access");
  await drawer.getByLabel("Due date (UTC)").fill("2026-12-01");
  await drawer.getByRole("button", { name: "Add treatment item", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(section.getByText("Review vendor access", { exact: true })).toHaveCount(1);
  await expect(section.getByText(first.title, { exact: true })).toBeVisible();
  await expect(section.getByText(second.title, { exact: true })).toHaveCount(0);
  await expect(section.getByText(third.title, { exact: true })).toHaveCount(0);

  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(section.getByText(second.title, { exact: true })).toBeVisible();
  await expect(section.getByText(third.title, { exact: true })).toBeVisible();
  await expect(section.getByText("Review vendor access", { exact: true })).toHaveCount(0);
});

import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control, ControlHealthState } from "../src/controls/transport";
import { controlHealth } from "./support/controlHealth";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

const controlsPath = /\/api\/controls(?:\?|$)/;
const pageSize = 30;

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};
const priya = person("priya", "Priya Shah");
const omar = person("omar", "Omar Haddad");

function control(id: string, title: string, state: ControlHealthState, overrides: Partial<Control> = {}): Control {
  return {
    id,
    title,
    objective: "Verify the control works as designed.",
    scope: "Production services",
    ownerMemberId: omar.id,
    ownerActive: true,
    owner: omar,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-03-01",
    reviewDueOn: "2027-03-01",
    reviewState: "upcoming",
    freshness: { state: "current", date: "2026-12-01" },
    health: controlHealth(state),
    retirement: null,
    createdByMemberId: priya.id,
    createdAt: "2026-06-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: priya.id,
    revisedAt: "2026-06-01T09:00:00Z",
    ...overrides,
  };
}

const failed = control("101", "Approve production releases", "check_failed");
const needsAttention = Array.from({ length: 8 }, (_, index) => control(
  String(110 + index),
  `Encrypt backup set ${index + 1}`,
  index % 2 === 0 ? "stale" : "required_items_missing",
));
const reviewOverdue = control("120", "Quarterly access review", "current", {
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
});
const noEvidence = [
  control("130", "Asset inventory", "never_provided", { freshness: { state: "never_provided", date: null } }),
  control("131", "Data retention schedule", "never_provided", { freshness: { state: "never_provided", date: null } }),
];
const current = [
  control("140", "Backups and restore tests", "current"),
  control("141", "Centralised authentication", "current"),
  control("142", "Secrets rotation", "current"),
];
const excluded = control("150", "Physical server room access", "excluded", { applicability: "excluded" });

/** The register in the server's order, the groups mixed as a review-date order leaves them. */
const register = [current[0]!, needsAttention[0]!, failed, noEvidence[0]!, reviewOverdue, ...needsAttention.slice(1), current[1]!,
  excluded, noEvidence[1]!, current[2]!];

async function mockWorkspace(page: Page, controls: () => Control[], requests: URLSearchParams[] = []) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    const review = params.get("review");
    const q = params.get("q")?.toLowerCase();
    const matching = controls().filter((entry) => (!review || entry.reviewState === review)
      && (!q || entry.title.toLowerCase().includes(q)));
    const pageNumber = Number(params.get("page") ?? "1");
    const rows = matching.slice((pageNumber - 1) * pageSize, pageNumber * pageSize);
    return route.fulfill({
      json: {
        access: operator,
        controls: rows,
        nextBefore: null,
        hasMore: pageNumber * pageSize < matching.length,
        totalCount: matching.length,
        owners: [omar, priya],
        frameworks: [],
      },
    });
  });
}

function group(page: Page, label: string): Locator {
  return page.getByRole("button", { name: new RegExp(`^${label} \\d+$`) });
}

function groupTable(page: Page, label: string): Locator {
  return page.getByRole("table", { name: label, exact: true });
}

test("the register groups controls by health, the groups that need work first and open, the rest folded", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page, () => register);
  await page.goto("/controls");

  const labels = ["Check failed", "Needs attention", "Review overdue", "No evidence", "Current", "Excluded and retired"];
  const toggles = page.getByRole("main").getByRole("button", { name: new RegExp(`^(${labels.join("|")}) \\d+$`) });
  await expect(toggles).toHaveText([
    /^Check failed\s*1$/,
    /^Needs attention\s*8$/,
    /^Review overdue\s*1$/,
    /^No evidence\s*2$/,
    /^Current\s*3$/,
    /^Excluded and retired\s*1$/,
  ]);
  for (const label of labels.slice(0, 4)) await expect(group(page, label)).toHaveAttribute("aria-expanded", "true");
  for (const label of labels.slice(4)) await expect(group(page, label)).toHaveAttribute("aria-expanded", "false");

  // Every row keeps its own state; the folded groups' rows are out of sight until their group opens.
  await expect(groupTable(page, "Check failed").getByRole("link", { name: failed.title })).toBeVisible();
  await expect(groupTable(page, "Review overdue").getByRole("link", { name: reviewOverdue.title })).toBeVisible();
  await expect(page.getByRole("link", { name: current[0]!.title })).toBeHidden();
  await group(page, "Current").click();
  await expect(group(page, "Current")).toHaveAttribute("aria-expanded", "true");
  await expect(groupTable(page, "Current").getByRole("link", { name: current[0]!.title })).toBeVisible();

  // A long group shows its first rows; Show all adds the rest and moves focus to the first added row.
  const attention = groupTable(page, "Needs attention");
  await expect(attention.getByRole("link")).toHaveCount(6);
  await page.getByRole("button", { name: "Show all 8", exact: true }).click();
  await expect(attention.getByRole("link")).toHaveCount(8);
  await expect(attention.getByRole("link", { name: needsAttention[6]!.title })).toBeFocused();
  await expect(page.getByRole("button", { name: "Show all 8", exact: true })).toHaveCount(0);
});

test("a control whose health is not sent is never counted as current, whatever its evidence freshness says", async ({ page }) => {
  const unread = control("160", "Control from an older release", "current", { health: null });
  await mockWorkspace(page, () => [unread, ...current]);
  await page.goto("/controls");

  await expect(group(page, "No evidence")).toHaveText(/^No evidence\s*1$/);
  await expect(groupTable(page, "No evidence").getByRole("link", { name: unread.title })).toBeVisible();
  await expect(group(page, "Current")).toHaveText(/^Current\s*3$/);
  await group(page, "Current").click();
  await expect(groupTable(page, "Current").getByRole("link", { name: unread.title })).toHaveCount(0);
});

test("the groups hold every page of the register, with one count and no pages", async ({ page }) => {
  const settled = Array.from({ length: 33 }, (_, index) => control(String(200 + index), `Settled control ${index + 1}`, "current"));
  const lateFailure = control("300", "Late failing control", "check_failed");
  const lateMissing = control("301", "Late control with no evidence", "never_provided");
  const longRegister = [...settled.slice(0, 30), lateFailure, ...settled.slice(30), lateMissing];
  const requests: URLSearchParams[] = [];
  await mockWorkspace(page, () => longRegister, requests);
  await page.goto("/controls");

  await expect(groupTable(page, "Check failed").getByRole("link", { name: lateFailure.title })).toBeVisible();
  await expect(groupTable(page, "No evidence").getByRole("link", { name: lateMissing.title })).toBeVisible();
  await expect(group(page, "Current")).toHaveText(/^Current\s*33$/);
  await expect(page.getByText("35 controls", { exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Controls pages" })).toHaveCount(0);
  expect(requests.map((params) => params.get("page"))).toContain("2");
});

test("one select-all selects the rows the open groups show, and a selection across groups goes to one bulk action", async ({ page }) => {
  await mockWorkspace(page, () => register);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(operator, [[priya.id, priya.displayName], [omar.id, omar.displayName]]),
  }));
  const writes: { controlIds: string[]; ownerMemberId: string }[] = [];
  await page.route("**/api/controls/reassign-owner", (route) => {
    const body = route.request().postDataJSON() as { controlIds: string[]; ownerMemberId: string };
    writes.push(body);
    return route.fulfill({
      status: 201,
      json: { access: operator, updated: body.controlIds.map((id) => ({ id, revision: 2 })), skipped: [] },
    });
  });
  await page.goto("/controls");
  await expect(group(page, "Check failed")).toBeVisible();

  const selectAll = page.getByRole("checkbox", { name: "Select all rows" });
  await expect(selectAll).toHaveCount(1);
  await selectAll.check();
  const toolbar = page.getByRole("toolbar", { name: "Selected controls" });
  // Check failed 1, the first 6 of Needs attention, Review overdue 1 and No evidence 2.
  await expect(toolbar.getByText("10 selected", { exact: true })).toBeVisible();
  await group(page, "Current").click();
  await expect(groupTable(page, "Current").getByRole("checkbox", { name: current[0]!.title })).not.toBeChecked();
  await expect(selectAll).toBeChecked({ indeterminate: true });
  await toolbar.getByRole("button", { name: "Unselect all", exact: true }).click();
  await expect(toolbar).toHaveCount(0);

  await groupTable(page, "Check failed").getByRole("checkbox", { name: failed.title }).check();
  await groupTable(page, "Current").getByRole("checkbox", { name: current[1]!.title }).check();
  await expect(toolbar.getByText("2 selected", { exact: true })).toBeVisible();
  await toolbar.getByRole("button", { name: "Reassign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByRole("button", { name: "Reassign 2 controls", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toEqual([expect.objectContaining({ controlIds: [failed.id, current[1]!.id], ownerMemberId: priya.id })]);
});

test("the peek steps through the open groups, and a peek link opens the group that holds its control", async ({ page }) => {
  await mockWorkspace(page, () => register);
  await page.goto("/controls");

  await groupTable(page, "Check failed").getByRole("link", { name: failed.title }).click();
  await page.getByRole("dialog", { name: failed.title }).getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByRole("dialog", { name: needsAttention[0]!.title })).toBeVisible();

  await page.goto(`/controls?peek=control%3A${current[2]!.id}`);
  await expect(page.getByRole("dialog", { name: current[2]!.title })).toBeVisible();
  await expect(group(page, "Current")).toHaveAttribute("aria-expanded", "true");
  await expect(groupTable(page, "Current").getByRole("link", { name: current[2]!.title })).toBeVisible();
});

test("a review filter keeps one paged list, and a search opens every group", async ({ page }) => {
  await mockWorkspace(page, () => register);

  await page.goto("/controls?review=overdue");
  await expect(page.getByRole("table", { name: "Control definitions" }).getByRole("link", { name: reviewOverdue.title })).toBeVisible();
  await expect(group(page, "Review overdue")).toHaveCount(0);

  await page.goto("/controls?q=a");
  await expect(group(page, "Current")).toHaveAttribute("aria-expanded", "true");
  await expect(group(page, "Excluded and retired")).toHaveAttribute("aria-expanded", "true");
  await expect(groupTable(page, "Excluded and retired").getByRole("link", { name: excluded.title })).toBeVisible();
});

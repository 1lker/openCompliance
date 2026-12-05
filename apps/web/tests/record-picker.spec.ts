import { expect, test, type Locator, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { REQUEST_TIMEOUT_MS } from "../src/requestTimeout";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { MOCK_PAGE_SIZE, routeChecks } from "./support/checkRoutes";
import { fillEngagement, openEngagementDrawer, operator, prepareCheckPicker } from "./support/engagementPicker";
import { person } from "./support/people";

// The engagement's record picker (DESIGN.md pattern 9): search, a result filter, a checkbox per row, a
// select-all for the rows shown, a tray of chosen items and the count against the documented limit.

const SEEDED_CHECKS = 1_000;
const LIMIT = 50;
const digest = `sha256:${"e".repeat(64)}`;
const results = ["passed", "failed", "insufficient_evidence", "passed"] as const;
const number = (n: number) => String(n).padStart(4, "0");

const seeded = Array.from({ length: SEEDED_CHECKS }, (_, index) => {
  const n = index + 1;
  return {
    id: `github-approval-${number(n)}-${"f".repeat(48)}`,
    title: `Change approval ${number(n)}`,
    description: "Production merges need an independent approval.",
    repository: n % 2 === 0 ? "northwind/payments-api" : "northwind/mobile-app",
    checkedAt: new Date(Date.UTC(2026, 11, 3) - n * 3_600_000).toISOString(),
    status: results[index % results.length]!,
    rule: "Every production merge has an approval from someone other than its author.",
    observations: [],
  };
});
/** The one check whose governing date falls before the period the specs enter. */
const early = seeded[3]!;

/** A document pinned to a control, dated inside the period the helper enters. */
const control = {
  id: "12", title: "Quarterly access review", objective: "Confirm timely access reviews.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, owner: { id: operator.memberId, displayName: "Priya Shah", active: true },
  applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-01-12", createdByMemberId: operator.memberId, createdAt: "2026-12-01T09:00:00Z",
  revision: 2, revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"), revisedAt: "2026-12-01T12:00:00Z",
} satisfies components["schemas"]["Control"];
const documentPin = {
  id: "41", controlId: control.id, controlRevision: 2, documentId: "7", documentTitle: "Access review register",
  version: 1, digest: `sha256:${"4e".repeat(32)}`, fileName: "access-review-q4.pdf", contentType: "application/pdf", sizeBytes: 48213,
  uploadedAt: "2026-11-16T08:15:00Z", evidenceOn: "2026-11-15", pinnedByMemberId: operator.memberId,
  pinnedByName: "Priya Shah", pinnedAt: "2026-11-16T09:00:00Z", latestVersion: 1, newerVersionExists: false,
} satisfies components["schemas"]["DocumentPin"];

/**
 * Routes 1,000 checks and their revisions and opens the engagement drawer with its fields filled. A revision
 * read waits for `held` when one is given. `openedAt` is the time just before the press that opened the drawer.
 */
async function openPicker(page: Page, { held, fill = true }: { held?: Promise<void>; fill?: boolean } = {}) {
  const reads: URL[] = [];
  const revisionReads: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/check-summaries") reads.push(url);
  });
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  await page.route(/\/api\/checks\/[^/]+\/review$/, async (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2)!);
    revisionReads.push(id);
    await held;
    return route.fulfill({ json: {
      workspaceId: operator.workspaceId, memberId: operator.memberId, role: operator.role, checkId: id,
      evidenceRevisionDigest: digest, disposition: "pending_review", currentDisposition: null,
      dispositionHistory: [], followUps: [], evidence: seeded.find((check) => check.id === id),
    } }).catch(() => undefined);
  });
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [documentPin], nextBefore: null },
  }));
  // The period the helper enters runs from 1 Nov 2026; the early check is dated in October.
  await prepareCheckPicker(page, seeded.map((check) => check.id), { [early.id]: "2026-10-20" }, {
    [documentPin.id]: { date: documentPin.evidenceOn, kind: "evidence_dated" },
  });
  const openedAt = await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  if (fill) await fillEngagement(page);
  return { drawer, reads, revisionReads, openedAt };
}

const table = (drawer: Locator) => drawer.getByRole("table");
const rows = (drawer: Locator) => table(drawer).getByRole("checkbox");
const tray = (drawer: Locator) => drawer.getByLabel("Selected items", { exact: true });
const tokens = (drawer: Locator) => tray(drawer).getByRole("listitem");

test("finds one of 1,000 checks by its title or its identifier within the shared loading budget", async ({ page }) => {
  // The clock starts at the press that opens the drawer, so a slow open counts against the budget.
  const { drawer, reads, openedAt } = await openPicker(page, { fill: false });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE, { timeout: REQUEST_TIMEOUT_MS });
  expect(Date.now() - openedAt).toBeLessThan(REQUEST_TIMEOUT_MS);
  // Opening the picker reads one page; it never loads every check.
  expect(reads).toHaveLength(1);

  const search = drawer.getByRole("searchbox", { name: "Search checks" });
  await search.fill(seeded[776]!.id.slice(0, 20));
  const searchedAt = Date.now();
  await search.press("Enter");
  await expect(rows(drawer)).toHaveCount(1, { timeout: REQUEST_TIMEOUT_MS });
  expect(Date.now() - searchedAt).toBeLessThan(REQUEST_TIMEOUT_MS);
  await expect(rows(drawer).first()).toHaveAccessibleName("Change approval 0777");
  expect(reads.at(-1)?.searchParams.get("search")).toBe(seeded[776]!.id.slice(0, 20));

  await search.fill("change approval 0778");
  await search.press("Enter");
  await expect(rows(drawer)).toHaveCount(1);
  await expect(rows(drawer).first()).toHaveAccessibleName("Change approval 0778");

  await search.fill("");
  await drawer.getByRole("combobox", { name: "Result" }).click();
  await page.getByRole("option", { name: "Failed" }).click();
  await page.keyboard.press("Escape");
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  expect(reads.at(-1)?.searchParams.get("result")).toBe("failed");
  for (const row of await table(drawer).getByRole("row").filter({ has: page.getByRole("checkbox") }).all()) {
    await expect(row).toContainText("Failed");
  }
});

test("selects twenty records with the keyboard alone and lists them in the tray", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const first = drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true });
  await first.focus();
  for (let n = 1; n <= 20; n += 1) {
    await expect(drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true })).toBeFocused();
    await page.keyboard.press("Space");
    await expect(tray(drawer).getByRole("status")).toHaveText(`${n} of ${LIMIT} selected`);
    if (n < 20) await page.keyboard.press("Tab");
  }
  await expect(tokens(drawer)).toHaveCount(20);
  for (let n = 1; n <= 20; n += 1) {
    await expect(tokens(drawer).nth(n - 1)).toContainText(`Change approval ${number(n)}`);
  }

  // Removing an item from the tray moves focus to the next one.
  await tray(drawer).getByRole("button", { name: /Change approval 0005/ }).click();
  await expect(tokens(drawer)).toHaveCount(19);
  await expect(tray(drawer).getByRole("button", { name: /Change approval 0006/ })).toBeFocused();
  await expect(drawer.getByRole("checkbox", { name: "Change approval 0005", exact: true })).not.toBeChecked();
});

test("creates an engagement with twenty checks chosen by search and filter", async ({ page }) => {
  const { drawer } = await openPicker(page);
  const created: Array<Record<string, unknown> & { selections: Array<{ kind: string; checkId?: string }> }> = [];
  await page.route("**/api/audit-engagements", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as (typeof created)[number];
    created.push(body);
    return route.fulfill({ status: 201, json: {
      ...releasedTeam, id: "eng-new", workspaceId: operator.workspaceId, title: body.title,
      accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn,
      periodFrom: body.periodFrom, periodUntil: body.periodUntil, createdByMemberId: operator.memberId,
      createdAt: "2026-12-03T09:00:00Z", periodState: "in_progress", revokedAt: null, revokedByMemberId: null,
    } });
  });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);

  await drawer.getByRole("combobox", { name: "Result" }).click();
  await page.getByRole("option", { name: "Failed" }).click();
  await page.keyboard.press("Escape");
  await expect(rows(drawer).first()).toHaveAccessibleName("Change approval 0002");
  for (let n = 0; n < 10; n += 1) await rows(drawer).nth(n).check();

  const search = drawer.getByRole("searchbox", { name: "Search checks" });
  await search.fill("change approval 01");
  await search.press("Enter");
  await expect(rows(drawer).first()).toHaveAccessibleName("Change approval 0102");
  for (let n = 0; n < 10; n += 1) await rows(drawer).nth(n).check();
  await expect(tray(drawer).getByRole("status")).toHaveText(`20 of ${LIMIT} selected`);
  await expect(tokens(drawer)).toHaveCount(20);

  await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(created).toHaveLength(1);
  const chosen = created[0]!.selections.map((selection) => selection.checkId);
  expect(chosen).toHaveLength(20);
  expect(created[0]!.selections.every((selection) => selection.kind === "check")).toBe(true);
  for (const id of chosen) expect(seeded.find((check) => check.id === id)?.status).toBe("failed");
});

test("warns in the row and in the tray about a record outside the period before anything is submitted", async ({ page }) => {
  const posts: unknown[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/audit-engagements") posts.push(request.url());
  });
  const { drawer } = await openPicker(page);
  const row = table(drawer).getByRole("row").filter({ has: page.getByRole("checkbox", { name: early.title, exact: true }) });
  await expect(row).toContainText("outside period");
  const inPeriod = table(drawer).getByRole("row").filter({ has: page.getByRole("checkbox", { name: seeded[0]!.title, exact: true }) });
  await expect(inPeriod).toContainText("in period");
  await expect(inPeriod).not.toContainText("outside period");

  await row.getByRole("checkbox").check();
  const item = tokens(drawer).filter({ hasText: early.title });
  await expect(item).toContainText("outside period");
  expect(posts).toHaveLength(0);
});

test("the drawer has one primary button: the picker's rows and tray carry none", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  await drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true }).check();
  await drawer.getByRole("checkbox", { name: "Change approval 0002", exact: true }).check();
  await expect(tokens(drawer)).toHaveCount(2);
  const submit = drawer.getByRole("button", { name: "Create engagement", exact: true });
  await expect(submit).toBeEnabled();
  const primaryFill = await submit.evaluate((element) => getComputedStyle(element).backgroundColor);
  const fills = await drawer.getByRole("button").evaluateAll((buttons) => buttons
    .filter((button) => (button as HTMLElement).offsetParent !== null)
    .map((button) => getComputedStyle(button).backgroundColor));
  expect(fills.filter((fill) => fill === primaryFill)).toHaveLength(1);
});

test("reaching the selection limit disables further ticks and says why, and a failed page keeps the selection", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const selectAll = drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ });
  await selectAll.check();
  await expect(tray(drawer).getByRole("status")).toHaveText(`${MOCK_PAGE_SIZE} of ${LIMIT} selected`);

  await drawer.getByRole("button", { name: "Load more checks" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await selectAll.check();
  await expect(tray(drawer).getByRole("status")).toHaveText(`${LIMIT} of ${LIMIT} selected`);
  await expect(tokens(drawer)).toHaveCount(LIMIT);

  await drawer.getByRole("button", { name: "Load more checks" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  const beyond = drawer.getByRole("checkbox", { name: "Change approval 0051", exact: true });
  await expect(beyond).toBeDisabled();
  await expect(drawer.getByText(`The limit of ${LIMIT} is reached. Remove an item to add another.`).filter({ visible: true })).toHaveCount(1);

  await tray(drawer).getByRole("button", { name: /Change approval 0050/ }).click();
  await expect(beyond).toBeEnabled();

  await page.route("**/api/check-summaries*", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
  await drawer.getByRole("button", { name: "Load more checks" }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not load additional checks." })).toBeVisible();
  await expect(tokens(drawer)).toHaveCount(LIMIT - 1);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
});

test("the picker and the tray pass the accessibility scan as named regions", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  await drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true }).check();
  await drawer.getByRole("checkbox", { name: early.title, exact: true }).check();
  await expect(tokens(drawer)).toHaveCount(2);
  await expect(drawer.getByRole("region", { name: "Choose checks", exact: true })).toBeVisible();
  await expect(drawer.getByRole("region", { name: "Selected items", exact: true })).toBeVisible();
  const results = await scanAccessibility(page, (axe) => axe
    .include('[role="dialog"] section[aria-label="Choose checks"]')
    .include('[role="dialog"] section[aria-label="Selected items"]')
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa", "best-practice"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
});

test("pinned documents count against the limit with the checks", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const documents = drawer.getByRole("region", { name: "Documents", exact: true });
  await documents.getByRole("button", { name: "Browse documents" }).click();
  await documents.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  await documents.locator(".engagements-picker-row").filter({ hasText: documentPin.documentTitle })
    .getByRole("button", { name: "Select" }).click();
  await expect(tray(drawer).getByRole("status")).toHaveText(`1 of ${LIMIT} selected`);

  await drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ }).check();
  await expect(tray(drawer).getByRole("status")).toHaveText(`${MOCK_PAGE_SIZE + 1} of ${LIMIT} selected`);
  await drawer.getByRole("button", { name: "Load more checks" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  for (let n = MOCK_PAGE_SIZE + 1; n < LIMIT; n += 1) {
    await drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true }).check();
  }
  await expect(tray(drawer).getByRole("status")).toHaveText(`${LIMIT} of ${LIMIT} selected`);
  await expect(drawer.getByRole("checkbox", { name: `Change approval ${number(LIMIT)}`, exact: true })).toBeDisabled();
});

test("Retry after a failed Load more reads that page again and keeps the rows already loaded", async ({ page }) => {
  const { drawer, reads } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const more = drawer.getByRole("button", { name: "Load more checks" });
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  const cursor = seeded[MOCK_PAGE_SIZE * 3 - 1]!.id;
  let failing = true;
  await page.route("**/api/check-summaries*", (route) => {
    if (failing && new URL(route.request().url()).searchParams.get("afterId") === cursor) {
      failing = false;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fallback();
  });
  await more.click();
  const failure = drawer.getByRole("alert").filter({ hasText: "Could not load additional checks." });
  await expect(failure).toBeVisible();
  await failure.getByRole("button", { name: "Retry" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 4);
  expect(reads.at(-1)?.searchParams.get("afterId")).toBe(cursor);
  expect(reads.filter((read) => !read.searchParams.has("afterId"))).toHaveLength(1);

  // While the engagement is being created, the picker reads nothing more.
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "POST"
    ? new Promise(() => undefined)
    : route.fallback());
  await drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true }).check();
  await expect(tokens(drawer)).toHaveCount(1);
  await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(more).toBeDisabled();
});

test("a tick still waiting for its revision holds its place against the limit and can be taken back", async ({ page }) => {
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { drawer, revisionReads } = await openPicker(page, { held });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const selectAll = drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ });
  const more = drawer.getByRole("button", { name: "Load more checks" });
  await selectAll.check();
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await selectAll.check();
  await expect(rows(drawer).nth(LIMIT - 1)).toBeChecked();
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  // Fifty ticks are waiting for their revisions: the fifty-first cannot be ticked.
  await expect(drawer.getByRole("checkbox", { name: `Change approval ${number(LIMIT + 1)}`, exact: true })).toBeDisabled();

  const takenBack = drawer.getByRole("checkbox", { name: "Change approval 0003", exact: true });
  await takenBack.uncheck();
  await expect(takenBack).not.toBeChecked();
  release();
  await expect(tray(drawer).getByRole("status")).toHaveText(`${LIMIT - 1} of ${LIMIT} selected`);
  await expect(tokens(drawer)).toHaveCount(LIMIT - 1);
  await expect(tokens(drawer).filter({ hasText: "Change approval 0003" })).toHaveCount(0);
  await expect(takenBack).not.toBeChecked();
  expect(revisionReads.filter((id) => id === seeded[2]!.id)).toHaveLength(1);
});

test("select-all clears the rows shown when they do not all fit, instead of standing disabled", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const selectAll = drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ });
  const more = drawer.getByRole("button", { name: "Load more checks" });
  await selectAll.check();
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  for (let n = MOCK_PAGE_SIZE + 1; n <= MOCK_PAGE_SIZE + 5; n += 1) {
    await drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true }).check();
  }
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  await expect(tray(drawer).getByRole("status")).toHaveText(`${MOCK_PAGE_SIZE + 5} of ${LIMIT} selected`);
  // Forty-five unticked rows are shown and twenty fit: the box clears the thirty ticked rows shown.
  await expect(selectAll).toBeEnabled();
  await selectAll.click();
  await expect(tray(drawer).getByRole("status")).toHaveText(`0 of ${LIMIT} selected`);
  await expect(selectAll).not.toBeChecked();
});

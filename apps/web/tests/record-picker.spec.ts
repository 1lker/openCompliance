import { expect, test, type Locator, type Page } from "@playwright/test";
import { REQUEST_TIMEOUT_MS } from "../src/requestTimeout";
import { releasedTeam } from "./support/auditTeam";
import { MOCK_PAGE_SIZE, routeChecks } from "./support/checkRoutes";
import { openCheckPicker, operator } from "./support/engagementPicker";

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

async function openPicker(page: Page) {
  const reads: URL[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/check-summaries") reads.push(url);
  });
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  await page.route(/\/api\/checks\/[^/]+\/review$/, (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2)!);
    return route.fulfill({ json: {
      workspaceId: operator.workspaceId, memberId: operator.memberId, role: operator.role, checkId: id,
      evidenceRevisionDigest: digest, disposition: "pending_review", currentDisposition: null,
      dispositionHistory: [], followUps: [], evidence: seeded.find((check) => check.id === id),
    } });
  });
  await openCheckPicker(page, seeded.map((check) => check.id));
  // The period the spec enters runs from 1 Nov 2026; the early check is dated in October.
  await page.unroute("**/api/audit-engagements/period-preview");
  await page.route("**/api/audit-engagements/period-preview", async (route) => {
    const body = route.request().postDataJSON() as { records: Array<{ checkId?: string }> };
    await route.fulfill({ json: { access: operator, records: body.records.map((record) => {
      const outside = record.checkId === early.id;
      return {
        record,
        status: outside ? "outside_period" : "in_period",
        governingDate: outside ? "2026-10-20" : "2026-12-01",
        governingDateKind: "checked",
      };
    }) } });
  });
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  return { drawer, reads };
}

const table = (drawer: Locator) => drawer.getByRole("table");
const rows = (drawer: Locator) => table(drawer).getByRole("checkbox");
const tray = (drawer: Locator) => drawer.getByLabel("Selected items", { exact: true });
const tokens = (drawer: Locator) => tray(drawer).getByRole("listitem");

test("finds one of 1,000 checks by its title or its identifier within the shared loading budget", async ({ page }) => {
  const { drawer, reads } = await openPicker(page);
  const started = Date.now();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE, { timeout: REQUEST_TIMEOUT_MS });
  expect(Date.now() - started).toBeLessThan(REQUEST_TIMEOUT_MS);
  // Opening the picker reads one page; it never loads every check.
  expect(reads).toHaveLength(1);

  const search = drawer.getByRole("searchbox", { name: "Search checks" });
  await search.fill(seeded[776]!.id.slice(0, 20));
  await search.press("Enter");
  await expect(rows(drawer)).toHaveCount(1);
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
  const row = table(drawer).getByRole("row").filter({ has: drawer.getByRole("checkbox", { name: early.title, exact: true }) });
  await expect(row).toContainText("outside period");
  const inPeriod = table(drawer).getByRole("row").filter({ has: drawer.getByRole("checkbox", { name: seeded[0]!.title, exact: true }) });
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
  await expect(selectAll).toBeDisabled();
  await expect(drawer.getByText(`The limit of ${LIMIT} is reached. Remove an item to add another.`).first()).toBeVisible();

  await tray(drawer).getByRole("button", { name: /Change approval 0050/ }).click();
  await expect(beyond).toBeEnabled();

  await page.route("**/api/check-summaries*", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
  await drawer.getByRole("button", { name: "Load more checks" }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not load additional checks." })).toBeVisible();
  await expect(tokens(drawer)).toHaveCount(LIMIT - 1);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
});

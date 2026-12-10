import { expect, test, type Locator, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { REQUEST_TIMEOUT_MS } from "../src/requestTimeout";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { MOCK_PAGE_SIZE } from "./support/checkRoutes";
import {
  checkCandidate,
  chooseEvidenceTypes,
  documentVersionCandidate,
  fillEngagement,
  internalAuditCandidate,
  managementReviewCandidate,
  manualEvidenceCandidate,
  nonconformityCandidate,
  openEngagementDrawer,
  operator,
  policyCandidate,
  prepareCheckPicker,
  prowlerEvidenceCandidate,
  prowlerFindingCandidate,
  reportCandidate,
  routeEvidenceCandidates,
  showTrayItems,
  statementCandidate,
  trayCount,
} from "./support/engagementPicker";
import { person } from "./support/people";

// The engagement's record picker (DESIGN.md pattern 9): search, type & result filters, a checkbox per row, a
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

const seededCandidates = [
  ...seeded.map(checkCandidate),
  documentVersionCandidate({
    controlId: control.id,
    controlTitle: control.title,
    controlRevision: control.revision,
    pinId: documentPin.id,
    documentId: documentPin.documentId,
    documentTitle: documentPin.documentTitle,
    version: documentPin.version,
    fileName: documentPin.fileName,
    evidenceOn: documentPin.evidenceOn,
    pinnedAt: documentPin.pinnedAt,
    newerVersionExists: documentPin.newerVersionExists,
  }),
];

/**
 * Routes 1,000 checks plus a pinned document candidate and opens the engagement drawer with its fields filled.
 * A revision read waits for `held` when one is given. `openedAt` is the time just before the press that opened the drawer.
 */
async function openPicker(page: Page, { held, fill = true }: { held?: Promise<void>; fill?: boolean } = {}) {
  const reads: URL[] = [];
  const revisionReads: string[] = [];
  await routeEvidenceCandidates(page, operator, seededCandidates, {
    onRequest: (url) => reads.push(url),
  });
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
  // The period the helper enters runs from 1 Nov 2026; the early check is dated in October.
  await prepareCheckPicker(page, seeded.map((check) => check.id), { [early.id]: "2026-10-20" }, {
    [documentPin.id]: { date: documentPin.evidenceOn, kind: "evidence_dated" },
  });
  const openedAt = await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  if (fill) await fillEngagement(page);
  return { drawer, reads, revisionReads, openedAt };
}

const table = (drawer: Locator) => drawer.getByRole("table", { name: "Evidence records", exact: true });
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

  const search = drawer.getByRole("searchbox", { name: "Search evidence" });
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

test("selects twenty records with the keyboard alone and lists them in the tray", { tag: "@webkit" }, async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const first = drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true });
  await first.focus();
  for (let n = 1; n <= 20; n += 1) {
    await expect(drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true })).toBeFocused();
    await page.keyboard.press("Space");
    await expect(trayCount(drawer)).toHaveText(`${n} of ${LIMIT} selected`);
    if (n < 20) await page.keyboard.press("Tab");
  }
  await showTrayItems(drawer);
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

  const search = drawer.getByRole("searchbox", { name: "Search evidence" });
  await search.fill("change approval 01");
  await search.press("Enter");
  await expect(rows(drawer).first()).toHaveAccessibleName("Change approval 0102");
  for (let n = 0; n < 10; n += 1) await rows(drawer).nth(n).check();
  await expect(trayCount(drawer)).toHaveText(`20 of ${LIMIT} selected`);
  await showTrayItems(drawer);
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
  await showTrayItems(drawer);
  const item = tokens(drawer).filter({ hasText: early.title });
  await expect(item).toContainText("outside period");
  expect(posts).toHaveLength(0);
});

test("reaching the selection limit disables further ticks and says why, and a failed page keeps the selection", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const selectAll = drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ });
  await selectAll.check();
  await expect(trayCount(drawer)).toHaveText(`${MOCK_PAGE_SIZE} of ${LIMIT} selected`);

  await drawer.getByRole("button", { name: "Load more evidence records" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await selectAll.check();
  await expect(trayCount(drawer)).toHaveText(`${LIMIT} of ${LIMIT} selected`);
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(LIMIT);

  await drawer.getByRole("button", { name: "Load more evidence records" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  const beyond = drawer.getByRole("checkbox", { name: "Change approval 0051", exact: true });
  await expect(beyond).toBeDisabled();
  await expect(drawer.getByText(`The limit of ${LIMIT} is reached. Remove an item to add another.`).filter({ visible: true })).toHaveCount(1);

  await tray(drawer).getByRole("button", { name: /Change approval 0050/ }).click();
  await expect(beyond).toBeEnabled();

  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
  await drawer.getByRole("button", { name: "Load more evidence records" }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not load additional evidence records." })).toBeVisible();
  await expect(tokens(drawer)).toHaveCount(LIMIT - 1);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
});

test("the picker and the tray pass the accessibility scan as named regions", { tag: "@narrow" }, async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  await drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true }).check();
  await drawer.getByRole("checkbox", { name: early.title, exact: true }).check();
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(2);
  await expect(drawer.getByRole("region", { name: "Choose evidence records", exact: true })).toBeVisible();
  await expect(drawer.getByRole("region", { name: "Selected items", exact: true })).toBeVisible();
  const results = await scanAccessibility(page, (axe) => axe
    .include('dialog section[aria-label="Choose evidence records"]')
    .include('dialog section[aria-label="Selected items"]')
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa", "best-practice"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
});

test("pinned documents count against the limit with the checks", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);

  await chooseEvidenceTypes(page, ["Document version"], drawer);
  await expect(rows(drawer)).toHaveCount(1);
  await drawer.getByRole("checkbox", { name: documentPin.documentTitle, exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`1 of ${LIMIT} selected`);

  await chooseEvidenceTypes(page, ["Check"], drawer);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  await drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ }).check();
  await expect(trayCount(drawer)).toHaveText(`${MOCK_PAGE_SIZE + 1} of ${LIMIT} selected`);
  await drawer.getByRole("button", { name: "Load more evidence records" }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  for (let n = MOCK_PAGE_SIZE + 1; n < LIMIT; n += 1) {
    await drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true }).check();
  }
  await expect(trayCount(drawer)).toHaveText(`${LIMIT} of ${LIMIT} selected`);
  await expect(drawer.getByRole("checkbox", { name: `Change approval ${number(LIMIT)}`, exact: true })).toBeDisabled();
});

test("Retry after a failed Load more reads that page again and keeps the rows already loaded", async ({ page }) => {
  const { drawer, reads } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const more = drawer.getByRole("button", { name: "Load more evidence records" });
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  const cursor = seeded[MOCK_PAGE_SIZE * 3 - 1]!.id;
  let failing = true;
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    if (failing && new URL(route.request().url()).searchParams.get("afterKey") === cursor) {
      failing = false;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fallback();
  });
  await more.click();
  const failure = drawer.getByRole("alert").filter({ hasText: "Could not load additional evidence records." });
  await expect(failure).toBeVisible();
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 4);
  expect(reads.at(-1)?.searchParams.get("afterKey")).toBe(cursor);
  expect(reads.filter((read) => !read.searchParams.has("afterKey"))).toHaveLength(1);

  // While the engagement is being created, the picker reads nothing more.
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "POST"
    ? new Promise(() => undefined)
    : route.fallback());
  await drawer.getByRole("checkbox", { name: "Change approval 0001", exact: true }).check();
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(1);
  await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(more).toBeDisabled();
});

test("a single transient 503 on evidence candidates retries once automatically without clicking Retry", async ({ page }) => {
  let attempts = 0;
  await routeEvidenceCandidates(page, operator, seededCandidates, {
    onRequest: () => { attempts += 1; },
  });
  let failedOnce = false;
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    if (!failedOnce) {
      failedOnce = true;
      attempts += 1;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fallback();
  });
  await prepareCheckPicker(page, seeded.map((check) => check.id));
  await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });

  const picker = drawer.getByRole("region", { name: "Choose evidence records", exact: true });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE, { timeout: REQUEST_TIMEOUT_MS });
  expect(attempts).toBe(2);
  await expect(picker.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(picker.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});

test("a tick still waiting for its revision holds its place against the limit and can be taken back", async ({ page }) => {
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { drawer, revisionReads } = await openPicker(page, { held });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const selectAll = drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ });
  const more = drawer.getByRole("button", { name: "Load more evidence records" });
  await selectAll.check();
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await selectAll.check();
  await expect(rows(drawer).nth(LIMIT - 1)).toBeChecked();
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  // Fifty ticks are waiting for their revisions: the fifty-first cannot be ticked, while the tray
  // count matches its zero committed chips and notes the pending checks.
  await expect(drawer.getByRole("checkbox", { name: `Change approval ${number(LIMIT + 1)}`, exact: true })).toBeDisabled();
  await expect(trayCount(drawer)).toHaveText(`0 of ${LIMIT} selected`);
  await expect(tray(drawer)).toContainText(`${LIMIT} checks loading`);

  const takenBack = drawer.getByRole("checkbox", { name: "Change approval 0003", exact: true });
  await takenBack.uncheck();
  await expect(takenBack).not.toBeChecked();
  await expect(tray(drawer)).toContainText(`${LIMIT - 1} checks loading`);
  release();
  await expect(trayCount(drawer)).toHaveText(`${LIMIT - 1} of ${LIMIT} selected`);
  await expect(tray(drawer)).not.toContainText(/loading/);
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(LIMIT - 1);
  await expect(tokens(drawer).filter({ hasText: "Change approval 0003" })).toHaveCount(0);
  await expect(takenBack).not.toBeChecked();
  expect(revisionReads.filter((id) => id === seeded[2]!.id)).toHaveLength(1);
});

test("select-all clears the rows shown when they do not all fit, instead of standing disabled", async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const selectAll = drawer.getByRole("checkbox", { name: /^Select all \d+ shown$/ });
  const more = drawer.getByRole("button", { name: "Load more evidence records" });
  await selectAll.check();
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 2);
  for (let n = MOCK_PAGE_SIZE + 1; n <= MOCK_PAGE_SIZE + 5; n += 1) {
    await drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true }).check();
  }
  await more.click();
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE * 3);
  await expect(trayCount(drawer)).toHaveText(`${MOCK_PAGE_SIZE + 5} of ${LIMIT} selected`);
  // Forty-five unticked rows are shown and twenty fit: the box clears the thirty ticked rows shown.
  await expect(selectAll).toBeEnabled();
  await selectAll.click();
  await expect(trayCount(drawer)).toHaveText(`0 of ${LIMIT} selected`);
  await expect(selectAll).not.toBeChecked();
});

test("a check ticked, taken back, ticked and taken back again while its revision is read stays out of the selection", async ({ page }) => {
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { drawer, revisionReads } = await openPicker(page, { held });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const wavering = drawer.getByRole("checkbox", { name: "Change approval 0003", exact: true });
  await wavering.check();
  await wavering.uncheck();
  await wavering.check();
  await wavering.uncheck();
  await expect(wavering).not.toBeChecked();
  await expect.poll(() => revisionReads.filter((id) => id === seeded[2]!.id).length).toBe(2);

  const answered = Promise.all([0, 1].map(() => page.waitForResponse(
    (response) => response.url().includes(`/api/checks/${encodeURIComponent(seeded[2]!.id)}/review`),
  )));
  release();
  await answered;
  // Both reads have ended. A later tick is then the only item chosen.
  await drawer.getByRole("checkbox", { name: "Change approval 0004", exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`1 of ${LIMIT} selected`);
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(1);
  await expect(tokens(drawer).first()).toContainText("Change approval 0004");
  await expect(wavering).not.toBeChecked();
});

test("the tray sits in the drawer footer above the button and never takes room from the form", { tag: "@narrow" }, async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  for (const n of [1, 2, 3]) await drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`3 of ${LIMIT} selected`);

  // The form scrolls and the footer does not: the tray stays where it is, whatever part of the form is shown.
  const restingBox = await tray(drawer).boundingBox();
  await drawer.getByRole("heading", { name: "Evidence", exact: true }).scrollIntoViewIfNeeded();
  await expect(tray(drawer)).toBeInViewport();
  await drawer.getByLabel("Engagement title").scrollIntoViewIfNeeded();
  await expect(tray(drawer)).toBeInViewport();
  const scrolledBox = await tray(drawer).boundingBox();
  expect(Math.round(scrolledBox!.y)).toBe(Math.round(restingBox!.y));
  const submit = drawer.getByRole("button", { name: "Create engagement", exact: true });
  const [trayBox, submitBox] = [await tray(drawer).boundingBox(), await submit.boundingBox()];
  expect(trayBox!.y + trayBox!.height).toBeLessThanOrEqual(submitBox!.y);
});

test("the tray is one line of tokens and shows only its count, which opens the list, when they do not fit one line", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const { drawer } = await openPicker(page);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const count = tray(drawer).getByRole("button", { name: /^\d+ of \d+ selected$/ });
  for (let n = 1; n <= 20; n += 1) {
    await drawer.getByRole("checkbox", { name: `Change approval ${number(n)}`, exact: true }).check();
    await expect(trayCount(drawer)).toHaveText(`${n} of ${LIMIT} selected`);
    if ((await count.count()) === 0) {
      // Every token is on the one line.
      await expect(tokens(drawer)).toHaveCount(n);
      const tops = await tokens(drawer).evaluateAll((items) => items.map((item) => Math.round(item.getBoundingClientRect().top)));
      expect(new Set(tops).size).toBe(1);
    } else {
      await expect(count).toHaveAttribute("aria-expanded", "false");
      await expect(tokens(drawer)).toHaveCount(0);
    }
  }
  // Twenty tokens never fit one line, at any width: the count stands alone, and it opens the list.
  await expect(count).toBeVisible();
  await expect(count).toHaveAttribute("aria-expanded", "false");
  await count.click();
  await expect(count).toHaveAttribute("aria-expanded", "true");
  await expect(tokens(drawer)).toHaveCount(20);
  await expect(tokens(drawer).first()).toBeVisible();
  await count.click();
  await expect(count).toHaveAttribute("aria-expanded", "false");
  await expect(tokens(drawer)).toHaveCount(0);

  // The drawer itself does not scroll sideways.
  expect(await drawer.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);

  if (page.viewportSize()!.width >= 640) {
    const pickerTable = table(drawer);
    await expect(pickerTable).toContainText("Insufficient evidence");
    await expect(pickerTable).toContainText("outside period");

    const headers = pickerTable.getByRole("columnheader");
    await expect(headers).toHaveCount(3);
    const [recordBox, resultBox, dateBox] = await Promise.all([
      headers.nth(0).boundingBox(),
      headers.nth(1).boundingBox(),
      headers.nth(2).boundingBox(),
    ]);
    expect(recordBox!.width).toBeGreaterThan(resultBox!.width);
    expect(dateBox!.width).toBeGreaterThan(0);

    const badgeRow = pickerTable.getByRole("row").filter({ has: page.getByRole("checkbox", { name: seeded[2]!.title, exact: true }) });
    const badgeCell = badgeRow.getByRole("cell").nth(1);
    const periodRow = pickerTable.getByRole("row").filter({ has: page.getByRole("checkbox", { name: early.title, exact: true }) });
    const periodCell = periodRow.getByRole("cell").nth(2);

    // Status badges ("Insufficient evidence") render whole on one line inside their cell, and period answers never clip.
    const badgeFit = await badgeCell.evaluate((cell) => {
      const cellRect = cell.getBoundingClientRect();
      const clipped = [cell, ...cell.querySelectorAll("*")].some(
        (node) => node.clientWidth > 1 && node.scrollWidth > node.clientWidth + 1,
      );
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      let labelLines = 0;
      let overflowsCell = false;
      for (let text = walker.nextNode(); text; text = walker.nextNode()) {
        if (!text.textContent?.includes("Insufficient evidence")) continue;
        const range = document.createRange();
        range.selectNodeContents(text);
        const rects = [...range.getClientRects()];
        labelLines = rects.length;
        overflowsCell = rects.some((rect) => rect.right > cellRect.right + 1 || rect.left < cellRect.left - 1);
      }
      return { clipped, labelLines, overflowsCell };
    });
    expect(badgeFit).toEqual({ clipped: false, labelLines: 1, overflowsCell: false });

    const periodClipped = await periodCell.evaluate((root) =>
      [root, ...root.querySelectorAll("*")].some(
        (node) => node.clientWidth > 1 && node.scrollWidth > node.clientWidth + 1,
      ));
    expect(periodClipped).toBe(false);

    const scrolling = await pickerTable.evaluate((element) => {
      const dialog = element.closest("dialog");
      const found: string[] = [];
      for (let node: Element | null = element; node && node !== document.body; node = node.parentElement) {
        if (node.scrollWidth > node.clientWidth + 1 && getComputedStyle(node).overflowX !== "visible") {
          found.push(node.tagName);
        }
        if (node === dialog) break;
      }
      return found;
    });
    expect(scrolling).toEqual([]);
  }
});

test("candidate checks show their human title and subject without truncated raw check identifiers", async ({ page }) => {
  const { drawer } = await openPicker(page, { fill: false });
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  const firstRow = table(drawer).getByRole("row").filter({ has: page.getByRole("checkbox", { name: seeded[0]!.title, exact: true }) });
  await expect(firstRow).toContainText(seeded[0]!.title);
  await expect(firstRow).toContainText(seeded[0]!.repository);
  await expect(firstRow).not.toContainText("github-approval-0001");
  await expect(firstRow).not.toContainText("github…");
});

test("the evidence source is one choice at a time, so every name reads in full at any width", { tag: "@narrow" }, async ({ page }) => {
  const kindRequests: Array<string | null> = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/audit-engagements/evidence-candidates") {
      kindRequests.push(url.searchParams.get("kind"));
    }
  });
  const { drawer } = await openPicker(page);
  const typeFilter = drawer.getByRole("combobox", { name: "Type", exact: true });
  await expect(typeFilter).toBeVisible();

  const expectedTypes = [
    ["Check", "check"],
    ["External report", "report"],
    ["Manual evidence", "manual_evidence"],
    ["Document version", "document_version"],
    ["Prowler result", "prowler"],
    ["Policy", "policy"],
    ["Applicability statement", "applicability_statement"],
    ["Internal audit", "internal_audit"],
    ["Management review", "management_review"],
    ["Corrective action", "nonconformity"],
  ] as const;

  await typeFilter.click();
  await expect(page.getByRole("option").first()).toBeVisible();
  for (const [name] of expectedTypes) {
    const option = page.getByRole("option", { name, exact: true });
    await expect(option).toBeVisible();
    await expect(option).toHaveText(name);
  }
  await page.keyboard.press("Escape");

  for (const [name, kind] of expectedTypes.slice(0, 5)) {
    await chooseEvidenceTypes(page, [name], drawer);
    await expect(typeFilter).toContainText("1 selected");
    const cut = await typeFilter.evaluate((element) => [element, ...element.querySelectorAll("*")]
      .some((node) => node.clientWidth > 1 && node.scrollWidth > node.clientWidth));
    expect(cut).toBe(false);
    await expect.poll(() => kindRequests.includes(kind)).toBe(true);
  }
  await chooseEvidenceTypes(page, [], drawer);
  await expect(typeFilter).toContainText("Any");
});

test("combined engagement evidence picker finds every evidence kind via Type filter, keeps default columns, and survives paging and filtering", { tag: "@matrix" }, async ({ page }) => {
  const prowlerScanCheckId = "prowler-scan-finding-check-01";
  const pageOneCheck = checkCandidate({
    id: "check-unified-01",
    title: "Branch protection check",
    repository: "northwind/core-api",
    checkedAt: "2026-12-01T12:00:00Z",
    status: "passed",
  });
  const extraChecks = Array.from({ length: 26 }, (_, index) => checkCandidate({
    id: `check-filler-${String(index + 1).padStart(2, "0")}`,
    title: `Automated filler check ${String(index + 1).padStart(2, "0")}`,
    repository: "northwind/core-api",
    checkedAt: new Date(Date.UTC(2026, 10, 28) - index * 3_600_000).toISOString(),
    status: "passed",
  }));
  const reportItem = reportCandidate({
    findingId: "finding-01",
    reportId: "report-01",
    findingTitle: "Annual penetration test report",
    revisionNumber: 2,
    assessedOn: "2026-11-18",
    outcome: "resolved",
    fileName: "pentest-2026.pdf",
    recordedAt: "2026-11-19T09:00:00Z",
  });
  const manualItem = manualEvidenceCandidate({
    controlId: "12",
    controlTitle: control.title,
    controlRevision: 2,
    manualEvidenceId: "81",
    title: "Q4 backup restore signoff",
    evidenceOn: "2026-11-14",
    documentReference: "https://vault.example/restore-q4",
    recordedAt: "2026-11-15T10:00:00Z",
  });
  const docPrimary = documentVersionCandidate({
    controlId: "12",
    controlTitle: control.title,
    controlRevision: 2,
    pinId: "41",
    documentId: "70",
    documentTitle: "Access review register",
    version: 1,
    fileName: "access-review-q4.pdf",
    evidenceOn: "2026-11-15",
    pinnedAt: "2026-11-16T09:00:00Z",
  });
  const prowlerFindingItem = prowlerFindingCandidate({
    checkId: prowlerScanCheckId,
    scanId: "19",
    findingId: "pf-1",
    title: "S3 bucket public access blocked",
    prowlerCheckId: "s3_bucket_public_access",
    region: "us-east-1",
    service: "s3",
    resourceId: "arn:aws:s3:::northwind-prod",
    status: "passed",
    observedAt: "2026-11-22T10:00:00Z",
  });
  const prowlerLegacyItem = prowlerEvidenceCandidate({
    controlId: "12",
    controlTitle: control.title,
    controlRevision: 2,
    prowlerEvidenceId: "91",
    prowlerCheckId: "iam_root_mfa_enabled",
    resourceId: "arn:aws:iam::123456789012:root",
    reportedVerdict: "pass",
    reportedCoverage: "complete",
    freshnessAtImport: "recent",
    observedAt: "2026-11-21T10:00:00Z",
  });
  const policyItem = policyCandidate({
    id: "7",
    title: "Change management policy",
    latestPublishedRevision: 2,
    effectiveFrom: "2026-11-01",
    lastPublishedAt: "2026-11-02T09:00:00Z",
  });
  const statementPrimary = statementCandidate({
    id: "31",
    title: "2026 ISO 27001 Statement of Applicability",
    entryCount: 42,
    createdAt: "2026-11-20T09:00:00Z",
  });
  const auditItem = internalAuditCandidate({
    id: "51",
    title: "Q4 internal security audit",
    status: "completed",
    plannedDate: "2026-11-05",
    auditDate: "2026-11-12",
    revisedAt: "2026-11-13T09:00:00Z",
  });
  const reviewItem = managementReviewCandidate({
    id: "61",
    title: "Q4 leadership security review",
    status: "completed",
    reviewDate: "2026-11-18",
    revisedAt: "2026-11-18T11:00:00Z",
  });
  const ncItem = nonconformityCandidate({
    id: "71",
    title: "Rotate stale CI deployment key",
    status: "open",
    severity: "high",
    discoveredOn: "2026-11-10",
    dueOn: "2026-12-15",
    revisedAt: "2026-11-11T11:00:00Z",
  });

  const allCandidates = [
    pageOneCheck,
    ...extraChecks,
    reportItem,
    manualItem,
    docPrimary,
    prowlerFindingItem,
    prowlerLegacyItem,
    policyItem,
    statementPrimary,
    auditItem,
    reviewItem,
    ncItem,
  ];
  const candidateReads: URL[] = [];
  const createdPayloads: Array<Record<string, unknown>> = [];

  await routeEvidenceCandidates(page, operator, allCandidates, {
    onRequest: (url) => candidateReads.push(url),
  });
  await page.route(/\/api\/checks\/[^/]+\/review$/, (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2)!);
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        role: operator.role,
        checkId: id,
        evidenceRevisionDigest: digest,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: {
          id,
          title: id === prowlerScanCheckId ? prowlerFindingItem.title : pageOneCheck.title,
          repository: "northwind/core-api",
          checkedAt: "2026-12-01T12:00:00Z",
          status: "passed",
          description: "Automated check.",
          rule: "Rule.",
          observations: [],
        },
      },
    });
  });

  await prepareCheckPicker(
    page,
    [pageOneCheck.key, prowlerScanCheckId, ...extraChecks.map((item) => item.key)],
    { [pageOneCheck.key]: "2026-12-01", [prowlerScanCheckId]: "2026-11-22" },
    {
      "report-01": { date: "2026-10-15", kind: "assessed" },
      "81": { date: "2026-11-14", kind: "evidence_dated" },
      "41": { date: "2026-11-15", kind: "evidence_dated" },
      "91": { date: "2026-11-21", kind: "observed" },
      "7": { date: "2026-11-01", kind: "in_force" },
    },
  );
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createdPayloads.push(body);
    return route.fulfill({
      status: 201,
      json: {
        ...releasedTeam,
        id: "eng-unified",
        workspaceId: operator.workspaceId,
        title: body.title,
        accessStartsOn: body.accessStartsOn,
        accessEndsOn: body.accessEndsOn,
        periodFrom: body.periodFrom,
        periodUntil: body.periodUntil,
        createdByMemberId: operator.memberId,
        createdAt: "2026-12-03T09:00:00Z",
        periodState: "in_progress",
        revokedAt: null,
        revokedByMemberId: null,
      },
    });
  });

  await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await fillEngagement(page);

  // Default RecordPicker columns stay Record / Result / Date (or Record on narrow).
  await expect(rows(drawer).first()).toBeVisible();
  const headers = (await table(drawer).getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  const isNarrow = page.viewportSize()!.width < 640;
  expect(headers).toEqual(isNarrow ? ["Record"] : ["Record", "Result", "Date"]);

  // Legacy per-kind pickers and Load older buttons are gone.
  await expect(drawer.getByRole("combobox", { name: /^Evidence source/ })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Browse documents" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Choose Prowler results" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Choose statement" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: /Load older/ })).toHaveCount(0);

  // 1. Check (plus paging past page 1)
  await chooseEvidenceTypes(page, ["Check"], drawer);
  await expect(drawer.getByRole("combobox", { name: "Result", exact: true })).toBeVisible();
  await drawer.getByRole("checkbox", { name: pageOneCheck.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(rows(drawer)).toHaveCount(27);

  // 2. External report (outside-period warning surfaces in tray)
  await chooseEvidenceTypes(page, ["External report"], drawer);
  await expect(drawer.getByRole("combobox", { name: "Result", exact: true })).toHaveCount(0);
  await drawer.getByRole("checkbox", { name: reportItem.title, exact: true }).check();

  // 3. Manual evidence
  await chooseEvidenceTypes(page, ["Manual evidence"], drawer);
  await drawer.getByRole("checkbox", { name: manualItem.title, exact: true }).check();

  // 4. Document version
  await chooseEvidenceTypes(page, ["Document version"], drawer);
  await drawer.getByRole("checkbox", { name: docPrimary.title, exact: true }).check();

  // 5. Prowler result (both #330 scan finding and legacy control Prowler result)
  await chooseEvidenceTypes(page, ["Prowler result"], drawer);
  await expect(drawer.getByRole("combobox", { name: "Result", exact: true })).toBeVisible();
  await drawer.getByRole("checkbox", { name: prowlerFindingItem.title, exact: true }).check();
  await drawer.getByRole("checkbox", { name: prowlerLegacyItem.title, exact: true }).check();

  // 6. Policy
  await chooseEvidenceTypes(page, ["Policy"], drawer);
  await drawer.getByRole("checkbox", { name: policyItem.title, exact: true }).check();

  // 7. Applicability statement
  await chooseEvidenceTypes(page, ["Applicability statement"], drawer);
  await drawer.getByRole("checkbox", { name: statementPrimary.title, exact: true }).check();

  // 8. Internal audit
  await chooseEvidenceTypes(page, ["Internal audit"], drawer);
  await drawer.getByRole("checkbox", { name: auditItem.title, exact: true }).check();

  // 9. Management review
  await chooseEvidenceTypes(page, ["Management review"], drawer);
  await drawer.getByRole("checkbox", { name: reviewItem.title, exact: true }).check();

  // 10. Corrective action
  await chooseEvidenceTypes(page, ["Corrective action"], drawer);
  await drawer.getByRole("checkbox", { name: ncItem.title, exact: true }).check();

  // All 11 chosen records persist across filter switches in the shared SelectionTray.
  await expect(trayCount(drawer)).toHaveText(`11 of ${LIMIT} selected`);
  await showTrayItems(drawer);
  const trayRegion = tray(drawer);
  await expect(trayRegion).toContainText(pageOneCheck.title);
  await expect(trayRegion).toContainText(reportItem.title);
  await expect(trayRegion).toContainText("outside period");
  await expect(trayRegion).toContainText(manualItem.title);
  await expect(trayRegion).toContainText(docPrimary.title);
  await expect(trayRegion).toContainText(prowlerFindingItem.title);
  await expect(trayRegion).toContainText(prowlerLegacyItem.title);
  await expect(trayRegion).toContainText(policyItem.title);
  await expect(trayRegion).toContainText(statementPrimary.title);
  await expect(trayRegion).toContainText(auditItem.title);
  await expect(trayRegion).toContainText(reviewItem.title);
  await expect(trayRegion).toContainText(ncItem.title);

  // Server requests carried each requested kind filter.
  for (const kind of ["check", "report", "manual_evidence", "document_version", "prowler", "policy", "applicability_statement", "internal_audit", "management_review", "nonconformity"]) {
    expect(candidateReads.some((url) => url.searchParams.get("kind") === kind)).toBe(true);
  }

  await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(createdPayloads).toHaveLength(1);
  expect(createdPayloads[0]).toMatchObject({
    selections: expect.arrayContaining([
      { kind: "check", checkId: pageOneCheck.key, evidenceRevisionDigest: digest },
      { kind: "check", checkId: prowlerScanCheckId, evidenceRevisionDigest: digest },
      { kind: "report", findingId: "finding-01", reportId: "report-01" },
    ]),
    manualEvidenceSelections: [{ controlId: "12", manualEvidenceId: "81" }],
    prowlerEvidenceSelections: [{ controlId: "12", controlRevision: 2, prowlerEvidenceId: "91" }],
    documentVersionSelections: [{ controlId: "12", pinId: "41" }],
    policyIds: ["7"],
    applicabilityStatementId: "31",
    internalAuditIds: ["51"],
    managementReviewIds: ["61"],
    nonconformityIds: ["71"],
  });
});

test("select-all in the engagement picker picks one row per conflict group and disables conflicting siblings", async ({ page }) => {
  const docPrimary = documentVersionCandidate({
    controlId: "12",
    controlTitle: control.title,
    controlRevision: 2,
    pinId: "41",
    documentId: "70",
    documentTitle: "Access review register",
    version: 1,
    fileName: "access-review-q4.pdf",
    evidenceOn: "2026-11-15",
    pinnedAt: "2026-11-16T09:00:00Z",
  });
  const docSiblingDuplicate = documentVersionCandidate({
    controlId: "13",
    controlTitle: "Privileged access review",
    controlRevision: 1,
    pinId: "42",
    documentId: "70",
    documentTitle: "Access review register",
    version: 1,
    fileName: "access-review-q4.pdf",
    evidenceOn: "2026-11-15",
    pinnedAt: "2026-11-16T08:00:00Z",
  });
  const statementPrimary = statementCandidate({
    id: "31",
    title: "2026 ISO 27001 Statement of Applicability",
    entryCount: 42,
    createdAt: "2026-11-20T09:00:00Z",
  });
  const statementSecond = statementCandidate({
    id: "30",
    title: "2025 ISO 27001 Statement of Applicability",
    entryCount: 38,
    createdAt: "2026-11-10T09:00:00Z",
  });

  await routeEvidenceCandidates(page, operator, [docPrimary, docSiblingDuplicate, statementPrimary, statementSecond]);
  await prepareCheckPicker(page, [], {}, {
    "41": { date: "2026-11-15", kind: "evidence_dated" },
    "42": { date: "2026-11-15", kind: "evidence_dated" },
  });
  await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await fillEngagement(page);

  await chooseEvidenceTypes(page, ["Document version"], drawer);
  const docRows = table(drawer).getByRole("row").filter({ has: page.getByRole("checkbox") });
  await expect(docRows).toHaveCount(2);
  const selectAllDocs = drawer.getByRole("checkbox", { name: "Select all 1 shown", exact: true });
  await expect(selectAllDocs).toBeVisible();
  await selectAllDocs.check();
  await expect(docRows.nth(0).getByRole("checkbox")).toBeChecked();
  await expect(docRows.nth(1).getByRole("checkbox")).not.toBeChecked();
  await expect(docRows.nth(1).getByRole("checkbox")).toBeDisabled();
  await expect(trayCount(drawer)).toHaveText(`1 of ${LIMIT} selected`);

  await chooseEvidenceTypes(page, ["Applicability statement"], drawer);
  const selectAllStatements = drawer.getByRole("checkbox", { name: "Select all 1 shown", exact: true });
  await expect(selectAllStatements).toBeVisible();
  await selectAllStatements.check();
  await expect(drawer.getByRole("checkbox", { name: statementPrimary.title, exact: true })).toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: statementSecond.title, exact: true })).not.toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: statementSecond.title, exact: true })).toBeDisabled();
  await expect(trayCount(drawer)).toHaveText(`2 of ${LIMIT} selected`);
});

test("mixed cached and uncached select-all commits cached checks immediately and blocks submit until pending checks resolve", { tag: "@matrix" }, async ({ page }) => {
  const policyItem = policyCandidate({
    id: "7",
    title: "Change management policy",
    latestPublishedRevision: 2,
    effectiveFrom: "2026-11-01",
    lastPublishedAt: "2026-11-02T09:00:00Z",
  });
  const cachedCheck = checkCandidate({
    id: "check-cached-1",
    title: "Cached production check",
    repository: "northwind/core-api",
    checkedAt: "2026-12-01T12:00:00Z",
    status: "passed",
  });
  const pendingCheck = checkCandidate({
    id: "check-pending-2",
    title: "Slow resolving check",
    repository: "northwind/core-api",
    checkedAt: "2026-12-01T11:00:00Z",
    status: "passed",
  });

  let releasePending: () => void = () => undefined;
  const pendingGate = new Promise<void>((resolve) => { releasePending = resolve; });
  let markPendingReached: () => void = () => undefined;
  const pendingReached = new Promise<void>((resolve) => { markPendingReached = resolve; });
  const createdPayloads: Array<Record<string, unknown>> = [];

  await routeEvidenceCandidates(page, operator, [policyItem, cachedCheck, pendingCheck]);
  await page.route(/\/api\/checks\/[^/]+\/review$/, async (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2)!);
    if (id === pendingCheck.key) {
      markPendingReached();
      await pendingGate;
    }
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        role: operator.role,
        checkId: id,
        evidenceRevisionDigest: digest,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: {
          id,
          title: id === pendingCheck.key ? pendingCheck.title : cachedCheck.title,
          repository: "northwind/core-api",
          checkedAt: "2026-12-01T12:00:00Z",
          status: "passed",
          description: "Automated check.",
          rule: "Rule.",
          observations: [],
        },
      },
    });
  });

  await prepareCheckPicker(
    page,
    [cachedCheck.key, pendingCheck.key],
    { [cachedCheck.key]: "2026-12-01", [pendingCheck.key]: "2026-12-01" },
    { [policyItem.key]: { date: "2026-11-01", kind: "in_force" } },
  );
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createdPayloads.push(body);
    return route.fulfill({
      status: 201,
      json: {
        ...releasedTeam,
        id: "eng-mixed-select-all",
        workspaceId: operator.workspaceId,
        title: body.title,
        accessStartsOn: body.accessStartsOn,
        accessEndsOn: body.accessEndsOn,
        periodFrom: body.periodFrom,
        periodUntil: body.periodUntil,
        createdByMemberId: operator.memberId,
        createdAt: "2026-12-03T09:00:00Z",
        periodState: "in_progress",
        revokedAt: null,
        revokedByMemberId: null,
      },
    });
  });

  await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await fillEngagement(page);
  const submit = drawer.getByRole("button", { name: "Create engagement", exact: true });

  // Commit a policy so evidenceCount === 1 before any checks are selected.
  await chooseEvidenceTypes(page, ["Policy"], drawer);
  await drawer.getByRole("checkbox", { name: policyItem.title, exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`1 of ${LIMIT} selected`);
  await expect(submit).toBeEnabled();

  // Warm the digest cache for cachedCheck by ticking it, waiting for its review read to commit, and unticking it.
  await chooseEvidenceTypes(page, ["Check"], drawer);
  const cachedBox = drawer.getByRole("checkbox", { name: cachedCheck.title, exact: true });
  const cachedReviewRead = page.waitForResponse(
    (response) => response.url().includes(`/api/checks/${encodeURIComponent(cachedCheck.key)}/review`),
  );
  await cachedBox.check();
  await cachedReviewRead;
  await expect(trayCount(drawer)).toHaveText(`2 of ${LIMIT} selected`);
  await expect(tray(drawer)).not.toContainText(/loading/);
  await cachedBox.uncheck();
  await expect(trayCount(drawer)).toHaveText(`1 of ${LIMIT} selected`);

  // Select all picks both the cached check and the slow uncached check.
  await drawer.getByRole("checkbox", { name: "Select all 2 shown", exact: true }).check();
  await pendingReached;

  // Cached check commits immediately into the tray while pendingCheck is still resolving:
  // the tray count matches its two rendered chips beside the loading note, and submit stays disabled.
  await expect(trayCount(drawer)).toHaveText(`2 of ${LIMIT} selected`);
  await expect(tray(drawer)).toContainText("1 check loading");
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(2);
  await expect(tokens(drawer).filter({ hasText: cachedCheck.title })).toHaveCount(1);
  await expect(cachedBox).toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: pendingCheck.title, exact: true })).toBeChecked();
  await expect(submit).toBeDisabled();

  // Once pendingCheck resolves, the tray updates to 3 selected without the loading note and submit enables.
  releasePending();
  await expect(trayCount(drawer)).toHaveText(`3 of ${LIMIT} selected`);
  await expect(tray(drawer)).not.toContainText(/loading/);
  await showTrayItems(drawer);
  await expect(tokens(drawer).filter({ hasText: pendingCheck.title })).toHaveCount(1);
  await expect(submit).toBeEnabled();

  await submit.click();
  await expect(drawer).toBeHidden();
  expect(createdPayloads).toHaveLength(1);
  expect(createdPayloads[0]).toMatchObject({
    policyIds: ["7"],
    selections: expect.arrayContaining([
      { kind: "check", checkId: cachedCheck.key, evidenceRevisionDigest: digest },
      { kind: "check", checkId: pendingCheck.key, evidenceRevisionDigest: digest },
    ]),
  });
});

test("retrying a failed check selection after reaching the 50-record limit never exceeds 50 selected", { tag: "@matrix" }, async ({ page }) => {
  const failingCheckA = checkCandidate({
    id: "check-retry-limit-a",
    title: "Delayed check selection A",
    repository: "northwind/core-api",
    checkedAt: "2026-12-01T12:00:00Z",
    status: "passed",
  });
  const failingCheckB = checkCandidate({
    id: "check-retry-limit-b",
    title: "Delayed check selection B",
    repository: "northwind/core-api",
    checkedAt: "2026-12-01T11:00:00Z",
    status: "passed",
  });
  const failingChecks = [failingCheckA, failingCheckB];
  const policies = Array.from({ length: LIMIT }, (_, index) => policyCandidate({
    id: String(index + 1),
    title: `Control policy ${String(index + 1).padStart(2, "0")}`,
    latestPublishedRevision: 1,
    effectiveFrom: "2026-11-01",
    lastPublishedAt: new Date(Date.UTC(2026, 10, 30) - index * 3_600_000).toISOString(),
  }));

  let failReview = true;
  const retryReviewReads: string[] = [];
  await routeEvidenceCandidates(page, operator, [...failingChecks, ...policies]);
  await page.route(/\/api\/checks\/[^/]+\/review$/, (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2)!);
    if (failReview) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    retryReviewReads.push(id);
    const match = failingChecks.find((check) => check.key === id) ?? failingCheckA;
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        role: operator.role,
        checkId: match.key,
        evidenceRevisionDigest: digest,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: {
          id: match.key,
          title: match.title,
          repository: "northwind/core-api",
          checkedAt: match.sortAt,
          status: "passed",
          description: "Automated check.",
          rule: "Rule.",
          observations: [],
        },
      },
    });
  });

  await prepareCheckPicker(
    page,
    failingChecks.map((check) => check.key),
    Object.fromEntries(failingChecks.map((check) => [check.key, "2026-12-01"])),
    Object.fromEntries(policies.map((item) => [item.key, { date: "2026-11-01", kind: "in_force" }])),
  );
  await openEngagementDrawer(page);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await fillEngagement(page);

  const errorBanner = drawer.getByRole("alert").filter({ hasText: /Could not select Delayed check selection/ });
  const retry = drawer.getByRole("button", { name: "Retry", exact: true });

  // Phase 1: reaching 50/50 automatically clears a stale check resolution failure banner and Retry button.
  await chooseEvidenceTypes(page, ["Check"], drawer);
  await drawer.getByRole("checkbox", { name: "Select all 2 shown", exact: true }).click();
  await expect(errorBanner).toBeVisible();
  await expect(retry).toBeVisible();

  await chooseEvidenceTypes(page, ["Policy"], drawer);
  await expect(rows(drawer)).toHaveCount(MOCK_PAGE_SIZE);
  await drawer.getByRole("checkbox", { name: `Select all ${MOCK_PAGE_SIZE} shown`, exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`${MOCK_PAGE_SIZE} of ${LIMIT} selected`);
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(rows(drawer)).toHaveCount(LIMIT);
  await drawer.getByRole("checkbox", { name: `Select all ${LIMIT} shown`, exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`${LIMIT} of ${LIMIT} selected`);
  await expect(errorBanner).toHaveCount(0);
  await expect(retry).toHaveCount(0);

  // Phase 2: with 2 failed checks and only 1 slot left (49/50), clicking Retry adds 1 and stops at 50/50.
  await drawer.getByRole("checkbox", { name: "Control policy 01", exact: true }).uncheck();
  await drawer.getByRole("checkbox", { name: "Control policy 02", exact: true }).uncheck();
  await expect(trayCount(drawer)).toHaveText(`${LIMIT - 2} of ${LIMIT} selected`);

  await chooseEvidenceTypes(page, ["Check"], drawer);
  await drawer.getByRole("checkbox", { name: "Select all 2 shown", exact: true }).click();
  await expect(errorBanner).toBeVisible();
  await expect(retry).toBeVisible();

  await chooseEvidenceTypes(page, ["Policy"], drawer);
  await drawer.getByRole("checkbox", { name: "Control policy 01", exact: true }).check();
  await expect(trayCount(drawer)).toHaveText(`${LIMIT - 1} of ${LIMIT} selected`);
  await expect(errorBanner).toBeVisible();
  await expect(retry).toBeVisible();

  failReview = false;
  await retry.click();
  await expect(trayCount(drawer)).toHaveText(`${LIMIT} of ${LIMIT} selected`);
  await expect(errorBanner).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  await showTrayItems(drawer);
  await expect(tokens(drawer)).toHaveCount(LIMIT);
  expect(retryReviewReads).toEqual([failingCheckA.key]);
  const presentA = await tokens(drawer).filter({ hasText: failingCheckA.title }).count();
  const presentB = await tokens(drawer).filter({ hasText: failingCheckB.title }).count();
  expect([presentA, presentB].sort()).toEqual([0, 1]);
});

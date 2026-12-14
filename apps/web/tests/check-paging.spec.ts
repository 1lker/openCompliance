import { expect, test, type Page, type Route } from "@playwright/test";
import { engagementRecord } from "./support/auditTeamMocks";
import { MOCK_PAGE_SIZE, routeChecks, unrouteChecks } from "./support/checkRoutes";
import {
  checkCandidate, continueToEvidence, fillEngagementScope, openEngagementDrawer, operator, prepareCheckPicker,
  routeEvidenceCandidates, showTrayItems,
} from "./support/engagementPicker";

const SEEDED_CHECKS = 1_000;
const digest = `sha256:${"d".repeat(64)}`;
const statuses = ["passed", "failed", "insufficient_evidence", "passed"] as const;

function checkId(number: number) {
  return `check-${String(number).padStart(4, "0")}`;
}

function seedChecks(count: number) {
  return Array.from({ length: count }, (_, index) => {
    const number = index + 1;
    return {
      id: checkId(number),
      title: `Change approval ${String(number).padStart(4, "0")}`,
      description: "Production merges need an independent approval.",
      repository: number % 2 === 0 ? "northwind/payments-api" : "northwind/mobile-app",
      checkedAt: new Date(Date.UTC(2026, 11, 3) - number * 3_600_000).toISOString(),
      status: statuses[index % statuses.length]!,
      rule: "Every production merge has an approval from someone other than its author.",
      observations: [{
        id: `observation-${number}`,
        label: "Independent review",
        detail: `Pull request ${number} was approved before it merged.`,
        recordedAt: new Date(Date.UTC(2026, 11, 3) - number * 3_600_000).toISOString(),
        source: "GitHub review",
      }],
    };
  });
}

const seeded = seedChecks(SEEDED_CHECKS);

async function openWorkspace(page: Page) {
  const requests: URL[] = [];
  page.on("request", (request) => {
    if (request.method() === "GET") requests.push(new URL(request.url()));
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  return requests;
}

const checkRows = (page: Page) => page.getByRole("list", { name: "Checks", exact: true }).getByRole("link");

/**
 * Holds the answer to the next request that matches until the test releases it. `reached` resolves
 * once the request is waiting; `done` resolves once the held answer has been given or refused
 * because the page gave up on the request.
 */
function holdNext(page: Page, matches: (url: URL) => boolean, answer: (route: Route) => unknown) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let held!: () => void;
  const reached = new Promise<void>((resolve) => { held = resolve; });
  let finished!: () => void;
  const done = new Promise<void>((resolve) => { finished = resolve; });
  let spent = false;
  const handler = async (route: Route) => {
    if (spent || !matches(new URL(route.request().url()))) return route.fallback();
    spent = true;
    held();
    await gate;
    try {
      await answer(route);
    } catch {
      // The page abandoned this request, so there is nobody left to answer.
    } finally {
      await page.unroute("**/api/**", handler).catch(() => undefined);
      finished();
    }
  };
  return page.route("**/api/**", handler).then(() => ({ reached, done, release: () => release() }));
}

const evidenceDemo = async (page: Page, count: number) => {
  await page.addInitScript(() => {
    const seen = window as unknown as { checkUnavailableSeen: boolean };
    seen.checkUnavailableSeen = false;
    new MutationObserver(() => {
      if (document.body?.textContent?.includes("Check unavailable")) seen.checkUnavailableSeen = true;
    }).observe(document, { subtree: true, childList: true, characterData: true });
  });
  await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await routeChecks(page, (route) => route.fulfill({ json: { checks: seeded.slice(0, count) } }));
};

const checkUnavailableSeen = (page: Page) => page.evaluate(
  () => (window as unknown as { checkUnavailableSeen: boolean }).checkUnavailableSeen,
);

test("pages Evidence, opens off-page checks by URL, and falls back to the newest page on malformed or refused cursors", async ({ page }) => {
  const requests = await openWorkspace(page);

  // 1. Pages Evidence a page at a time and keeps the page and the open check in the URL across reload.
  await page.goto("/?view=evidence");
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(checkRows(page).first()).toContainText("Change approval 0001");
  await expect(page.getByRole("heading", { name: "Change approval 0001", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Newest checks", exact: true })).toHaveCount(0);

  await page.getByRole("link", { name: "Older checks", exact: true }).click();
  await expect(checkRows(page).first()).toContainText(`Change approval ${String(MOCK_PAGE_SIZE + 1).padStart(4, "0")}`);
  await page.getByRole("link", { name: "Older checks", exact: true }).click();
  await expect(checkRows(page).first()).toContainText(`Change approval ${String(MOCK_PAGE_SIZE * 2 + 1).padStart(4, "0")}`);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("afterId") === checkId(MOCK_PAGE_SIZE * 2)
    && url.searchParams.has("afterCheckedAt"));

  const third = checkId(MOCK_PAGE_SIZE * 2 + 3);
  await checkRows(page).nth(2).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("check") === third && url.searchParams.has("afterId"));
  await expect(page.getByRole("heading", { name: `Change approval ${third.slice(-4)}`, exact: true })).toBeVisible();

  await page.reload();
  await expect(checkRows(page).first()).toContainText(`Change approval ${String(MOCK_PAGE_SIZE * 2 + 1).padStart(4, "0")}`);
  await expect(page.getByRole("heading", { name: `Change approval ${third.slice(-4)}`, exact: true })).toBeVisible();
  await expect(checkRows(page).nth(2)).toHaveAttribute("aria-current", "true");

  await page.getByRole("link", { name: "Newest checks", exact: true }).click();
  await expect(page).toHaveURL(/\/evidence$/);
  await expect(checkRows(page).first()).toContainText("Change approval 0001");

  const summaryReads = requests.filter((url) => url.pathname === "/api/check-summaries");
  expect(summaryReads.length).toBeGreaterThan(0);
  expect(summaryReads.every((url) => !url.searchParams.has("limit"))).toBe(true);
  expect(requests.some((url) => url.pathname === "/api/checks")).toBe(false);

  // 2. Opens a check by URL when it is not on the first page, and marks missing check IDs unavailable.
  const farId = checkId(900);
  await page.goto(`/?view=evidence&check=${farId}`);
  await expect(page.getByRole("heading", { name: "Change approval 0900", exact: true })).toBeVisible();
  await expect(page.getByText("Pull request 900 was approved before it merged.")).toBeVisible();
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(checkRows(page).first()).toContainText("Change approval 0001");
  await expect(page.getByRole("list", { name: "Checks", exact: true }).locator('[aria-current="true"]')).toHaveCount(0);
  expect(requests.some((url) => url.pathname === `/api/checks/${farId}`)).toBe(true);
  expect(requests.some((url) => url.pathname === "/api/checks")).toBe(false);

  await page.goto("/?view=evidence&check=check-9999");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();

  // 3. Malformed page cursor falls back to the newest page.
  await page.goto("/?view=evidence&afterId=check-0010&afterCheckedAt=not-a-date");
  await expect(checkRows(page).first()).toContainText("Change approval 0001");

  // 4. Server-refused page cursor falls back to the newest page and keeps the opened check in the URL.
  const reads: Array<string | null> = [];
  await unrouteChecks(page);
  await routeChecks(page, (route) => {
    const cursor = new URL(route.request().url()).searchParams.get("afterCheckedAt");
    reads.push(cursor);
    return cursor === "2026-12-03"
      ? route.fulfill({ status: 400, json: { error: "invalid_request" } })
      : route.fulfill({ json: { access: operator, checks: seeded } });
  });
  await page.goto("/?view=evidence&afterCheckedAt=2026-12-03&afterId=check-0010&check=check-0003");
  await expect(checkRows(page).first()).toContainText("Change approval 0001");
  await expect(page.getByRole("heading", { name: "Change approval 0003", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Could not load evidence" })).toHaveCount(0);
  await expect(page).toHaveURL((url) => !url.searchParams.has("afterCheckedAt") && !url.searchParams.has("afterId")
    && url.searchParams.get("check") === "check-0003");
  expect(reads).toEqual(["2026-12-03", null]);
});

test("reads only detail when switching checks, shows unavailable only on 404, and retries failed detail reads while keeping the list", async ({ page }) => {
  const requests: URL[] = [];
  page.on("request", (request) => {
    if (request.method() === "GET") requests.push(new URL(request.url()));
  });
  await evidenceDemo(page, 3);
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Change approval 0001", exact: true })).toBeVisible();
  const pageReads = () => requests.filter((url) => url.pathname === "/api/check-summaries").length;
  const readsBefore = pageReads();

  // 1. Opening another check reads only its detail and never says it is unavailable while loading.
  const second = checkId(2);
  const detail = await holdNext(page, (url) => url.pathname === `/api/checks/${second}`, (route) => route.fallback());
  await checkRows(page).nth(1).click();
  await detail.reached;
  await expect(page).toHaveURL((url) => url.searchParams.get("check") === second);
  await expect(checkRows(page)).toHaveCount(3);
  await expect(checkRows(page).nth(1)).toHaveAttribute("aria-current", "true");
  await expect(page.getByRole("heading", { name: "Check unavailable" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Change approval 0001", level: 2, exact: true })).toHaveCount(0);
  detail.release();

  await expect(page.getByRole("heading", { name: "Change approval 0002", level: 2, exact: true })).toBeVisible();
  expect(await checkUnavailableSeen(page)).toBe(false);
  expect(pageReads()).toBe(readsBefore);
  expect(requests.filter((url) => url.pathname === `/api/checks/${second}`)).toHaveLength(1);

  // 2. Says a check is unavailable only after the read of that check answers 404.
  const third = checkId(3);
  const missing = await holdNext(
    page,
    (url) => url.pathname === `/api/checks/${third}`,
    (route) => route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await checkRows(page).nth(2).click();
  await missing.reached;
  await expect(checkRows(page)).toHaveCount(3);
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toHaveCount(0);
  expect(await checkUnavailableSeen(page)).toBe(false);
  missing.release();

  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();

  // 3. Keeps the list and shows a localized detail error when reading another check fails, and Retry reads it again.
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Change approval 0001", level: 2, exact: true })).toBeVisible();

  let failing = true;
  await page.route(/\/api\/checks\/check-0002$/, (route) => failing
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fallback());
  await checkRows(page).nth(1).click();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(checkRows(page)).toHaveCount(3);
  await expect(checkRows(page).nth(1)).toHaveAttribute("aria-current", "true");
  await expect(page.getByRole("heading", { name: "Could not load check", level: 2, exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Check unavailable" })).toHaveCount(0);

  failing = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("heading", { name: "Change approval 0002", level: 2, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
});

/** Opens the create drawer on its evidence step; `onScopeStep` runs on the first step before Continue. */
async function openPicker(page: Page, onScopeStep?: () => Promise<void>) {
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  await routeEvidenceCandidates(page, operator, seeded.map(checkCandidate));
  await prepareCheckPicker(page, seeded.map((check) => check.id));
  await openEngagementDrawer(page);
  await fillEngagementScope(page);
  await onScopeStep?.();
  await continueToEvidence(page);
}

const pickerTable = (page: Page) => page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("table");
const pickerRows = (page: Page) => pickerTable(page).getByRole("checkbox", { name: /^Change approval/ });
const searchBox = (page: Page) => page.getByRole("searchbox", { name: "Search evidence" });
const loadMore = (page: Page) => page.getByRole("button", { name: "Load more evidence records" });

test("finds one of 1,000 checks by search in the engagement picker and pins it", async ({ page }) => {
  const searches: Array<string | null> = [];
  const created: Array<Record<string, unknown>> = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/audit-engagements/evidence-candidates") searches.push(url.searchParams.get("search"));
  });
  await page.route("**/api/checks/check-0777/review", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      role: operator.role,
      checkId: "check-0777",
      evidenceRevisionDigest: digest,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: seeded[776],
    },
  }));
  await openPicker(page, async () => {
    await page.getByRole("combobox", { name: /Lead reviewer/ }).click();
    await page.getByRole("option", { name: /Daniel Okafor/ }).click();
  });
  await page.route("**/api/audit-engagements*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      created.push(body);
      return route.fulfill({
        status: 201,
        json: engagementRecord({
          id: "engagement-1",
          workspaceId: operator.workspaceId,
          title: body.title,
          periodFrom: body.periodFrom,
          periodUntil: body.periodUntil,
          createdByMemberId: operator.memberId,
          accessStartsOn: body.accessStartsOn,
          accessEndsOn: body.accessEndsOn,
        }),
      });
    }
    return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
  });

  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await loadMore(page).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE * 2);

  await searchBox(page).pressSequentially("  0777 ");
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await searchBox(page).press("Enter");
  await expect(pickerRows(page)).toHaveCount(1);
  expect(searches).toEqual([null, null, "0777"]);

  await page.getByRole("button", { name: "Clear Search evidence" }).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  expect(searches).toEqual([null, null, "0777", null]);

  await searchBox(page).fill("0777");
  await searchBox(page).press("Enter");
  await expect(pickerRows(page)).toHaveCount(1);
  await pickerTable(page).getByRole("checkbox", { name: "Change approval 0777" }).check();
  await showTrayItems(page);
  await expect(page.getByLabel("Selected items").getByText("Change approval 0777", { exact: true })).toBeVisible();

  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("button", { name: "Create engagement" }).click();
  await expect(page.getByRole("dialog", { name: "Create audit engagement" })).toHaveCount(0);
  expect(created).toHaveLength(1);
  expect(created[0]?.selections).toEqual([{ kind: "check", checkId: "check-0777", evidenceRevisionDigest: digest }]);
});

const payments = (url: URL) => (
  url.pathname === "/api/audit-engagements/evidence-candidates" && url.searchParams.get("search") === "payments"
);

test("guards engagement picker Load more and search against in-flight and late responses", async ({ page }) => {
  await openPicker(page);
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(loadMore(page)).toBeVisible();

  // 1. Offers no Load more while a new search loads and never mixes the previous cursor into the new search.
  const reads: URL[] = [];
  page.on("request", (request) => reads.push(new URL(request.url())));
  const first = await holdNext(page, payments, (route) => route.fallback());
  await searchBox(page).fill("payments");
  await searchBox(page).press("Enter");
  await first.reached;
  await expect(loadMore(page)).toHaveCount(0);
  first.release();

  await expect(loadMore(page)).toBeVisible();
  await expect(pickerTable(page).getByRole("row").filter({ hasText: "northwind/mobile-app" })).toHaveCount(0);
  await loadMore(page).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE * 2);
  const paged = reads.filter((url) => url.pathname === "/api/audit-engagements/evidence-candidates" && url.searchParams.has("afterKey"));
  expect(paged.map((url) => [url.searchParams.get("search"), url.searchParams.get("afterKey")]))
    .toEqual([["payments", checkId(MOCK_PAGE_SIZE * 2)]]);

  // Reset back to unfiltered page 1 before testing overlapping search responses.
  await page.getByRole("button", { name: "Clear Search evidence" }).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(loadMore(page)).toBeVisible();

  // 2. Keeps the rows of the newest search when the answer of an older search arrives late.
  const older = await holdNext(page, payments, (route) => route.fallback());
  await searchBox(page).fill("payments");
  await searchBox(page).press("Enter");
  await older.reached;
  await searchBox(page).fill("mobile");
  await searchBox(page).press("Enter");
  await expect(loadMore(page)).toBeVisible();
  await expect(pickerTable(page).getByRole("row").filter({ hasText: "northwind/payments-api" })).toHaveCount(0);

  older.release();
  await older.done;
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(pickerTable(page).getByRole("row").filter({ hasText: "northwind/payments-api" })).toHaveCount(0);
  await loadMore(page).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await expect(pickerTable(page).getByRole("row").filter({ hasText: "northwind/payments-api" })).toHaveCount(0);

  // Reset back to unfiltered page 1 before testing a late Load more response.
  await page.getByRole("button", { name: "Clear Search evidence" }).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(loadMore(page)).toBeVisible();

  // 3. Drops a Load more answer that arrives after another search started.
  const more = await holdNext(
    page,
    (url) => url.pathname === "/api/audit-engagements/evidence-candidates" && url.searchParams.has("afterKey"),
    (route) => route.fallback(),
  );
  await loadMore(page).click();
  await more.reached;
  await searchBox(page).fill("0777");
  await searchBox(page).press("Enter");
  await expect(pickerRows(page)).toHaveCount(1);

  more.release();
  await more.done;
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(pickerRows(page)).toHaveCount(1);
  await expect(loadMore(page)).toHaveCount(0);
});

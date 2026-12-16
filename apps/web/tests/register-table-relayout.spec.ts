import { expect, test, type Locator, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { activityEvent, activityPath, omar, operator, priya } from "./support/activityMocks";
import { mockOperatorWorkspace } from "./support/headerViews";

type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

// Two days of events, so the Activity log shows two registers. The older day names an API token
// with one long unbroken word, wider than the column that holds the record (five sevenths of the register) at
// laptop width.
const longTokenName = "evidence_export_production_pipeline_token_for_the_quarterly_audit_handoff_package";
const events = [
  activityEvent("50", "control_revised", "2026-12-06T14:00:00Z", priya, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Production change approval",
  }),
  activityEvent("49", "signed_in", "2026-12-06T13:00:00Z", omar),
  activityEvent("48", "api_token_created", "2026-12-04T12:00:00Z", omar, {
    apiTokenName: longTokenName,
  }),
];

type TableLayout = {
  columns: number;
  sideways: boolean;
  clippedCells: number;
  splitWords: string[];
};

/** What the reader sees of one register: its columns, and whether anything is cut or split. */
function readLayout(table: Locator): Promise<TableLayout> {
  return table.evaluate((element) => {
    const visible = (node: Element) => node.getClientRects().length > 0;
    const firstRow = element.querySelector(":scope > tbody > tr");
    const scrollRegion = element.closest('[role="group"]');
    const cells = [...element.querySelectorAll<HTMLElement>(":scope > thead > tr > th, :scope > tbody > tr > td")].filter(visible);
    const splitWords: string[] = [];
    for (const cell of cells) {
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      for (let text = walker.nextNode() as Text | null; text; text = walker.nextNode() as Text | null) {
        for (const match of text.data.matchAll(/[^\s-]+/g)) {
          const range = document.createRange();
          const start = match.index ?? 0;
          range.setStart(text, start);
          range.setEnd(text, start + match[0].length);
          const lines = new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top)));
          if (lines.size > 1) splitWords.push(match[0]);
        }
      }
    }
    return {
      columns: firstRow ? [...firstRow.children].filter(visible).length : 0,
      sideways: scrollRegion ? scrollRegion.scrollWidth > scrollRegion.clientWidth : false,
      clippedCells: cells.filter((cell) => cell.scrollWidth > cell.clientWidth).length,
      splitWords,
    };
  });
}

async function toggleRail(page: Page, name: "Collapse sidebar" | "Expand sidebar") {
  const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await rail.getByRole("button", { name, exact: true }).click();
  const next = name === "Collapse sidebar" ? "Expand sidebar" : "Collapse sidebar";
  await expect(rail.getByRole("button", { name: next, exact: true })).toBeVisible();
}

const stacked: TableLayout = { columns: 1, sideways: false, clippedCells: 0, splitWords: [] };
const wide: TableLayout = { columns: 2, sideways: false, clippedCells: 0, splitWords: [] };

test("at 1024 px each Activity log register re-lays out on every rail toggle and never cuts a column or splits a word", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/settings/activity");
  const tables = page.getByRole("table", { name: /^Activity events on / });
  await expect(tables).toHaveCount(2);
  const [recent, older] = [tables.nth(0), tables.nth(1)];
  await expect(recent.locator("tbody tr")).toHaveCount(2);
  await expect(older).toContainText(longTokenName);

  // The Activity log is a page of its own beside the full rail: the recent day fits its two columns, the action over
  // its record and who did it and when, while the older day's long unbroken token does not fit and stays stacked.
  await expect.poll(() => readLayout(recent)).toEqual(wide);
  await expect(recent.getByRole("columnheader")).toHaveText(["Activity", "By and time"]);
  await expect.poll(() => readLayout(older)).toEqual(stacked);
  // The stacked list's one header still names the column for screen readers.
  await expect(older.getByRole("columnheader", { name: "Activity", exact: true })).toHaveCount(1);

  // Collapsing the rail widens the box to the 960 px column, so the older day's token fits and it takes two columns.
  await toggleRail(page, "Collapse sidebar");
  await expect.poll(() => readLayout(recent)).toEqual(wide);
  await expect.poll(() => readLayout(older)).toEqual(wide);

  // Expanding the rail again, with no reload: the older day stacks again, and so on for every toggle.
  await toggleRail(page, "Expand sidebar");
  await expect.poll(() => readLayout(recent)).toEqual(wide);
  await expect.poll(() => readLayout(older)).toEqual(stacked);
  await toggleRail(page, "Collapse sidebar");
  await expect.poll(() => readLayout(older)).toEqual(wide);
  await toggleRail(page, "Expand sidebar");
  await expect.poll(() => readLayout(older)).toEqual(stacked);
});

test("at 1024 px an Activity log register keeps following the rail after its pagination goes away", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  // One day whose long token stacks the register beside the full rail and fits once the rail is collapsed.
  const oneDay = [events[0], { ...events[2], recordedAt: "2026-12-06T12:00:00Z" }];
  await page.route(activityPath, (route) => {
    const searched = new URL(route.request().url()).searchParams.has("q");
    return route.fulfill({ json: { access: operator, events: oneDay, nextBefore: searched ? null : "48" } });
  });

  await page.goto("/settings/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  const pages = page.getByRole("navigation", { name: "Activity pages", exact: true });
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect(pages).toBeVisible();
  await expect.poll(() => readLayout(table)).toEqual(stacked);

  // A search that fits one page takes the pagination away from under the register, which stays on screen.
  await page.getByRole("searchbox", { name: "Search activity" }).fill("Omar");
  await expect(pages).toHaveCount(0);
  await expect.poll(() => readLayout(table)).toEqual(stacked);

  await toggleRail(page, "Collapse sidebar");
  await expect.poll(() => readLayout(table)).toEqual(wide);
  await toggleRail(page, "Expand sidebar");
  await expect.poll(() => readLayout(table)).toEqual(stacked);
});

test("at 1440 px /tests keeps one column of rows while active frameworks load and narrow the Supports fact", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await mockOperatorWorkspace(page);

  const soc2 = { framework: "aicpa-soc2-security", frameworkName: "SOC 2 Security (Common Criteria)", edition: "2017" };
  const inactive = { framework: "iso-iec-27001", frameworkName: "ISO/IEC 27001", edition: "2022" };
  const entry: TestCatalogEntry = {
    ruleId: "github.change-approval",
    title: "Change approval",
    provider: "github",
    version: "github.change-approval@1",
    permissions: ["pull_requests:read"],
    resourceScope: "Merged pull requests.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [
      { ...soc2, identifier: "CC8.1", title: "Authorising and testing changes" },
      // Before active frameworks load, inactive requirements render in Supports and overflow the wide column.
      {
        ...inactive,
        identifier: "UNBROKEN_INACTIVE_REQUIREMENT_IDENTIFIER_THAT_OVERFLOWS_SUPPORTS_COLUMN",
        title: "Change management",
      },
    ],
    howToFix: "Require an approving review before merge.",
    versions: [{
      version: "github.change-approval@1",
      checks: "Every merged pull request was independently approved.",
      passesWhen: "Approved before merge.",
      failsWhen: "Merged without approval.",
      insufficientWhen: "Reviews could not be read.",
    }],
    connectorHealth: "configured",
    state: "run",
    scopes: [{
      targetId: "77",
      targetName: "northwind/payments-api",
      result: "passed",
      ruleVersion: "github.change-approval@1",
      versionKnown: true,
      checkId: "chk-1",
      checkedAt: "2026-12-06T09:00:00Z",
      coverage: "complete",
      coverageReasons: [],
      runReason: null,
      lastCompleteRunAt: "2026-12-06T09:00:00Z",
    }],
  };

  let releasePacks!: () => void;
  const packsGate = new Promise<void>((resolve) => {
    releasePacks = resolve;
  });

  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [entry], unknown: [] } }),
  );
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [], total: 0 } }),
  );
  const activeSoc2: components["schemas"]["PackSummary"] = {
    origin: "shipped",
    framework: soc2.framework,
    edition: soc2.edition,
    name: soc2.frameworkName,
    active: true,
    requirementCount: 1,
    mappedRequirementCount: 1,
    sourceNote: "Bundled starter pack",
    licenceNote: "Reference only",
    activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T00:00:00Z" },
    recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T00:00:00Z" },
    readiness: null,
  };
  await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
    await packsGate;
    await route.fulfill({
      json: {
        access: operator,
        packs: [activeSoc2],
        nextBefore: null,
      },
    });
  });

  await page.goto("/tests");
  const table = page.getByRole("table", { name: "Passed", exact: true });
  await expect(table.locator("tbody tr")).toHaveCount(1);
  // While framework-packs is still pending, the long inactive code sits in the row's one meta line, which never
  // pushes the list sideways.
  await expect(table).toContainText("UNBROKEN_INACTIVE_REQUIREMENT_IDENTIFIER");
  await expect.poll(async () => {
    const { columns, sideways } = await readLayout(table);
    return { columns, sideways };
  }).toEqual({ columns: 1, sideways: false });

  // Resolving framework-packs narrows the Supports fact to the active framework's code at the same width.
  releasePacks();
  await expect(table).not.toContainText("UNBROKEN_INACTIVE_REQUIREMENT_IDENTIFIER");
  await expect(table).toContainText("CC8.1");
  await expect.poll(async () => {
    const { columns, sideways } = await readLayout(table);
    return { columns, sideways };
  }).toEqual({ columns: 1, sideways: false });
});

test("at 1024 px a stacked Activity log register whose rows changed while focus was in it goes wide once focus leaves", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  // One day whose long token stacks the register beside the full rail.
  let oneDay = [events[0], { ...events[2], recordedAt: "2026-12-06T12:00:00Z" }];
  await page.route(activityPath, (route) =>
    route.fulfill({ json: { access: operator, events: oneDay, nextBefore: null } }));

  await page.goto("/settings/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect.poll(() => readLayout(table)).toEqual(stacked);

  // The rows are read again while focus is on a link in them, and the token now fits the wide record column. The
  // register keeps its rows while it holds focus, so the focused link stays where it is.
  const link = table.getByRole("link").first();
  await link.focus();
  oneDay = [events[0], activityEvent("48", "api_token_created", "2026-12-06T12:00:00Z", omar, { apiTokenName: "audit-export" })];
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect(table).toContainText("audit-export");
  await expect(link).toBeFocused();
  expect(await readLayout(table)).toEqual(stacked);

  // Focus leaving the register is enough for it to try the wide table again, with nothing else rendering.
  await page.getByRole("searchbox", { name: "Search activity" }).focus();
  await expect.poll(() => readLayout(table)).toEqual(wide);
});

test("at 1024 px a stacked register checks its columns again once a web font finishes loading", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  const oneDay = [events[0], { ...events[2], recordedAt: "2026-12-06T12:00:00Z" }];
  await page.route(activityPath, (route) =>
    route.fulfill({ json: { access: operator, events: oneDay, nextBefore: null } }));

  await page.goto("/settings/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect.poll(() => readLayout(table)).toEqual(stacked);

  // A narrower face arrives (here: smaller text in the cells), so the long token would now fit the record column.
  // The box keeps its width, so nothing but the font load tells the register to measure again.
  await page.addStyleTag({ content: "table[aria-label='Activity events'] td * { font-size: 6px !important; }" });
  await page.waitForTimeout(300);
  expect(await readLayout(table)).toEqual(stacked);
  await page.evaluate(() => document.fonts.dispatchEvent(new Event("loadingdone")));
  await expect.poll(() => readLayout(table)).toEqual(wide);
});

test("a stacked register's hidden header row takes no height and still names its column", { tag: "@webkit" }, async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/settings/activity");
  const older = page.getByRole("table", { name: /^Activity events on / }).nth(1);
  await expect.poll(() => readLayout(older)).toEqual(stacked);
  const header = older.getByRole("columnheader", { name: "Activity", exact: true });
  await expect(header).toHaveCount(1);
  // The name sits in a visually hidden span, not in zero-size text, so screen readers that skip such text read it.
  expect(await header.evaluate((cell) => getComputedStyle(cell).fontSize)).not.toBe("0px");
  expect((await older.locator("thead tr").boundingBox())?.height ?? 99).toBeLessThanOrEqual(1);
});

test("a stacked register tries its columns again once a window being dragged wider stops, not at every step", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  const oneDay = [events[0], { ...events[2], recordedAt: "2026-12-06T12:00:00Z" }];
  await page.route(activityPath, (route) =>
    route.fulfill({ json: { access: operator, events: oneDay, nextBefore: null } }));

  await page.goto("/settings/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect.poll(() => readLayout(table)).toEqual(stacked);

  // Count every time the header row changes between the stacked and the wide columns.
  await table.evaluate((element) => {
    const win = window as typeof window & { headerSwaps?: number };
    win.headerSwaps = 0;
    new MutationObserver(() => { win.headerSwaps = (win.headerSwaps ?? 0) + 1; })
      .observe(element.querySelector("thead") ?? element, { childList: true, subtree: true });
  });
  // Ten steps of 4 px, faster than the register settles; the long token still does not fit at the end.
  for (let step = 1; step <= 10; step += 1) {
    await page.setViewportSize({ width: 1024 + step * 4, height: 768 });
  }
  await page.waitForTimeout(500);
  await expect.poll(() => readLayout(table)).toEqual(stacked);
  const swaps = await page.evaluate(() => (window as typeof window & { headerSwaps?: number }).headerSwaps ?? 0);
  // At most one try after the drag (wide, then stacked again), not one per step.
  expect(swaps).toBeLessThanOrEqual(4);
});

test("while a stackable register shows columns, no text in it may break inside a word, except a machine value at its separators", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/settings/activity");
  const recent = page.getByRole("table", { name: /^Activity events on / }).first();
  await expect.poll(() => readLayout(recent)).toEqual(wide);

  // A text box that may break anywhere also gives its column a one-letter minimum width, so the register would keep
  // its columns and cut a word in two where it should stack instead.
  const breaksAnywhere = await recent.evaluate((table) =>
    [...table.querySelectorAll<HTMLElement>("th *, td *")]
      .filter((element) => !element.closest(".oc-break-at-separators") && !element.querySelector(".oc-break-at-separators"))
      .filter((element) => element.textContent?.trim())
      .filter((element) => ["anywhere", "break-word"].includes(getComputedStyle(element).overflowWrap))
      .map((element) => `${element.className || element.tagName}: ${element.textContent!.trim().slice(0, 30)}`));
  expect(breaksAnywhere).toEqual([]);
});

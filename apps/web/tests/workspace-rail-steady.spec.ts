import { expect, test, type Page, type Route } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import type { WorkspaceAccess } from "../src/api";
import { AUDITS_VIEW_ORDER } from "../src/audits/sections";
import { CONNECTOR_OVERVIEW_ITEMS, PROVIDER_VIEW } from "../src/connectors/sections";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { matchInnerSidebarShell } from "../src/routes/innerSidebarRoutes";
import { viewPaths } from "../src/routes/paths";
import type { WorkspaceView } from "../src/workspace-session/types";
import { connector, routeInventory } from "./support/connectorInventory";
import { mockOperatorWorkspace, operator as northwindOperator } from "./support/headerViews";
import { person } from "./support/people";

type ExampleRoster = components["schemas"]["ExampleRoster"];
type PackSummary = components["schemas"]["PackSummary"];

const operator: WorkspaceAccess = {
  workspaceId: "approval-example",
  memberId: "example-operator",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

const roster: ExampleRoster = {
  readOnly: false,
  workspaceId: operator.workspaceId,
  members: [{ memberId: operator.memberId, displayName: "Priya Shah", role: "operator" }],
};

const gdpr: PackSummary = {
  origin: "shipped",
  framework: "eu-gdpr",
  edition: "2016-679",
  name: "GDPR",
  requirementCount: 12,
  mappedRequirementCount: 0,
  active: true,
  activation: null,
  recorded: null,
  readiness: null,
  licenceNote: "",
  sourceNote: "",
};

/**
 * The framework packs (which decide Privacy) and the example roster (which decides the account row) answer only when
 * the test releases them, the way a real server answers after the shell's first paint.
 */
async function routeWorkspace(page: Page) {
  let release = () => {};
  const gate = { held: Promise.resolve() };
  const hold = () => {
    gate.held = new Promise<void>((resolve) => {
      release = resolve;
    });
  };
  const afterRelease = (answer: (route: Route) => Promise<void>) => async (route: Route) => {
    await gate.held;
    await answer(route);
  };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, afterRelease((route) =>
    route.fulfill({ json: { access: operator, packs: [gdpr], nextBefore: null } })));
  await page.route("**/api/example/roster", afterRelease((route) => route.fulfill({ json: roster })));
  return { hold, release: () => release() };
}

const rail = (page: Page) => page.getByRole("navigation", { name: "Workspace navigation" });
const railItem = (page: Page, name: string) => rail(page).getByRole("link", { name, exact: true });

/**
 * Records the rail as drawn in each frame of a page load: every copy of it in the page with its width, every item's
 * name and box, and the account row's top edge. A frame is kept only when it differs from the one before, so a rail
 * that holds still leaves one entry.
 */
async function recordRailFrames(page: Page) {
  await page.addInitScript(() => {
    const frames: string[] = [];
    Object.assign(window, { railFrames: frames });
    const sample = () => {
      const navs = [...document.querySelectorAll('nav[aria-label="Workspace navigation"]')].map((nav) => {
        const items = [...nav.querySelectorAll<HTMLElement>(".workspace-sidebar-link")].map((item) => {
          const box = item.getBoundingClientRect();
          const name = item.getAttribute("aria-label") || item.textContent?.trim() || "";
          return `${name} at ${Math.round(box.left)},${Math.round(box.top)}, ${Math.round(box.width)} wide`;
        });
        const account = nav.querySelector(".oc-account-trigger, .oc-account-trigger-collapsed");
        return [
          `rail ${Math.round(nav.getBoundingClientRect().width)} wide`,
          ...items,
          `account row at ${account ? Math.round(account.getBoundingClientRect().top) : "none"}`,
        ].join("\n");
      });
      const frame = navs.join("\n\n");
      if (navs.length > 0 && frames.at(-1) !== frame) frames.push(frame);
      requestAnimationFrame(sample);
    };
    requestAnimationFrame(sample);
  });
}

const railFrames = (page: Page) => page.evaluate(() => (window as unknown as { railFrames: string[] }).railFrames);

const cases = [
  { width: 1440, height: 900, collapsed: false },
  { width: 1280, height: 720, collapsed: false },
  { width: 1440, height: 900, collapsed: true },
];

for (const { width, height, collapsed } of cases) {
  const railState = collapsed ? "collapsed rail" : "rail";
  test(`at ${width} × ${height} the ${railState} holds still while it loads and every item takes its own click`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    if (collapsed) {
      await page.addInitScript(() => window.localStorage.setItem("open-compliance.rail-collapsed", "true"));
    }
    const reads = await routeWorkspace(page);
    await recordRailFrames(page);

    // The first visit on this device learns which rail the member settles on.
    await page.goto("/my-work");
    await expect(railItem(page, "Privacy")).toBeVisible();
    await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();

    // A full load draws that rail before the packs and the roster answer, and nothing moves once they do.
    reads.hold();
    await page.reload();
    await expect(railItem(page, "My work")).toBeVisible();
    const answered = Promise.all([
      page.waitForResponse(/\/api\/framework-packs(?:\?|$)/),
      page.waitForResponse("**/api/example/roster"),
    ]);
    reads.release();
    await answered;
    await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();
    await expect(railItem(page, "Privacy")).toBeVisible();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const frames = await railFrames(page);
    expect(frames, "the rail in every frame from the first paint to the settled page").toEqual([frames[0]]);
    const items = await rail(page).locator(".workspace-sidebar-link")
      .evaluateAll((links) => links.map((link) => link.getAttribute("aria-label") || link.textContent?.trim() || ""));
    expect(items).toContain("Trust Center");

    // Every item, scrolled to as a person would scroll the rail, is the element under its own centre and takes
    // the click aimed there. Clicks are recorded and kept on this page, so no other page's reads are involved.
    await page.evaluate(() => {
      const clicks: string[] = [];
      Object.assign(window, { railClicks: clicks });
      window.addEventListener("click", (event) => {
        const link = event.target instanceof Element ? event.target.closest<HTMLElement>(".workspace-sidebar-link") : null;
        clicks.push(link ? link.getAttribute("aria-label") || link.textContent?.trim() || "" : "");
        event.preventDefault();
      }, { capture: true });
    });
    for (const [index, name] of items.entries()) {
      const centre = await railItem(page, name).evaluate((element) => {
        element.scrollIntoView({ block: "nearest" });
        const box = element.getBoundingClientRect();
        const x = box.left + box.width / 2;
        const y = box.top + box.height / 2;
        const hit = document.elementFromPoint(x, y);
        return { x, y, hitsItself: element.contains(hit), hit: hit?.textContent?.trim().slice(0, 40) ?? "nothing" };
      });
      expect(centre.hitsItself, `the point at ${name}'s centre is ${name}, not "${centre.hit}"`).toBe(true);
      await page.mouse.click(centre.x, centre.y);
      await expect.poll(() => page.evaluate((count) => (window as unknown as { railClicks: string[] }).railClicks.slice(count), index))
        .toEqual([name]);
    }
  });
}

test("on a fresh device the first full load draws the settled rail and account row in one paint", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const reads = await routeWorkspace(page);
  await recordRailFrames(page);

  reads.hold();
  const packsSeen = page.waitForRequest(/\/api\/framework-packs(?:\?|$)/);
  const rosterSeen = page.waitForRequest("**/api/example/roster");
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  await Promise.all([packsSeen, rosterSeen]);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

  const answered = Promise.all([
    page.waitForResponse(/\/api\/framework-packs(?:\?|$)/),
    page.waitForResponse("**/api/example/roster"),
  ]);
  reads.release();
  await answered;

  await expect(railItem(page, "Privacy")).toBeVisible();
  await expect(railItem(page, "Trust Center")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

  // Every frame that drew rail links must already be the final settled rail and account row.
  const populatedFrames = (await railFrames(page)).filter((frame) => frame.includes("My work at "));
  expect(populatedFrames.length).toBeGreaterThan(0);
  expect(populatedFrames, "populated rail frames on a fresh device").toEqual([populatedFrames[0]]);
  expect(populatedFrames[0]).toContain("Privacy at ");
  expect(populatedFrames[0]).toContain("Trust Center at ");
  expect(populatedFrames[0]).not.toContain("account row at none");
});

test("on a fresh device /frameworks?tab=applicability and /frameworks?pack=invalid settle the rail and account menu", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await routeWorkspace(page);
  await page.route(/\/api\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [], nextBefore: null } }),
  );

  await page.addInitScript(() => window.localStorage.clear());
  for (const path of ["/frameworks?tab=applicability", "/frameworks?pack=invalid"] as const) {
    await page.goto(path);
    await expect(railItem(page, "Privacy")).toBeVisible();
    await expect(railItem(page, "Settings")).toBeVisible();
    const accountTrigger = page.getByRole("button", { name: /^Priya Shah/ });
    await expect(accountTrigger).toBeVisible();
    await accountTrigger.click();
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
  }
});

test("switching to an uncached role removes stale rail overflow attributes while the rail skeleton shows", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  const secondOperator: WorkspaceAccess = {
    ...operator,
    memberId: "example-operator-2",
  };
  let activeAccess = operator;
  let holdNextReads = false;
  let releaseNext = () => {};
  const nextGate = () => new Promise<void>((resolve) => {
    releaseNext = resolve;
  });
  let gatePromise = Promise.resolve();

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: activeAccess, policies: [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: activeAccess, required: [], nextAfter: null } }),
  );
  await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
    if (holdNextReads) await gatePromise;
    return route.fulfill({ json: { access: activeAccess, packs: [gdpr], nextBefore: null } });
  });
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));

  await page.goto("/my-work");
  const nav = rail(page);
  await expect(railItem(page, "Privacy")).toBeVisible();
  await expect.poll(() => nav.getAttribute("data-oc-rail-overflow-bottom")).toBe("true");

  // Trigger an in-place SPA session scope change to an uncached member so RailSelectedItemAligner
  // unmounts while the same nav.workspace-sidebar element remains mounted.
  activeAccess = secondOperator;
  holdNextReads = true;
  gatePromise = nextGate();
  await railItem(page, "Policies").click();

  // While the uncached member's rail skeleton is mounted, stale overflow attributes must be cleared.
  await expect(nav.locator(".workspace-rail-skeleton")).toBeVisible();
  await expect.poll(async () => ({
    overflowTop: await nav.getAttribute("data-oc-rail-overflow-top"),
    overflowBottom: await nav.getAttribute("data-oc-rail-overflow-bottom"),
  })).toEqual({ overflowTop: null, overflowBottom: null });

  releaseNext();
  await expect(railItem(page, "Privacy")).toBeVisible();
});

test("cold-loading Home, Frameworks, or Tests issues one GET /api/framework-packs and custom pack import refreshes the list", async ({ browser }) => {
  const customPack: PackSummary = {
    origin: "custom",
    framework: "northwind-security",
    edition: "2026",
    name: "Northwind security",
    requirementCount: 1,
    mappedRequirementCount: 0,
    active: true,
    activation: null,
    recorded: null,
    readiness: null,
    licenceNote: "Internal use",
    sourceNote: "Northwind security baseline",
  };

  async function openColdRoute(
    path: string,
    screenChunkPattern: RegExp,
    expectReady: (page: Page) => Promise<void>,
  ) {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    await mockOperatorWorkspace(page);
    let currentPacks: PackSummary[] = [gdpr];
    let packRequests = 0;

    // Never hold /api/framework-packs: let the shell's first request answer immediately while the
    // lazy screen chunk finishes right after the shell settles, exercising the real cold-load
    // ordering where a separate staleTime: 0 screen observer would fire a duplicate request.
    let releaseScreenChunk = () => {};
    const screenChunkGate = new Promise<void>((resolve) => {
      releaseScreenChunk = resolve;
    });
    await page.route(screenChunkPattern, async (route) => {
      await screenChunkGate;
      await route.continue();
    });
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => {
      packRequests += 1;
      return route.fulfill({ json: { access: northwindOperator, packs: currentPacks, nextBefore: null } });
    });

    const navigation = page.goto(path);
    try {
      await expect(railItem(page, "Privacy")).toBeVisible();
    } finally {
      releaseScreenChunk();
    }
    await navigation;
    await expectReady(page);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    expect(packRequests, `GET /api/framework-packs count on cold load of ${path}`).toBe(1);
    return {
      context,
      page,
      getPackRequests: () => packRequests,
      addPack: (pack: PackSummary) => {
        currentPacks = [...currentPacks, pack];
      },
    };
  }

  // Cold load of Home (/) makes exactly one /api/framework-packs request.
  const home = await openColdRoute("/", /OverviewScreen(?:-[^/]+)?\.(?:js|tsx)(?:\?|$)/, async (page) => {
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
    await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByText("GDPR", { exact: true })).toBeVisible();
  });
  await home.context.close();

  // Cold load of Tests (/tests) makes exactly one /api/framework-packs request.
  const testsRoute = await openColdRoute("/tests", /TestsScreen(?:-[^/]+)?\.(?:js|tsx)(?:\?|$)/, async (page) => {
    await expect(page.getByRole("heading", { level: 1, name: "Tests", exact: true })).toBeVisible();
  });
  await testsRoute.context.close();

  // Cold load of Frameworks (/frameworks) makes exactly one /api/framework-packs request.
  const frameworks = await openColdRoute("/frameworks", /FrameworksScreen(?:-[^/]+)?\.(?:js|tsx)(?:\?|$)/, async (page) => {
    await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();
    await expect(page.getByRole("table", { name: "Frameworks", exact: true }).getByRole("link", { name: "GDPR", exact: true })).toBeVisible();
  });

  // Importing a custom pack updates and invalidates packKeys.list(access) so both the new pack page
  // and returning to /frameworks show the imported pack immediately despite the shared staleTime.
  await frameworks.page.route("**/api/framework-packs/imports/preview", (route) =>
    route.fulfill({
      json: {
        access: northwindOperator,
        problems: [],
        framework: customPack.framework,
        edition: customPack.edition,
        name: customPack.name,
        requirements: [{ identifier: "NW-1", title: "Production change review", parent: null }],
        unchanged: false,
      },
    }),
  );
  await frameworks.page.route("**/api/framework-packs/imports", (route) => {
    frameworks.addPack(customPack);
    return route.fulfill({ json: { access: northwindOperator, pack: customPack } });
  });
  await frameworks.page.route("**/api/framework-packs/custom/northwind-security/2026/requirements*", (route) =>
    route.fulfill({
      json: {
        access: northwindOperator,
        pack: customPack,
        requirements: [],
        counts: { noControl: 0, mapped: 0 },
        unmappedCitations: [],
      },
    }),
  );
  await frameworks.page.route("**/api/framework-packs/custom/northwind-security/2026/readiness*", (route) =>
    route.fulfill({
      json: {
        access: northwindOperator,
        readiness: null,
        period: null,
        periods: [],
        evidencePeriods: [],
      },
    }),
  );

  await frameworks.page.getByRole("button", { name: "Import custom pack", exact: true }).click();
  const drawer = frameworks.page.getByRole("dialog", { name: "Import custom pack", exact: true });
  await drawer.getByRole("radio", { name: "Pack file (JSON)", exact: true }).check();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "northwind-security.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({ formatVersion: 2, framework: "northwind-security", requirements: [] })),
  });
  await drawer.getByRole("button", { name: "Check file", exact: true }).click();
  await drawer.getByRole("button", { name: "Import and activate", exact: true }).click();

  await expect(frameworks.page).toHaveURL(/\/frameworks\?pack=custom%2Fnorthwind-security%2F2026/);
  await expect(frameworks.page.getByRole("heading", { level: 1, name: "Northwind security", exact: true })).toBeVisible();
  await expect.poll(() => frameworks.getPackRequests()).toBeGreaterThanOrEqual(2);

  await railItem(frameworks.page, "Frameworks").click();
  await expect(frameworks.page).toHaveURL(/\/frameworks$/);
  await expect(
    frameworks.page.getByRole("table", { name: "Frameworks", exact: true }).getByRole("link", { name: "Northwind security", exact: true }),
  ).toBeVisible();
  await frameworks.context.close();
});

const scopeEntry: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"),
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: "priya-shah",
  revisedBy: person("priya-shah", "Priya Shah"),
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-12-01",
  retiredOn: null,
  linkedControls: 2,
  linkedRisks: 1,
};

/** The Program scope register with one entry whose peek opens, over the operator workspace. */
async function routeProgramScope(page: Page) {
  const access = northwindOperator;
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, entries: [scopeEntry], nextBefore: null } }));
  await page.route(/\/api\/program\/scope\/22\/revisions(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access,
        revisions: [{
          revision: 1,
          name: scopeEntry.name,
          description: scopeEntry.description,
          revisedAt: scopeEntry.revisedAt,
          revisedByMemberId: "priya-shah",
          revisedBy: scopeEntry.revisedBy,
        }],
        nextBefore: null,
      },
    }));
  await page.route(/\/api\/program\/scope\/22(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access,
        entry: scopeEntry,
        periods: [{
          id: "7",
          inScopeFrom: scopeEntry.inScopeFrom,
          enteredAt: scopeEntry.createdAt,
          enteredByMemberId: "priya-shah",
          enteredBy: scopeEntry.createdBy,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
        firstDayCorrections: [],
      },
    }));
}

/**
 * Records every Web Animation started on the page's column (the element beside the rail that holds `main`), on an
 * ancestor of `main`, on a direct child of `main`, or on a sibling the shell lays beside the column: the motion that
 * would glide the column, fade its content or carry a copy of it while the rail changes width.
 */
async function recordColumnMotion(page: Page) {
  await page.addInitScript(() => {
    const started: string[] = [];
    Object.assign(window, { columnMotion: started });
    const original = Element.prototype.animate;
    Element.prototype.animate = function animate(this: Element, ...args: Parameters<Element["animate"]>) {
      const main = document.querySelector('[role="main"]');
      const rail = document.querySelector('[aria-label="Workspace navigation"]');
      if (main && rail) {
        const parent = this.parentElement;
        const besideColumn = parent !== null && parent.contains(rail) && !this.contains(rail) && !rail.contains(this);
        if (this.contains(main) || parent === main || besideColumn) {
          const name = this === main ? "main" : `${this.tagName.toLowerCase()}.${[...this.classList].join(".")}`;
          started.push(`${location.pathname} ${name}`);
        }
      }
      return original.apply(this, args);
    };
  });
}

/** The rail's width, the column's box, and whether the point at the page heading's centre is that heading. */
async function shellGeometry(page: Page) {
  return page.evaluate(() => {
    const main = document.querySelector('[role="main"]');
    const rail = document.querySelector('[aria-label="Workspace navigation"]');
    const heading = document.querySelector('[role="main"] h1');
    if (!main || !rail || !heading) return null;
    let column: Element = main;
    while (column.parentElement && !column.parentElement.contains(rail)) column = column.parentElement;
    const railBox = rail.getBoundingClientRect();
    const columnBox = column.getBoundingClientRect();
    const headingBox = heading.getBoundingClientRect();
    const hit = document.elementFromPoint(headingBox.left + Math.min(headingBox.width / 2, 24), headingBox.top + headingBox.height / 2);
    return {
      rail: Math.round(railBox.width),
      column: `${Math.round(columnBox.left)},${Math.round(columnBox.top)} ${Math.round(columnBox.width)} wide`,
      headingTakesItsPoint: heading.contains(hit),
    };
  });
}

test("the rail keeps its width and the column its place and its clicks across every area, with no motion on the column", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await mockOperatorWorkspace(page);
  await routeProgramScope(page);
  await routeInventory(page, northwindOperator, () => [connector("github")]);
  await recordColumnMotion(page);

  await page.goto("/controls");
  const nav = rail(page);
  const heading = page.getByRole("main").getByRole("heading", { level: 1 });
  await expect(heading).toHaveText("Controls");
  const settled = await shellGeometry(page);
  expect(settled?.rail, "the rail at full width").toBeGreaterThan(64);
  expect(settled?.headingTakesItsPoint).toBe(true);
  const after = async (step: string) => {
    expect(await shellGeometry(page), `the shell after ${step}`).toEqual(settled);
  };

  // Settings opens as a dialog over the page: the rail and the column behind it stay where they were.
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  const sections = settings.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(sections).toBeVisible();
  await sections.getByRole("link", { name: "Program scope", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  await expect(heading).toHaveText("Program scope");
  await after("Settings, then Program scope");

  // The journey that left the column taking no clicks: a peek closes on Settings, Settings closes, then the rail goes Home.
  await page.getByRole("link", { name: scopeEntry.name, exact: true }).click();
  const peek = page.getByRole("dialog", { name: scopeEntry.name });
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(settings).toHaveCount(0);
  await expect(heading).toHaveText("Controls");
  await after("closing a peek on Program scope and closing Settings");
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(heading).toBeVisible();
  await after("going Home");

  for (const [item, url, title] of [
    ["Controls", /\/controls$/, "Controls"],
    ["Audits", /\/audits\/engagements$/, "Audits"],
    ["Connectors", /\/connectors$/, "Connectors"],
    ["Controls", /\/controls$/, "Controls"],
  ] as const) {
    await nav.getByRole("link", { name: item, exact: true }).click();
    await expect(page).toHaveURL(url);
    await expect(heading).toHaveText(title);
    await after(`going to ${item}`);
  }
  await page.getByRole("button", { name: "New control", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New control", exact: true });
  await expect(drawer).toBeVisible();

  const columnMotion = () => page.evaluate(() => (window as unknown as { columnMotion: string[] }).columnMotion);
  expect(await columnMotion(), "motion on the column").toEqual([]);

  // The same recorder sees the column glide when the rail itself changes width, on the member's own toggle.
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);
  await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
  await expect.poll(columnMotion, "motion on the column after the toggle").not.toEqual([]);
});

test("the member's own toggle alone collapses the rail, and it stays as they left it in every area and on a full load", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await mockOperatorWorkspace(page);
  await routeInventory(page, northwindOperator, () => [connector("github")]);
  await recordRailFrames(page);

  // A cold load of each area that used to fold the rail draws it at full width in every frame.
  for (const path of ["/settings", "/audits", "/connectors", "/github"]) {
    await page.goto(path);
    await expect(rail(page).getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const widths = new Set((await railFrames(page)).map((frame) => Number(frame.match(/^rail (\d+) wide/)?.[1] ?? 0)));
    expect([...widths], `rail widths while ${path} loads`).toHaveLength(1);
    expect([...widths][0], `rail width on ${path}`).toBeGreaterThan(64);
  }

  const nav = rail(page);
  await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
  expect(await page.evaluate(() => window.localStorage.getItem("open-compliance.rail-collapsed"))).toBe("true");
  for (const [item, url] of [["Controls", /\/controls$/], ["Audits", /\/audits\/engagements$/], ["Connectors", /\/connectors$/]] as const) {
    await nav.getByRole("link", { name: item, exact: true }).click();
    await expect(page).toHaveURL(url);
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
  }
  await page.reload();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

  await nav.getByRole("button", { name: "Expand sidebar", exact: true }).click();
  await nav.getByRole("link", { name: "Audits", exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();
  expect(await page.evaluate(() => window.localStorage.getItem("open-compliance.rail-collapsed"))).toBe("false");
});

test("in forced colours the current rail item and the current area tab keep a visible mark", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ forcedColors: "active" });
  await mockOperatorWorkspace(page);
  await routeInventory(page, northwindOperator, () => [connector("github")]);

  await page.goto("/connectors");
  const current = rail(page).locator('.workspace-sidebar-link[aria-current="page"]');
  await expect(current).toHaveAccessibleName("Connectors");
  const border = (locator: ReturnType<typeof rail>) => locator.evaluate((element) => {
    const style = getComputedStyle(element);
    return `${style.borderTopStyle} ${style.borderTopWidth}`;
  });
  expect(await border(current)).toMatch(/^solid [1-9]/);
  expect(await border(railItem(page, "Controls"))).not.toMatch(/^solid [1-9]/);

  const tab = page.getByRole("navigation", { name: "Connectors sections", exact: true }).getByRole("link", { name: "All connectors", exact: true });
  await expect(tab).toHaveAttribute("aria-current", "page");
  const underline = await tab.evaluate((element) => {
    const style = getComputedStyle(element, "::after");
    return `${style.borderBottomStyle} ${style.borderBottomWidth}`;
  });
  expect(underline).toMatch(/^solid [1-9]/);
});

test("no page hosts a section list beside it, and every Audits and Connectors view mounts its area shell", () => {
  const webRoot = fileURLToPath(new URL("..", import.meta.url));
  const srcRoot = join(webRoot, "src");
  const stripComments = (source: string) => source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  const findSectionListHosts = (dir: string, found: string[] = []): string[] => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const rel = `src/${relative(srcRoot, full).replaceAll("\\", "/")}`;
      if (entry.isDirectory()) {
        findSectionListHosts(full, found);
      } else if (entry.isFile() && /\.(tsx?|css)$/.test(entry.name)) {
        if (/\bInnerNavLayout\b|oc-inner-nav/.test(stripComments(readFileSync(full, "utf8")))) found.push(rel);
      }
    }
    return found.sort();
  };
  expect(findSectionListHosts(srcRoot)).toEqual([]);

  const outletSource = readFileSync(join(srcRoot, "routes/WorkspaceRouteOutlet.tsx"), "utf8");
  expect(outletSource).toContain("matchInnerSidebarShell(");
  const auditsViews = new Set<WorkspaceView>(AUDITS_VIEW_ORDER);
  const connectorViews = new Set<WorkspaceView>([...CONNECTOR_OVERVIEW_ITEMS.map((item) => item.view), ...Object.values(PROVIDER_VIEW)]);
  for (const view of Object.keys(viewPaths) as WorkspaceView[]) {
    const area = auditsViews.has(view) ? "audits" : connectorViews.has(view) ? "connectors" : undefined;
    expect(matchInnerSidebarShell(view)?.area, `area shell for ${view}`).toBe(area);
  }
});

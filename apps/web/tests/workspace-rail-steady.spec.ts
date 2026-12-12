import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { connector, routeInventory } from "./support/connectorInventory";
import { mockOperatorWorkspace, operator as northwindOperator } from "./support/headerViews";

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

test("the rail collapses to icons beside an inner sidebar, lets the toggle expand it, and restores on leaving", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);

  await page.goto("/controls");
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  const nav = rail(page);
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("navigation", { name: "Settings sections", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
  expect(await page.evaluate(() => window.localStorage.getItem("open-compliance.rail-collapsed"))).toBeNull();

  // The rail toggle still expands the rail while the inner sidebar is open.
  await nav.getByRole("button", { name: "Expand sidebar", exact: true }).click();
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  // Leaving the inner-sidebar area restores the user's expanded preference, and returning collapses again.
  await nav.getByRole("link", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("navigation", { name: "Settings sections", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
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

test("Connectors and /audits mount collapsed on render 1 and manual expand survives Connectors sub-navigation", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  await routeInventory(page, northwindOperator, () => [connector("github")]);
  await recordRailFrames(page);

  await page.goto("/connectors");
  const nav = rail(page);
  const innerNav = page.getByRole("navigation", { name: "Connectors navigation", exact: true });
  await expect(innerNav).toBeVisible();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
  const connectorsFrames = await railFrames(page);
  expect(connectorsFrames.length).toBeGreaterThan(0);
  expect(connectorsFrames.every((frame) => {
    const width = Number(frame.match(/^rail (\d+) wide/)?.[1] ?? 999);
    return width > 0 && width <= 64;
  }), `Connectors initial frames: ${connectorsFrames.join(" | ")}`).toBe(true);

  // Expanding the outer rail must persist when moving across Connectors inner-sidebar routes.
  await nav.getByRole("button", { name: "Expand sidebar", exact: true }).click();
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  await innerNav.getByRole("link", { name: "Connector coverage", exact: true }).click();
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
  await expect(page.getByRole("heading", { level: 1, name: "Connector coverage", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  await innerNav.getByRole("link", { name: "GitHub", exact: true }).click();
  await expect(page).toHaveURL(/\/github$/);
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  // Cold-loading /audits mounts collapsed on render 1 across the redirect to /audits/engagements.
  await page.goto("/audits");
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(page.getByRole("navigation", { name: "Audits sections", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
  const auditsFrames = await railFrames(page);
  expect(auditsFrames.length).toBeGreaterThan(0);
  expect(auditsFrames.every((frame) => {
    const width = Number(frame.match(/^rail (\d+) wide/)?.[1] ?? 999);
    return width > 0 && width <= 64;
  }), `/audits initial frames: ${auditsFrames.join(" | ")}`).toBe(true);
});

test("missing engagement and session-error fallback drop the inner-sidebar prediction so the rail stays expanded", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await mockOperatorWorkspace(page);
  await page.route(/\/api\/audit-engagements\/nonexistent(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  await page.goto("/audits/engagements?engagement=nonexistent");
  await expect(page.getByRole("heading", { level: 1, name: "Engagement unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Audit engagement sections", exact: true })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Audits sections", exact: true })).toHaveCount(0);
  const nav = rail(page);
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toHaveCount(0);

  // Navigating to a predicted inner-sidebar route when /api/session fails with 500 keeps the rail expanded.
  await page.goto("/controls");
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();

  await page.route("**/api/session", (route) => route.fulfill({ status: 500, json: { error: "internal_error" } }));
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { level: 2, name: "Could not verify workspace session", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toHaveCount(0);
});

test("switching to an uncached role removes stale rail overflow attributes while the rail skeleton shows", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  const secondOperator: WorkspaceAccess = {
    ...operator,
    memberId: "example-operator-2",
  };
  const twoMemberRoster: ExampleRoster = {
    workspaceId: operator.workspaceId,
    members: [
      { memberId: operator.memberId, displayName: "Priya Shah", role: "operator" },
      { memberId: secondOperator.memberId, displayName: "Nadia Benali", role: "operator" },
    ],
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
  await page.route("**/api/example/session", (route) => {
    activeAccess = secondOperator;
    holdNextReads = true;
    gatePromise = nextGate();
    return route.fulfill({ status: 204 });
  });
  await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
    if (holdNextReads) await gatePromise;
    return route.fulfill({ json: { access: activeAccess, packs: [gdpr], nextBefore: null } });
  });
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: twoMemberRoster }));

  await page.goto("/my-work");
  const nav = rail(page);
  await expect(railItem(page, "Privacy")).toBeVisible();
  await expect.poll(() => nav.getAttribute("data-oc-rail-overflow-bottom")).toBe("true");

  await page.getByRole("button", { name: /^Priya Shah/ }).click();
  await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
  await page.getByRole("menuitemradio", { name: /Nadia Benali/ }).click();

  // While the uncached member's rail skeleton is mounted, stale overflow attributes must be cleared.
  await expect(nav.locator(".workspace-rail-skeleton")).toBeVisible();
  await expect.poll(async () => ({
    overflowTop: await nav.getAttribute("data-oc-rail-overflow-top"),
    overflowBottom: await nav.getAttribute("data-oc-rail-overflow-bottom"),
  })).toEqual({ overflowTop: null, overflowBottom: null });

  releaseNext();
  await expect(railItem(page, "Privacy")).toBeVisible();
});

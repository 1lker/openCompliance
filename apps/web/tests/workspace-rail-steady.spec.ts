import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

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

/** Every rail item's name and top edge, and the account row's top edge, as drawn now. */
async function railPositions(page: Page) {
  return page.evaluate(() => {
    const nav = document.querySelector('nav[aria-label="Workspace navigation"]');
    const items = [...(nav?.querySelectorAll<HTMLElement>(".workspace-sidebar-link") ?? [])].map((item) => ({
      name: item.getAttribute("aria-label") || item.textContent?.trim() || "",
      top: Math.round(item.getBoundingClientRect().top),
    }));
    const account = nav?.querySelector<HTMLElement>(".oc-account-trigger, .oc-account-trigger-collapsed");
    return { items, accountTop: account ? Math.round(account.getBoundingClientRect().top) : null };
  });
}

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

    // The first visit on this device learns which rail the member settles on.
    await page.goto("/my-work");
    await expect(railItem(page, "Privacy")).toBeVisible();
    await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();

    // A full load draws that rail before the packs and the roster answer, and nothing moves once they do.
    reads.hold();
    await page.reload();
    await expect(railItem(page, "My work")).toBeVisible();
    const firstPaint = await railPositions(page);
    const answered = Promise.all([
      page.waitForResponse(/\/api\/framework-packs(?:\?|$)/),
      page.waitForResponse("**/api/example/roster"),
    ]);
    reads.release();
    await answered;
    await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();
    await expect(railItem(page, "Privacy")).toBeVisible();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const settled = await railPositions(page);
    expect(firstPaint).toEqual(settled);
    expect(settled.items.map((item) => item.name)).toContain("Trust Center");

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
    for (const [index, { name }] of settled.items.entries()) {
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

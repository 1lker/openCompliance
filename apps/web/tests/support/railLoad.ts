import type { Page, Route } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";

type ExampleRoster = components["schemas"]["ExampleRoster"];
type PackSummary = components["schemas"]["PackSummary"];

/** The example workspace's operator, whose rail shows Privacy once GDPR is active and the account row from the roster. */
export const railOperator: WorkspaceAccess = {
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

export const railRoster: ExampleRoster = {
  readOnly: false,
  workspaceId: railOperator.workspaceId,
  members: [{ memberId: railOperator.memberId, displayName: "Priya Shah", role: "operator" }],
};

export const railGdpr: PackSummary = {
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
export async function routeRailWorkspace(page: Page) {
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
  await page.route("**/api/session", (route) => route.fulfill({ json: railOperator }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, afterRelease((route) =>
    route.fulfill({ json: { access: railOperator, packs: [railGdpr], nextBefore: null } })));
  await page.route("**/api/example/roster", afterRelease((route) => route.fulfill({ json: railRoster })));
  return { hold, release: () => release() };
}

export const rail = (page: Page) => page.getByRole("navigation", { name: "Workspace navigation" });
export const railItem = (page: Page, name: string) => rail(page).getByRole("link", { name, exact: true });

/**
 * Records the rail as drawn in each frame of a page load: every copy of it in the page with its width, every rail icon's
 * and panel row's name and box, and the account row's top edge. A frame is kept only when it differs from the one
 * before, so a rail that holds still leaves one entry.
 */
export async function recordRailFrames(page: Page) {
  await page.addInitScript(() => {
    const frames: string[] = [];
    Object.assign(window, { railFrames: frames });
    const sample = () => {
      const navs = [...document.querySelectorAll('nav[aria-label="Workspace navigation"]')].map((nav) => {
        const items = [...nav.querySelectorAll<HTMLElement>(".oc-rail-btn, .oc-panel-link")].map((item) => {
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

export const railFrames = (page: Page) => page.evaluate(() => (window as unknown as { railFrames: string[] }).railFrames);

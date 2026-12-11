import { expect, test, type Page, type Request } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { homePath, viewPaths } from "../src/routes/paths";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

type Risk = components["schemas"]["ProgramRisk"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const riskPath = /\/api\/program\/risks(?:\?|$)/;
const priya = person("priya-shah", "Priya Shah");
const restoreRisk: Risk = {
  id: "29", title: "Restore job can miss its window", riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "priya-shah", ownerActive: true, owner: priya, scopeEntries: [], likelihood: "medium", impact: "high",
  treatment: null, exceptions: [], createdAt: "2026-12-01T10:11:12Z", createdByMemberId: "priya-shah", createdBy: priya,
  revision: 1, revisedAt: "2026-12-01T10:11:12Z", revisedByMemberId: "priya-shah", revisedBy: priya, acceptance: null,
  ownerAcceptance: null,
};
const vendorRisk: Risk = { ...restoreRisk, id: "17", title: "Payroll vendor loses access logs" };
// A screen's module: its source file on the dev server, its own chunk in a production build.
const riskRegisterScreenModule = /\/(?:src\/routes\/screens\/RiskRegisterScreen\.tsx|assets\/RiskRegisterScreen-[\w-]+\.js)(?:\?|$)/;

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

async function mockChecks(page: Page, access: WorkspaceAccess) {
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [],
  } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
}

function pageHeading(page: Page, name: string) {
  return page.getByRole("heading", { name, exact: true, level: 1 });
}

function signInHeading(page: Page, name: string) {
  return page.getByRole("heading", { name, exact: true });
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

/** Resolves once a screen's module and every script loading with it have arrived. */
function screenCodeLoaded(page: Page, screenModule: RegExp) {
  const loading = new Set<Request>();
  page.on("request", (request) => {
    if (request.resourceType() === "script") loading.add(request);
  });
  page.on("requestfinished", (request) => loading.delete(request));
  page.on("requestfailed", (request) => loading.delete(request));
  const screen = page.waitForResponse(screenModule);
  return async () => {
    await screen;
    await expect.poll(() => loading.size).toBe(0);
  };
}

async function countRiskReads(page: Page) {
  const reads = { count: 0 };
  await page.route(riskPath, (route) => {
    reads.count += 1;
    return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: null } });
  });
  return reads;
}

const allViewPaths = Object.entries(viewPaths);
const routeChunkCount = 6;
const routeChunkSize = Math.ceil(allViewPaths.length / routeChunkCount);

for (let chunk = 0; chunk < routeChunkCount; chunk += 1) {
  const slice = allViewPaths.slice(chunk * routeChunkSize, (chunk + 1) * routeChunkSize);
  test(`opens every workspace view at its own path (${chunk + 1}/${routeChunkCount})`, async ({ page }) => {
    await mockSession(page, () => undefined);
    for (const [view, path] of slice) {
      await page.goto(path, { waitUntil: "domcontentloaded" });
      // A view without a route is sent to the home path before the session read that draws this heading returns.
      await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
      // The overview's old path moves to Home, and ISO 27001's legacy path moves into Frameworks.
      const expected = view === "overview" ? homePath : view === "iso27001-isms" ? viewPaths.frameworks : path;
      expect(new URL(page.url()).pathname, `the ${view} view has no route at ${path}`).toBe(expected);
    }
  });
}

test("redirects a legacy view link to its path with every parameter and no extra history entry", async ({ page }) => {
  await mockSession(page, () => undefined);
  await page.goto("/risk-register");
  await expect(signInHeading(page, "Sign in to view the risk register")).toBeVisible();

  await page.goto("/?view=controls&control=701&revision=2");
  await expect(page).toHaveURL("/controls?control=701&revision=2");
  await page.goBack();
  await expect(page).toHaveURL("/risk-register");

  await page.goto("/?view=evidence&check=chk-1&revision=sha256%3Aabc&exception=41");
  await expect(page).toHaveURL("/evidence?check=chk-1&revision=sha256%3Aabc&exception=41");

  await page.goto("/missing-page?view=risk-register");
  await expect(page).toHaveURL("/risk-register");
  await expect(signInHeading(page, "Sign in to view the risk register")).toBeVisible();
});

test("handles /roadmap, which has no page any more, the way it handles any unknown path", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await mockSession(page, () => access);
  await mockChecks(page, operator);
  for (const member of [undefined, operator]) {
    access = member;
    const signedIn = member !== undefined;
    const landed: string[] = [];
    for (const path of ["/missing-page", "/roadmap"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
      expect(new URL(page.url()).pathname, `${path}, signed ${signedIn ? "in" : "out"}`).toBe(path);
      if (signedIn) {
        await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
        await expect(page).toHaveTitle(/^Page not found · /);
      }
      await expect(page.getByRole("heading", { name: "Roadmap" })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Roadmap" })).toHaveCount(0);
      landed.push((await page.getByRole("heading", { level: 1 }).first().textContent()) ?? "");
    }
    expect(landed[1], `/roadmap lands where /missing-page does, signed ${signedIn ? "in" : "out"}`).toBe(landed[0]);
  }
});

test("keeps the page and shows the route failure state when a screen's code fails to load", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockChecks(page, operator);
  await page.route(riskRegisterScreenModule, (route) => route.abort());
  await page.goto("/risk-register");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL("/risk-register");
  expect(await page.evaluate(() => (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming).type))
    .toBe("navigate");
});

test("leaves a screen whose code is still loading for the address the user opens", async ({ page }) => {
  await mockSession(page, () => undefined);
  await page.route(riskRegisterScreenModule, () => undefined);
  const screenRequested = page.waitForRequest(riskRegisterScreenModule);
  await page.goto("/risk-register", { waitUntil: "commit" });
  await screenRequested;
  await page.goto("/?view=controls&control=701&revision=2");
  await expect(page).toHaveURL("/controls?control=701&revision=2");
});

test("moves back and forward across routes without reloading the workspace", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page, () => reviewer);
  await mockChecks(page, reviewer);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: reviewer,
      asOf: "2026-12-03T09:15:00Z",
      dueSoonDays: 7,
      asked: ["engagement"],
      groups: {
        overdue: { total: 0, items: [], nextCursor: null },
        dueSoon: { total: 0, items: [], nextCursor: null },
        upcoming: { total: 0, items: [], nextCursor: null },
        waiting: { total: 0, items: [], nextCursor: null },
        noDate: { total: 0, items: [], nextCursor: null },
      },
    },
  }));
  let documentLoads = 0;
  page.on("load", () => {
    documentLoads += 1;
  });
  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  await expect(pageHeading(page, "My work")).toBeVisible();

  await (await openNavigation(page)).getByRole("link", { name: "Evidence", exact: true }).click();
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  await (await openNavigation(page)).getByRole("link", { name: "Tests", exact: true }).click();
  await expect(page).toHaveURL("/tests");
  await expect(pageHeading(page, "Tests")).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL("/my-work");
  await expect(pageHeading(page, "My work")).toBeVisible();
  await page.goForward();
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  expect(documentLoads).toBe(1);
});

test("shows the shared denied state when a role opens a route it cannot use", async ({ page }) => {
  await mockSession(page, () => reviewer);
  await mockChecks(page, reviewer);
  let riskReads = 0;
  await page.route(riskPath, (route) => {
    riskReads += 1;
    return route.fulfill({ json: { access: reviewer, risks: [restoreRisk], nextBefore: null } });
  });
  for (const path of ["/risk-register", "/controls", "/github", "/migrations", "/trust-center"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
  }
  expect(riskReads).toBe(0);
});

test("returns to sign-in when the session expires during a risk register query", async ({ page }) => {
  let access: WorkspaceAccess | undefined = operator;
  await mockSession(page, () => access);
  await page.route(riskPath, (route) => {
    if (new URL(route.request().url()).searchParams.has("before")) {
      access = undefined;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: restoreRisk.id } });
  });
  await page.goto("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);

  await page.getByRole("button", { name: "Load older risks", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view the risk register", exact: true })).toBeVisible();
  await expect(page.getByText(restoreRisk.title, { exact: true })).toHaveCount(0);
});

test("keeps the loaded risks under the failure banner and retries the older page", async ({ page }) => {
  await mockSession(page, () => operator);
  let olderAvailable = false;
  let olderReads = 0;
  await page.route(riskPath, (route) => {
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: restoreRisk.id } });
    }
    olderReads += 1;
    return olderAvailable
      ? route.fulfill({ json: { access: operator, risks: [vendorRisk], nextBefore: null } })
      : route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  await page.goto("/risk-register");
  const risks = page.getByRole("table", { name: "Recorded risks" });
  await expect(risks).toContainText(restoreRisk.title);

  await page.getByRole("button", { name: "Load older risks", exact: true }).click();
  const failure = page.getByRole("alert").filter({ hasText: "Could not load older risks." });
  await expect(failure).toBeVisible();
  await expect(risks).toContainText(restoreRisk.title);
  // A 503 is read once more on its own before the banner shows.
  expect(olderReads).toBe(2);

  olderAvailable = true;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(risks).toContainText(vendorRisk.title);
  await expect(risks).toContainText(restoreRisk.title);
  await expect(failure).toHaveCount(0);
});

test("lists the risks on a direct link when the session answers after the screen's code has loaded", async ({ page }) => {
  // The screen is ready before the session is, so it renders and starts its read in the same update that signs the member in.
  const codeLoaded = screenCodeLoaded(page, riskRegisterScreenModule);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", async (route) => {
    await codeLoaded();
    return route.fulfill({ json: operator });
  });
  const reads = await countRiskReads(page);
  await page.goto("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);
  expect(reads.count).toBe(1);
});

test("lists the risks when the risk register is opened from the navigation", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await mockChecks(page, operator);
  const reads = await countRiskReads(page);
  await page.goto("/");
  await expect(pageHeading(page, "Home")).toBeVisible();
  await (await openNavigation(page)).getByRole("link", { name: "Risks", exact: true }).click();
  await expect(page).toHaveURL("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);
  expect(reads.count).toBe(1);
});

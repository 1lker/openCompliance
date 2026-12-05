import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewer = { workspaceId: "northwind", memberId: "marcus-lindqvist", role: "reviewer" } as const satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } as const satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } as const satisfies WorkspaceAccess;
const externalRoles = [reviewer, tester, participant] as const;
const roleLabels = { operator: "Operator", reviewer: "Reviewer", tester: "Tester", participant: "Participant" } as const;
/** The list each external role's empty queue leads to. */
const roleLists = { reviewer: "/audit-engagements", tester: "/external-findings", participant: "/assigned-policies" } as const;
const roleListLabels = { reviewer: "Audit engagements", tester: "External findings", participant: "Assigned policies" } as const;

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

function emptyQueue(access: WorkspaceAccess): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00Z",
    dueSoonDays: 7,
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  };
}

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 6,
    passed: 6,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: "2026-12-03T09:00:00Z",
    recentChecks: [],
  };
}

type Reads = { overview: number; roadmap: number; myWork: number };

/** Answers every read a role's screens make; `signedIn` decides whether the session exists yet. */
async function routeWorkspace(page: Page, access: WorkspaceAccess, options: { signedIn?: boolean; oidc?: boolean } = {}) {
  const reads: Reads = { overview: 0, roadmap: 0, myWork: 0 };
  let signedIn = options.signedIn ?? true;
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", async (route) => {
    if (route.request().method() === "POST") {
      signedIn = true;
      await route.fulfill({ status: 204 });
      return;
    }
    await route.fulfill(signedIn ? { json: access } : { status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: options.oidc === true } }));
  await page.route("**/api/overview", (route) => {
    reads.overview += 1;
    return route.fulfill(signedIn ? { json: overviewFor(access) } : { status: 401, json: { error: "sign_in_required" } });
  });
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/my-work", (route) => {
    reads.myWork += 1;
    return route.fulfill({ json: emptyQueue(access) });
  });
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access, engagements: [], nextAfter: null } }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access, assignments: [], nextBefore: null } }));
  await page.route("**/roadmap.json", (route) => {
    reads.roadmap += 1;
    return route.fulfill({ json: { milestones: [] } });
  });
  await page.route("**/roadmap-live/progress.json", (route) => route.fulfill({ status: 404 }));
  return reads;
}

/** An operator's new workspace: no checks yet, a framework not yet active and GitHub not set up. */
async function routeNewWorkspace(page: Page) {
  await page.route("**/api/overview", (route) => route.fulfill({
    json: { ...overviewFor(operator), total: 0, passed: 0, repositoryCount: 0, latestCheckedAt: null },
  }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({
    json: {
      access: operator,
      packs: [{
        origin: "shipped", framework: "soc2", edition: "2017", name: "SOC 2", requirementCount: 61, mappedRequirementCount: 0,
        active: false, activation: null, recorded: null, licenceNote: "", sourceNote: "",
      }],
    },
  }));
  const member = { workspaceId: operator.workspaceId, memberId: operator.memberId };
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      ...member, configured: false, repository: null, scopeStatus: "not_configured", lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z", coverage: null, cadence: null, freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: { ...member, configured: false, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null },
  }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ json: { ...member, tasks: [], nextBefore: null } }));
}

function deniedState(page: Page) {
  return page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
}

function isCompact(page: Page) {
  return (page.viewportSize()?.width ?? 1440) < 1024;
}

async function openNavigation(page: Page): Promise<Locator> {
  if (!isCompact(page)) {
    const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(rail).toBeVisible();
    return rail;
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function closeNavigation(page: Page) {
  if (!isCompact(page)) return;
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Navigation", exact: true })).toBeHidden();
}

test.describe("each role starts on its own work", () => {
  for (const access of externalRoles) {
    test(`a ${access.role} signing in with a code lands on My work without reading Overview`, async ({ page }) => {
      const reads = await routeWorkspace(page, access, { signedIn: false });
      await page.goto("/");
      await page.getByLabel("Access code").fill("a".repeat(64));
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
      expect(reads.overview).toBe(0);
      await expect.poll(() => reads.myWork).toBeGreaterThan(0);
    });

  }

  for (const access of [tester, participant]) {
    test(`a signed-in ${access.role}, who has no Overview, opening the home path lands on My work`, async ({ page }) => {
      const reads = await routeWorkspace(page, access);
      await page.goto("/");
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
      expect(reads.overview).toBe(0);
    });
  }

  test("a signed-in reviewer opening the home path keeps the overview of recorded checks there", async ({ page }) => {
    const reads = await routeWorkspace(page, reviewer);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await expect(page).toHaveURL("/");
    expect(reads.overview).toBeGreaterThan(0);
  });

  test("an operator keeps landing on Home", async ({ page }) => {
    const reads = await routeWorkspace(page, operator);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    await expect(page).toHaveURL("/");
    expect(reads.overview).toBeGreaterThan(0);
  });

  test("a link to a specific view keeps that view", async ({ page }) => {
    await routeWorkspace(page, reviewer);
    await page.goto("/audit-engagements");
    await expect(page.getByRole("heading", { level: 1, name: "Audit engagements" })).toBeVisible();
    await expect(page).toHaveURL("/audit-engagements");
  });

  test("a reviewer who landed on My work still reaches Overview from the rail and from My work", async ({ page }) => {
    const reads = await routeWorkspace(page, reviewer, { signedIn: false });
    await page.goto("/");
    await page.getByLabel("Access code").fill("a".repeat(64));
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL("/my-work");
    const navigation = await openNavigation(page);
    await navigation.getByRole("link", { name: "Overview", exact: true }).click();
    await expect(page).toHaveURL("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await expect.poll(() => reads.overview).toBeGreaterThan(0);

    await page.goBack();
    await expect(page).toHaveURL("/my-work");
    await page.getByRole("link", { name: "Program overview", exact: true }).click();
    await expect(page).toHaveURL("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
  });
});

test.describe("one shell for every role", () => {
  for (const access of [operator, ...externalRoles]) {
    test(`a ${access.role} gets the rail with the role, Appearance, About and Sign out`, async ({ page }) => {
      await routeWorkspace(page, access);
      await page.goto("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
      const nav = await openNavigation(page);
      await expect(nav.getByText(roleLabels[access.role], { exact: true })).toBeVisible();
      await expect(nav.getByRole("button", { name: /Appearance/ })).toBeVisible();
      await expect(nav.getByRole("button", { name: "About" })).toBeVisible();
      await expect(nav.getByRole("button", { name: "Sign out" })).toBeVisible();
      await expect(nav.getByRole("link", { name: "My work", exact: true })).toHaveAttribute("href", "/my-work");
    });
  }

  for (const access of [operator, ...externalRoles]) {
    test(`a ${access.role}'s account row never shows the workspace ID, in the rail, the drawer or the collapsed rail`, async ({ page }) => {
      await routeWorkspace(page, access);
      await page.goto("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
      const nav = await openNavigation(page);
      await expect(nav.getByText(roleLabels[access.role], { exact: true })).toBeVisible();
      await expect(nav.getByText(access.workspaceId)).toHaveCount(0);
      if (isCompact(page)) return;
      await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
      const monogram = nav.locator(".workspace-collapsed-monogram");
      await expect(monogram).toBeVisible();
      await expect(monogram).toHaveAccessibleName(new RegExp(`^${roleLabels[access.role]}`));
      await expect(monogram).not.toHaveAccessibleName(new RegExp(access.workspaceId));
    });
  }

  test("the participant's navigation holds only their two views", async ({ page }) => {
    await routeWorkspace(page, participant);
    await page.goto("/my-work");
    const nav = await openNavigation(page);
    const links = nav.getByRole("link");
    await expect(nav.getByRole("link", { name: "Assigned policies", exact: true })).toHaveAttribute("href", "/assigned-policies");
    const labels = (await links.allInnerTexts()).map((text) => text.trim()).filter((text) => text !== "Open Compliance");
    expect(labels.sort()).toEqual(["Assigned policies", "My work"]);
  });
});

test.describe("navigation per role", () => {
  for (const access of externalRoles) {
    test(`a ${access.role} has no Roadmap entry and a direct request for it is denied with a link home`, async ({ page }) => {
      const reads = await routeWorkspace(page, access);
      await page.goto("/my-work");
      const nav = await openNavigation(page);
      await expect(nav.getByRole("link", { name: "My work", exact: true })).toBeVisible();
      await expect(nav.getByRole("link", { name: "Roadmap", exact: true })).toHaveCount(0);
      await closeNavigation(page);

      await page.goto("/roadmap");
      const denied = page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
      await expect(denied).toBeVisible();
      await expect(denied.getByRole("link")).toHaveAttribute("href", "/my-work");
      expect(reads.roadmap).toBe(0);
      await denied.getByRole("link").click();
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    });
  }

  test("a role opening another role's view by URL gets the denied state naming its start screen", async ({ page }) => {
    await routeWorkspace(page, participant);
    for (const path of ["/controls", "/evidence", "/audit-engagements", "/external-findings"]) {
      await page.goto(path);
      const denied = page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
      await expect(denied).toBeVisible();
      await expect(denied.getByRole("link")).toHaveAttribute("href", "/my-work");
      await expect(page).toHaveURL(path);
    }
  });

  test("on a phone the denied state's link stays on the line of its sentence", async ({ page }) => {
    // Below 40rem a control grows to the touch target; a link inside running text keeps its line (DESIGN.md 4.4).
    await page.setViewportSize({ width: 360, height: 800 });
    await routeWorkspace(page, reviewer);
    await page.goto("/roadmap");
    const link = deniedState(page).getByRole("link");
    await expect(link).toBeVisible();
    const { height, lineHeight } = await link.evaluate((element) => ({
      height: element.getBoundingClientRect().height,
      lineHeight: Number.parseFloat(getComputedStyle(element).lineHeight),
    }));
    expect(height).toBeLessThanOrEqual(lineHeight);
  });

  test("an operator still reaches Roadmap from the rail", async ({ page }) => {
    await routeWorkspace(page, operator);
    await page.goto("/");
    const nav = await openNavigation(page);
    await expect(nav.getByRole("link", { name: "Roadmap", exact: true })).toHaveAttribute("href", "/roadmap");
  });

  const outsideViews = { operator: "/assigned-policies", reviewer: "/controls", tester: "/evidence", participant: "/controls" } as const;
  for (const access of [operator, ...externalRoles]) {
    test(`a ${access.role}'s denied state names the start screen by the title it opens with`, async ({ page }) => {
      await routeWorkspace(page, access);
      await page.goto(outsideViews[access.role]);
      const denied = deniedState(page);
      await expect(denied).toBeVisible();
      if (access.role === "operator") await expect(denied).not.toContainText(/operator/i);
      const link = denied.getByRole("link");
      const named = await link.innerText();
      await link.click();
      await expect(page).not.toHaveURL(outsideViews[access.role]);
      const title = page.getByRole("heading", { level: 1 });
      await expect.poll(async () => named.includes(await title.innerText())).toBe(true);
    });
  }
});

test.describe("the denied state waits for the session", () => {
  async function returnToOutsideView(page: Page, path: string) {
    await page.goto(path);
    await expect(deniedState(page)).toBeVisible();
    await deniedState(page).getByRole("link").click();
    await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    return async () => {
      await page.goBack();
      await expect(page).toHaveURL(path);
    };
  }

  test("a reviewer back on a view outside their role sees it load, and the denied state only once the session answers", async ({ page }) => {
    await routeWorkspace(page, reviewer);
    const goBack = await returnToOutsideView(page, "/controls");
    let answer!: () => void;
    const answered = new Promise<void>((resolve) => { answer = resolve; });
    await page.route("**/api/session", async (route) => {
      await answered;
      await route.fulfill({ json: reviewer });
    });
    await goBack();
    await expect(page.getByRole("status").filter({ hasText: "Loading controls" })).toBeAttached();
    await expect(deniedState(page)).toHaveCount(0);
    answer();
    await expect(deniedState(page)).toBeVisible();
  });

  for (const failure of ["503", "network"] as const) {
    test(`a reviewer whose session read fails (${failure}) on such a view gets the failure with Retry, not the denied state`, async ({ page }) => {
      await routeWorkspace(page, reviewer);
      const goBack = await returnToOutsideView(page, "/controls");
      let failing = true;
      await page.route("**/api/session", (route) => !failing ? route.fulfill({ json: reviewer })
        : failure === "503" ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.abort("failed"));
      await goBack();
      const retry = page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
      await expect(retry).toBeVisible();
      await expect(deniedState(page)).toHaveCount(0);
      failing = false;
      await retry.click();
      await expect(deniedState(page)).toBeVisible();
    });
  }

  test("a reviewer back on Evidence's documents route, from the Evidence checks, sees it load before the denied state", async ({ page }) => {
    // The documents route and the checks share the view "evidence", but only the checks are a reviewer's.
    await routeWorkspace(page, reviewer);
    await page.goto("/evidence?section=documents");
    await expect(deniedState(page)).toBeVisible();
    const navigation = await openNavigation(page);
    await navigation.getByRole("link", { name: "Evidence", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
    await expect(deniedState(page)).toHaveCount(0);
    let answer!: () => void;
    const answered = new Promise<void>((resolve) => { answer = resolve; });
    await page.route("**/api/session", async (route) => {
      await answered;
      await route.fulfill({ json: reviewer });
    });
    await page.goBack();
    await expect(page).toHaveURL("/evidence?section=documents");
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeAttached();
    await expect(deniedState(page)).toHaveCount(0);
    answer();
    await expect(deniedState(page)).toBeVisible();
  });

  test("a participant back on a check view outside their role leaves the loading state for the denied state", async ({ page }) => {
    await routeWorkspace(page, participant);
    const goBack = await returnToOutsideView(page, "/evidence");
    await goBack();
    await expect(deniedState(page)).toBeVisible();
    await expect(deniedState(page).getByRole("link")).toHaveAttribute("href", "/my-work");
  });

  test("a reviewer switched to participant while on Evidence gets the denied state", async ({ page }) => {
    await routeWorkspace(page, reviewer);
    await page.goto("/evidence");
    await expect(page.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
    await expect(deniedState(page)).toHaveCount(0);
    await page.route("**/api/session", (route) => route.fulfill({ json: participant }));
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(deniedState(page)).toBeVisible();
    await expect(deniedState(page).getByRole("link")).toHaveAttribute("href", "/my-work");
  });
});

test.describe("empty start screens", () => {
  for (const access of externalRoles) {
    test(`a ${access.role} with nothing assigned gets one empty state with a next step`, async ({ page }) => {
      await routeWorkspace(page, access);
      await page.goto("/my-work");
      const main = page.getByRole("main");
      const empty = main.getByRole("heading", { level: 2 });
      await expect(empty).toHaveCount(1);
      await expect(main.getByRole("alert")).toHaveCount(0);
      const next = main.locator(`a[href="${roleLists[access.role]}"]`);
      await expect(next).toHaveCount(1);
      await next.click();
      await expect(page).toHaveURL(roleLists[access.role]);
    });
  }

  test("an operator in a new workspace gets its first steps on Home", async ({ page }) => {
    await routeWorkspace(page, operator);
    await routeNewWorkspace(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    const main = page.getByRole("main");
    await expect(main.getByRole("alert")).toHaveCount(0);
    const coverage = main.getByRole("region", { name: "Coverage", exact: true });
    const connect = coverage.locator('a[href="/github"]');
    const activate = coverage.locator('a[href="/frameworks"]');
    await expect(connect).toHaveCount(1);
    await expect(activate).toHaveCount(1);
    await activate.click();
    await expect(page).toHaveURL("/frameworks");
  });

  test("a participant with no assigned policies is sent on to My work", async ({ page }) => {
    await routeWorkspace(page, participant);
    await page.goto("/assigned-policies");
    await expect(page.getByRole("heading", { level: 1, name: "Assigned policies" })).toBeVisible();
    const main = page.getByRole("main");
    await expect(main.getByRole("alert")).toHaveCount(0);
    const next = main.locator('a[href="/my-work"]');
    await expect(next).toHaveCount(1);
    await next.click();
    await expect(page).toHaveURL("/my-work");
    await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  });
});

test.describe("sign-in explains how access is obtained", () => {
  for (const oidc of [false, true]) {
    test(`in ${oidc ? "identity-provider" : "access-code"} mode, with a reason on the disabled button`, async ({ page }) => {
      await routeWorkspace(page, reviewer, { signedIn: false, oidc });
      await page.goto("/");
      const form = page.locator("form");
      const field = oidc ? form.getByLabel("Workspace ID") : form.getByLabel("Access code");
      const submit = form.getByRole("button", { name: oidc ? "Continue with SSO" : "Sign in", exact: true });
      await expect(field).toBeVisible();
      // The form opens with how to get access, before its field.
      const guidance = form.locator("p").first();
      await expect(guidance).toBeVisible();
      expect((await guidance.innerText()).trim().length).toBeGreaterThan(0);
      expect(await guidance.evaluate((node, input) => Boolean(node.compareDocumentPosition(input!) & Node.DOCUMENT_POSITION_FOLLOWING),
        await field.elementHandle())).toBe(true);

      await expect(submit).toBeDisabled();
      const reasonId = await submit.getAttribute("aria-describedby");
      expect(reasonId).toBeTruthy();
      const reason = page.locator(`[id="${reasonId!.split(/\s+/)[0]}"]`);
      await expect(reason).toBeVisible();
      expect((await reason.innerText()).trim().length).toBeGreaterThan(0);

      await field.fill(oidc ? "northwind" : "a".repeat(64));
      await expect(submit).toBeEnabled();
      await expect(reason).toHaveCount(0);
      expect(await submit.getAttribute("aria-describedby")).toBeNull();
    });

    test(`in ${oidc ? "identity-provider" : "access-code"} mode, the reason sits with the disabled button, not between it and the field`, async ({ page }) => {
      await routeWorkspace(page, reviewer, { signedIn: false, oidc });
      await page.goto("/");
      const form = page.locator("form");
      const field = oidc ? form.getByLabel("Workspace ID") : form.getByLabel("Access code");
      const submit = form.getByRole("button", { name: oidc ? "Continue with SSO" : "Sign in", exact: true });
      await expect(submit).toBeDisabled();
      const reason = page.locator(`[id="${(await submit.getAttribute("aria-describedby"))!.split(/\s+/)[0]}"]`);
      await expect(reason).toBeVisible();
      await expect(field).toBeVisible();
      // The form's own gap between its blocks: from the guidance to the field that follows it.
      const blockGap = await form.locator("p").first().evaluate((guidance) =>
        guidance.nextElementSibling!.getBoundingClientRect().top - guidance.getBoundingClientRect().bottom);
      const [reasonBox, submitBox] = await Promise.all([reason.boundingBox(), submit.boundingBox()]);
      const reasonToSubmit = submitBox!.y - (reasonBox!.y + reasonBox!.height);
      expect(reasonToSubmit).toBeGreaterThanOrEqual(0);
      expect(reasonToSubmit).toBeLessThan(blockGap);
    });
  }
});

test.describe("start screens on a phone", () => {
  for (const access of externalRoles) {
    test(`a ${access.role} works the start screen through the drawer with the keyboard`, async ({ page }) => {
      test.skip(!isCompact(page), "The drawer replaces the rail below 1024 px.");
      await routeWorkspace(page, access);
      await page.goto("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
      const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
      await toggle.focus();
      await page.keyboard.press("Enter");
      const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
      await expect(drawer).toBeVisible();
      await expect.poll(() => drawer.evaluate((node) => node.contains(document.activeElement))).toBe(true);
      await page.keyboard.press("Escape");
      await expect(drawer).toBeHidden();
      await expect(toggle).toBeFocused();

      for (const [label, path] of [[roleListLabels[access.role], roleLists[access.role]], ["My work", "/my-work"]] as const) {
        await toggle.focus();
        await page.keyboard.press("Enter");
        await expect(drawer).toBeVisible();
        await drawer.getByRole("link", { name: label, exact: true }).focus();
        await page.keyboard.press("Enter");
        await expect(drawer).toBeHidden();
        await expect(page).toHaveURL(path);
        await expect.poll(() => page.evaluate(() => document.activeElement !== null && document.activeElement !== document.body)).toBe(true);
      }
      const next = page.getByRole("main").locator(`a[href="${roleLists[access.role]}"]`);
      await next.focus();
      await expect(next).toBeFocused();
      const { scrollWidth, clientWidth } = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
    });
  }
});

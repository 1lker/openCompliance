import { execFileSync } from "node:child_process";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { chooseSectionPicker } from "./support/sectionPicker";

const project = process.env.OPEN_COMPLIANCE_AUDIT_TEST_PROJECT;
const repoRoot = new URL("../../../", import.meta.url);

const sampleCheck: Check = {
  id: "check-in-window-1",
  title: "Alpha in-window passed check",
  description: "Synthetic check inside observation period.",
  repository: "sample/alpha-core",
  checkedAt: "2026-01-12T10:00:00Z",
  status: "passed",
  rule: "Independent review required before merge.",
  observations: [],
};

function buildOverview(access: WorkspaceAccess, checks: readonly Check[]): Overview {
  return {
    access,
    total: checks.length,
    passed: checks.filter((entry) => entry.status === "passed").length,
    failed: checks.filter((entry) => entry.status === "failed").length,
    insufficientEvidence: checks.filter((entry) => entry.status === "insufficient_evidence").length,
    tenantCount: 0, repositoryCount: new Set(checks.map((entry) => entry.repository)).size,
    latestCheckedAt: checks[0]?.checkedAt ?? null,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt, status }) => ({
      id,
      title,
      repository,
      checkedAt,
      status,
    })),
  };
}

function compose(service: string, command: string[]): string {
  if (!project || !/^[a-zA-Z0-9_-]+$/.test(project)) {
    throw new Error("An isolated Compose project is required");
  }
  return execFileSync("docker", ["compose", "-p", project, "exec", "-T", service, ...command], {
    cwd: repoRoot,
    encoding: "utf8",
  }).trim();
}

function issueCode(workspace: string, member: string, role: "operator" | "reviewer" | "tester"): string {
  const issued = compose("app", ["open-compliance-api", "issue-access", workspace, member, role]);
  if (!/^[0-9a-f]{64}$/.test(issued)) throw new Error("Expected one 64-hex access code");
  return issued;
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

async function expectZeroAxeViolations(page: Page) {
  const accessibility = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(accessibility.violations.map(({ id, nodes }) => ({ id, count: nodes.length }))).toEqual([]);
}

async function openNavigation(page: Page): Promise<Locator> {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  await expect(toggle).toBeVisible();
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function closeCompactNavigation(page: Page) {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) return;
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  if (await drawer.isVisible()) {
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
  }
}

async function expectRoleBadgeAndLinks(
  page: Page,
  workspaceId: string,
  roleLabel: string,
  expectedLinks: string[],
  forbiddenLinks: string[],
) {
  const nav = await openNavigation(page);
  await expect(nav.getByText(workspaceId, { exact: true })).toHaveCount(0);
  await expect(nav.getByText(roleLabel, { exact: true })).toBeVisible();
  for (const label of expectedLinks) {
    await expect(nav.getByRole("link", { name: label, exact: true })).toBeVisible();
  }
  for (const label of forbiddenLinks) {
    await expect(nav.getByRole("link", { name: label, exact: true })).toHaveCount(0);
  }
  await closeCompactNavigation(page);
}

test.describe("Mocked shell & role-scoped navigation", { tag: "@matrix" }, () => {
  test.skip(Boolean(project), "Run without Compose project for mocked shell verification.");

  test("the public rail shows only Overview and Evidence while protected sign-in supports engagements and findings", async ({ page }) => {
    // The public view has no session and reads the recorded checks without one; every protected view asks for a sign-in.
    let publicView = true;
    await page.route("**/api/overview", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await routeChecks(page, (route) => publicView
      ? route.fulfill({ json: { checks: [sampleCheck] } })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await page.route("**/api/session", (route) => publicView
      ? route.fulfill({ status: 404, json: { error: "not_found" } })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

    await page.goto("/evidence");
    await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();
    const publicNav = await openNavigation(page);
    for (const label of ["Overview", "Evidence"]) {
      await expect(publicNav.getByRole("link", { name: label, exact: true })).toBeVisible();
    }
    await expect(publicNav.getByRole("link", { name: "Roadmap", exact: true })).toHaveCount(0);
    await expect(publicNav.getByRole("link", { name: "Audit engagements", exact: true })).toHaveCount(0);
    await expect(publicNav.getByRole("link", { name: "External findings", exact: true })).toHaveCount(0);
    await expect(publicNav.getByRole("button", { name: /Appearance/ })).toBeVisible();
    await expect(publicNav.getByRole("button", { name: "Sign out" })).toHaveCount(0);
    await closeCompactNavigation(page);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    publicView = false;
    await page.goto("/?view=engagements");
    await expect(page.getByRole("heading", { name: "Sign in to view audit engagements", exact: true })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    await page.goto("/?view=findings");
    await expect(page.getByRole("heading", { name: "Sign in to view external findings", exact: true })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("scopes SideNav links and badge for operator across Light and Dark modes", async ({ page }) => {
    const activeAccess: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };

    await page.route("**/api/overview", (route) =>
      route.fulfill({ json: buildOverview(activeAccess, [sampleCheck]) }));
    await routeChecks(page, (route) =>
      route.fulfill({ json: { access: activeAccess, checks: [sampleCheck] } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/audit-engagements*", (route) =>
      route.fulfill({ json: { access: activeAccess, engagements: [], nextAfter: null } }));
    await page.route("**/api/external-findings*", (route) =>
      route.fulfill({ json: { findings: [], nextAfter: null } }));

    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
    await expectRoleBadgeAndLinks(
      page,
      "alpha",
      "Operator",
      ["Home", "Evidence", "Audits", "Connectors"],
      ["GitHub connection", "Google Workspace", "Roadmap"],
    );
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // Switch to Dark mode + Blue accent and verify contrast & persistence across navigation
    const navForTheme = await openNavigation(page);
    const accountTrigger = navForTheme.getByRole("button", { name: "Operator", exact: true });
    await accountTrigger.click();
    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: "Dark" }).click();
    await accountTrigger.click();
    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: "Blue" }).click();
    await navForTheme.getByRole("link", { name: "Audits", exact: true }).click();
    await expect(page).toHaveURL("/audits/engagements");
    const auditsHeading = (page.viewportSize()?.width ?? 1440) < 1024 ? "Audits" : "Audit engagements";
    await expect(page.getByRole("heading", { name: auditsHeading, exact: true, level: 1 })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("scopes SideNav links and badge for reviewer and blocks findings/github views", async ({ page }) => {
    const activeAccess: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-auditor", role: "reviewer" };

    await page.route("**/api/overview", (route) =>
      route.fulfill({ json: buildOverview(activeAccess, [sampleCheck]) }));
    await routeChecks(page, (route) =>
      route.fulfill({ json: { access: activeAccess, checks: [sampleCheck] } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/audit-engagements*", (route) =>
      route.fulfill({ json: { access: activeAccess, engagements: [], nextAfter: null } }));
    await page.route("**/api/my-work", (route) => route.fulfill({ json: { access: activeAccess, asOf: "2026-01-12T10:00:00Z", dueSoonDays: 7,
      groups: Object.fromEntries(["overdue", "dueSoon", "upcoming", "waiting", "noDate"].map((key) => [key, { total: 0, items: [], nextCursor: null }])) } }));

    await page.goto("/");
    await expect(page).toHaveURL("/my-work");
    await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
    await expectRoleBadgeAndLinks(
      page,
      "alpha",
      "Reviewer",
      ["My work", "Evidence", "Audits"],
      ["Overview", "Settings", "Connectors", "GitHub connection", "Google Workspace", "Roadmap"],
    );
    await page.goto("/?view=findings");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
    await page.goto("/?view=github");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await page.goto("/?view=google-workspace");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("scopes SideNav links and badge for tester and normalizes / to My work", async ({ page }) => {
    const activeAccess: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-tester", role: "tester" };

    await page.route("**/api/overview", (route) =>
      route.fulfill({ json: buildOverview(activeAccess, []) }));
    await routeChecks(page, (route) =>
      route.fulfill({ json: { access: activeAccess, checks: [] } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/external-findings*", (route) =>
      route.fulfill({ json: { findings: [], nextAfter: null } }));
    await page.route("**/api/my-work", (route) => route.fulfill({ json: { access: activeAccess, asOf: "2026-01-12T10:00:00Z", dueSoonDays: 7,
      groups: Object.fromEntries(["overdue", "dueSoon", "upcoming", "waiting", "noDate"].map((key) => [key, { total: 0, items: [], nextCursor: null }])) } }));

    await page.goto("/");
    await expect(page).toHaveURL("/my-work");
    await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
    await expect(page.getByText("No checks yet")).toHaveCount(0);
    await expectRoleBadgeAndLinks(
      page,
      "alpha",
      "Tester",
      ["My work", "Audits"],
      ["Overview", "Evidence", "Settings", "Connectors", "GitHub connection", "Google Workspace", "Roadmap"],
    );
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    for (const restricted of ["/evidence", "/audit-engagements", "/github", "/google-workspace"]) {
      await page.goto(restricted);
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
      await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
      await expectNoHorizontalOverflow(page);
    }
  });

  test("shows pending skeletons and revalidates session on transitions, Back/Forward, and revocation", async ({ page }) => {
    let active: "operator" | "expired" = "operator";
    let holdSession: Promise<void> | undefined;
    let releaseSession: (() => void) | undefined;

    const operatorAccess: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
    await page.route("**/api/overview", (route) => {
      if (active === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      return route.fulfill({ json: buildOverview(operatorAccess, [sampleCheck]) });
    });
    await routeChecks(page, (route) => {
      if (active === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      return route.fulfill({ json: { access: operatorAccess, checks: [sampleCheck] } });
    });
    await page.route("**/api/session", async (route) => {
      if (holdSession) await holdSession;
      if (active === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      return route.fulfill({ json: operatorAccess });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/audit-engagements*", (route) =>
      route.fulfill({ json: { access: operatorAccess, engagements: [], nextAfter: null } }));
    await page.route("**/api/external-findings*", (route) =>
      route.fulfill({ json: { findings: [], nextAfter: null } }));

    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();

    const compact = (page.viewportSize()?.width ?? 1440) < 1024;
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const originalSidebar = compact ? undefined : await sidebar.elementHandle();

    // Hold /api/session when navigating to Audits -> shows pending skeleton for Audit engagements
    holdSession = new Promise<void>((resolve) => { releaseSession = resolve; });
    try {
      const nav = await openNavigation(page);
      await nav.getByRole("link", { name: "Audits", exact: true }).click();
      await expect(page).toHaveURL("/audits/engagements");
      await expect(page.getByRole("status").filter({ hasText: "Loading audit engagements" })).toBeVisible();
      if (originalSidebar) {
        expect(await sidebar.evaluate((el, orig) => el === orig, originalSidebar)).toBe(true);
      }
    } finally {
      holdSession = undefined;
      releaseSession?.();
    }
    await expect(page.getByRole("heading", { name: compact ? "Audits" : "Audit engagements", exact: true, level: 1 })).toBeVisible();

    // Hold /api/session when switching to External findings -> shows pending skeleton
    holdSession = new Promise<void>((resolve) => { releaseSession = resolve; });
    try {
      if (compact) {
        await chooseSectionPicker(page, "Audits sections", "External findings");
      } else {
        await page.getByRole("navigation", { name: "Audits sections", exact: true }).getByRole("link", { name: "External findings", exact: true }).click();
      }
      await expect(page).toHaveURL("/audits/findings");
      await expect(page.getByRole("status").filter({ hasText: "Loading external findings" })).toBeVisible();
    } finally {
      holdSession = undefined;
      releaseSession?.();
    }
    await expect(page.getByRole("heading", { name: compact ? "Audits" : "External findings", exact: true, level: 1 })).toBeVisible();

    // Return to Audit engagements, navigate to Evidence, expire session, and hit Back -> must show sign-in for engagements
    if (compact) {
      await chooseSectionPicker(page, "Audits sections", "Audit engagements");
    } else {
      await page.getByRole("navigation", { name: "Audits sections", exact: true }).getByRole("link", { name: "Audit engagements", exact: true }).click();
    }
    await expect(page).toHaveURL("/audits/engagements");
    await expect(page.getByRole("heading", { name: compact ? "Audits" : "Audit engagements", exact: true, level: 1 })).toBeVisible();

    const navToEvidence = await openNavigation(page);
    await navToEvidence.getByRole("link", { name: "Evidence", exact: true }).click();
    await expect(page).toHaveURL("/evidence");

    active = "expired";
    await page.goBack();
    await expect(page).toHaveURL("/audits/engagements");
    await expect(page.getByRole("heading", { name: "Sign in to view audit engagements", exact: true })).toBeVisible();
  });
});

test.describe("Isolated Docker Compose role & fixture boundaries", { tag: "@matrix" }, () => {
  test.skip(!project, "Run scripts/test-audit-workspace.sh for the isolated Docker Compose stack.");

  test("verifies operator, engagement auditor, unassigned reviewer, tester, and foreign workspace isolation", async ({
    browser,
    baseURL,
  }) => {
    const origin = new URL(baseURL!).origin;

    // 1. Operator in alpha sees seeded checks and seeded external findings (with reports inside/outside window)
    const operatorContext = await browser.newContext({ baseURL });
    try {
      const opPage = await operatorContext.newPage();
      const opCode = issueCode("alpha", "alpha-operator", "operator");
      await opPage.goto("/");
      await opPage.getByLabel("Access code").fill(opCode);
      await opPage.getByLabel("Access code").press("Enter");
      await expect(opPage.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
      await expectRoleBadgeAndLinks(
        opPage,
        "alpha",
        "Administrator, Compliance manager",
        ["Home", "Evidence", "Audits", "Connectors"],
        ["GitHub connection", "Google Workspace", "Roadmap"],
      );
      await expectZeroAxeViolations(opPage);
      await expectNoHorizontalOverflow(opPage);

      const findingsRes = await opPage.request.get("/api/external-findings");
      expect(findingsRes.status()).toBe(200);
      const findingsJson = await findingsRes.json();
      expect(findingsJson.findings.map((f: { id: string }) => f.id).sort()).toEqual([
        "finding-alpha-in-window",
        "finding-alpha-pending",
      ]);

      const findingDetailRes = await opPage.request.get("/api/external-findings/finding-alpha-in-window");
      expect(findingDetailRes.status()).toBe(200);
      const detail = await findingDetailRes.json();
      expect(detail.reports).toHaveLength(3);
      expect(detail.reports[0].documentDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    } finally {
      await operatorContext.close();
    }

    // 2. Engagement auditor (reviewer WITHOUT check-id) cannot access external findings or GitHub
    const auditorContext = await browser.newContext({ baseURL });
    try {
      const audPage = await auditorContext.newPage();
      const audCode = issueCode("alpha", "alpha-auditor", "reviewer");
      await audPage.goto("/?view=engagements");
      await expect(audPage.getByRole("heading", { name: "Sign in to view audit engagements", exact: true })).toBeVisible();
      await audPage.getByLabel("Access code").fill(audCode);
      await audPage.getByLabel("Access code").press("Enter");
      const audHeading = (audPage.viewportSize()?.width ?? 1440) < 1024 ? "Audits" : "Audit engagements";
      await expect(audPage.getByRole("heading", { name: audHeading, exact: true, level: 1 })).toBeVisible();
      await expectRoleBadgeAndLinks(
        audPage,
        "alpha",
        "Reviewer",
        ["My work", "Evidence", "Audits"],
        ["Overview", "Settings", "Connectors", "GitHub connection", "Google Workspace", "Roadmap"],
      );
      await expectZeroAxeViolations(audPage);
      await expectNoHorizontalOverflow(audPage);

      expect((await audPage.request.get("/api/external-findings")).status()).toBe(404);
      await audPage.goto("/?view=findings");
      await expect(audPage.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
      await expect(audPage.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
    } finally {
      await auditorContext.close();
    }

    // 3. External tester signs in at `/` and lands on My work, then sees only assigned findings
    const testerContext = await browser.newContext({ baseURL });
    try {
      const testerPage = await testerContext.newPage();
      const testerCode = issueCode("alpha", "alpha-tester", "tester");
      await testerPage.goto("/");
      await testerPage.getByLabel("Access code").fill(testerCode);
      await testerPage.getByLabel("Access code").press("Enter");
      await expect(testerPage).toHaveURL("/my-work");
      await expect(testerPage.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
      await expectRoleBadgeAndLinks(
        testerPage,
        "alpha",
        "Tester",
        ["My work", "Audits"],
        ["Overview", "Evidence", "Settings", "Connectors", "GitHub connection", "Google Workspace", "Roadmap"],
      );
      const testerNav = await openNavigation(testerPage);
      await testerNav.getByRole("link", { name: "Audits", exact: true }).click();
      await expect(testerPage).toHaveURL("/audits/findings");
      await expect(testerPage.getByRole("heading", { name: "External findings", exact: true, level: 1 })).toBeVisible();
      await expectZeroAxeViolations(testerPage);
      await expectNoHorizontalOverflow(testerPage);

      expect((await testerPage.request.get("/api/audit-engagements")).status()).toBe(404);
      const testerFindings = await testerPage.request.get("/api/external-findings");
      expect(testerFindings.status()).toBe(200);
      expect((await testerFindings.json()).findings).toHaveLength(2);
      // Foreign beta finding is 404
      expect((await testerPage.request.get("/api/external-findings/finding-beta-1")).status()).toBe(404);

      await testerPage.goto("/?view=engagements");
      await expect(testerPage.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    } finally {
      await testerContext.close();
    }

    // 4. Unassigned tester and foreign beta reviewer cannot access alpha findings
    const unassignedContext = await browser.newContext({ baseURL });
    try {
      const unassignedCode = issueCode("alpha", "alpha-tester-unassigned", "tester");
      const signIn = await unassignedContext.request.post("/api/session", {
        headers: { Origin: origin },
        data: { code: unassignedCode },
      });
      expect(signIn.status()).toBe(204);
      const list = await unassignedContext.request.get("/api/external-findings");
      expect(list.status()).toBe(200);
      expect((await list.json()).findings).toEqual([]);
      expect((await unassignedContext.request.get("/api/external-findings/finding-alpha-in-window")).status()).toBe(404);
    } finally {
      await unassignedContext.close();
    }

    const betaContext = await browser.newContext({ baseURL });
    try {
      const betaCode = issueCode("beta", "beta-reviewer", "reviewer");
      const signIn = await betaContext.request.post("/api/session", {
        headers: { Origin: origin },
        data: { code: betaCode },
      });
      expect(signIn.status()).toBe(204);
      expect((await betaContext.request.get("/api/checks/check-in-window-1/review")).status()).toBe(404);
      expect((await betaContext.request.get("/api/external-findings/finding-alpha-in-window")).status()).toBe(404);
    } finally {
      await betaContext.close();
    }
  });
});

import { execFileSync } from "node:child_process";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { signInCodeField } from "./support/signInCode";
import { navigationToggle, readRailPages } from "./support/workspaceNavigation";

const project = process.env.OPEN_COMPLIANCE_AUDIT_TEST_PROJECT;
const repoRoot = new URL("../../../", import.meta.url);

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

async function openNavigation(page: Page): Promise<Locator> {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  const toggle = navigationToggle(page);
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
  // The account names the role: on its row in the drawer and sheet, and in the rail's avatar's name and tooltip.
  await expect(nav.locator(".workspace-rail-dock").getByRole("button", { name: new RegExp(`\\b${roleLabel}\\b`) })).toBeVisible();
  const pages = await readRailPages(nav);
  for (const label of expectedLinks) {
    expect(pages, `the navigation offers ${label}`).toContain(label);
  }
  for (const label of forbiddenLinks) {
    expect(pages, `the navigation leaves out ${label}`).not.toContain(label);
  }
  await closeCompactNavigation(page);
}

test.describe("Isolated Docker Compose role & fixture boundaries", () => {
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
      const opPageCode = await signInCodeField(opPage);
      await opPageCode.fill(opCode);
      await opPageCode.press("Enter");
      await expect(opPage.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
      await expectRoleBadgeAndLinks(
        opPage,
        "alpha",
        "Administrator, Compliance manager",
        ["Home", "Evidence", "Audits", "Connectors"],
        ["GitHub connection", "Google Workspace", "Roadmap"],
      );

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
      const audPageCode = await signInCodeField(audPage);
      await audPageCode.fill(audCode);
      await audPageCode.press("Enter");
      await expect(audPage.getByRole("heading", { name: "Audits", exact: true, level: 1 })).toBeVisible();
      await expectRoleBadgeAndLinks(
        audPage,
        "alpha",
        "Reviewer",
        ["My work", "Evidence", "Audits", "Settings"],
        ["Overview", "Connectors", "GitHub connection", "Google Workspace", "Roadmap"],
      );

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
      const testerPageCode = await signInCodeField(testerPage);
      await testerPageCode.fill(testerCode);
      await testerPageCode.press("Enter");
      await expect(testerPage).toHaveURL("/my-work");
      await expect(testerPage.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
      await expectRoleBadgeAndLinks(
        testerPage,
        "alpha",
        "Tester",
        ["My work", "Audits", "Settings"],
        ["Overview", "Evidence", "Connectors", "GitHub connection", "Google Workspace", "Roadmap"],
      );
      const testerNav = await openNavigation(testerPage);
      await testerNav.getByRole("link", { name: "Audits", exact: true }).click();
      await expect(testerPage).toHaveURL("/audits/findings");
      await expect(testerPage.getByRole("heading", { name: "External findings", exact: true, level: 1 })).toBeVisible();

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

import { execFile, execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const project = process.env.OPEN_COMPLIANCE_ACCESS_TEST_PROJECT;

test.use({ trace: "off", screenshot: "off", video: "off" });

test.skip(!project, "Run scripts/test-evidence-access.sh for the isolated Docker stack.");

const repoRoot = new URL("../../../", import.meta.url);

function composeArgs(service: string, command: string[]): string[] {
  if (!project || !/^open-compliance-access-test-\d+$/.test(project)) {
    throw new Error("An isolated access test project is required");
  }
  return ["compose", "-p", project, "exec", "-T", service, ...command];
}

function compose(service: string, command: string[], input?: string): string {
  return execFileSync("docker", composeArgs(service, command), {
    cwd: repoRoot,
    input,
    encoding: "utf8",
  }).trim();
}

function codeFor(member: string, role: "operator" | "reviewer", workspace = "alpha") {
  const check = role === "reviewer" ? ["shared"] : [];
  const issued = compose("app", ["open-compliance-api", "issue-access", workspace, member, role, ...check]);
  if (!/^[0-9a-f]{64}$/.test(issued)) throw new Error("Expected exactly one access code on stdout");
  return issued;
}

async function expectWorkspaceIdentity(page: Page, workspace: string, role: "Operator" | "Reviewer") {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText(workspace, { exact: true })).toBeVisible();
    await expect(drawer.getByText(role, { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    return;
  }
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByText(workspace, { exact: true })).toBeVisible();
  await expect(nav.getByText(role, { exact: true })).toBeVisible();
}

test("operators and reviewers see their scope in the browser", async ({ page, browser, baseURL }, info) => {
  const operator = `operator-${info.project.name}`;
  const reviewer = `reviewer-${info.project.name}`;
  const operatorCode = codeFor(operator, "operator");
  const reviewerCode = codeFor(reviewer, "reviewer");
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  const accessibility = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await page.getByLabel("Access code").fill(operatorCode);
  await page.getByLabel("Access code").press("Enter");
  await expectWorkspaceIdentity(page, "alpha", "Operator");
  await expect(page.getByRole("button", { name: /Alpha internal check/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /Beta/ })).toHaveCount(0);
  const [cookie] = await page.context().cookies();
  expect(cookie && { httpOnly: cookie.httpOnly, sameSite: cookie.sameSite }).toEqual({
    httpOnly: true,
    sameSite: "Strict",
  });

  const context = await browser.newContext({ baseURL });
  try {
    const reviewPage = await context.newPage();
    await reviewPage.clock.install();
    await reviewPage.goto("/?view=evidence");
    await reviewPage.getByLabel("Access code").fill(reviewerCode);
    await reviewPage.getByRole("button", { name: "Sign in", exact: true }).click();
    await expectWorkspaceIdentity(reviewPage, "alpha", "Reviewer");
    await expect(reviewPage.getByRole("button", { name: /Alpha shared check/ })).toBeVisible();
    await expect(reviewPage.getByRole("button", { name: /Alpha internal check|Beta/ })).toHaveCount(0);
    await expect(reviewPage.getByText("Alpha observation detail")).toBeVisible();
    await expect(reviewPage.getByText("Beta observation detail")).toHaveCount(0);
    const download = reviewPage.waitForEvent("download");
    await reviewPage.getByRole("button", { name: "Download evidence" }).click();
    expect((await download).suggestedFilename()).toBe("evidence.json");

    const origin = new URL(baseURL!).origin;
    const options = { headers: { Origin: origin }, data: { workspaceId: "alpha" } };
    const privateCheck = await reviewPage.request.post("/api/checks/private/export", options);
    const foreignCheck = await reviewPage.request.post("/api/checks/beta-only/export", options);
    expect(privateCheck.status()).toBe(404);
    expect(await privateCheck.json()).toEqual(await foreignCheck.json());
    expect(foreignCheck.status()).toBe(404);
    const navigation = reviewPage.getByRole("button", { name: "Open navigation", exact: true });
    if (await navigation.isVisible()) await navigation.click();
    await reviewPage.getByRole("link", { name: "Overview", exact: true }).click();
    await expect(reviewPage.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
    await expect(reviewPage.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();
    compose("app", ["open-compliance-api", "revoke-access", "alpha", reviewer]);
    await reviewPage.clock.fastForward(15_000);
    await expect(reviewPage.getByRole("heading", { name: "Sign in to Open Compliance" })).toBeVisible();
    await expect(reviewPage.getByRole("link", { name: /Alpha shared check/ })).toHaveCount(0);
  } finally {
    await context.close();
  }
  const operatorNavigation = page.getByRole("button", { name: "Open navigation", exact: true });
  if (await operatorNavigation.isVisible()) await operatorNavigation.click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
});

test("export stays bound to the workspace shown after the shared cookie changes", async ({ page, baseURL }, info) => {
  const suffix = info.project.name;
  const alphaCode = codeFor("switch-alpha-" + suffix, "operator");
  const betaCode = codeFor("switch-beta-" + suffix, "operator", "beta");
  const headers = { Origin: new URL(baseURL!).origin };
  const signIn = (code: string) => page.request.post("/api/session", { headers, data: { code } });
  const waitForExport = () => page.waitForResponse((response) =>
    new URL(response.url()).pathname === "/api/checks/shared/export" && response.request().method() === "POST"
  );

  expect((await signIn(alphaCode)).status()).toBe(204);
  await page.goto("/?view=evidence");
  await expectWorkspaceIdentity(page, "alpha", "Operator");
  await page.getByRole("button", { name: /Alpha shared check/ }).click();
  await expect(page.getByText("Alpha observation detail")).toBeVisible();

  expect((await signIn(betaCode)).status()).toBe(204);
  await expectWorkspaceIdentity(page, "alpha", "Operator");
  const [staleExport] = await Promise.all([
    waitForExport(),
    page.getByRole("button", { name: "Download evidence" }).click(),
  ]);
  expect(staleExport.request().postDataJSON()).toEqual({ workspaceId: "alpha" });
  expect(staleExport.status()).toBe(404);
  expect(staleExport.headers()["content-disposition"]).toBeUndefined();
  await expect(page.getByRole("alert").filter({ hasText: "Could not download this evidence." })).toBeVisible();
  const mismatch = await page.request.post("/api/checks/shared/export", {
    headers, data: { workspaceId: "alpha" },
  });
  expect(mismatch.status()).toBe(404);
  expect(await mismatch.json()).toEqual({ error: "not_found" });

  await page.reload();
  await expectWorkspaceIdentity(page, "beta", "Operator");
  await page.getByRole("button", { name: /Beta shared check/ }).click();
  const [currentExport, download] = await Promise.all([
    waitForExport(),
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download evidence" }).click(),
  ]);
  expect(currentExport.request().postDataJSON()).toEqual({ workspaceId: "beta" });
  expect(currentExport.status()).toBe(200);
  expect(download.suggestedFilename()).toBe("evidence.json");
  const evidence = JSON.parse(await readFile(await download.path(), "utf8"));
  expect(evidence.observations[0].label).toBe("Beta observation");
});

test("codes are single-use and revoke or expiry invalidates reads and exports", async ({ request, baseURL }, info) => {
  const origin = new URL(baseURL!).origin;
  const headers = { Origin: origin };
  const member = `scope-${info.project.name}`;
  if (!/^scope-[a-z0-9-]+$/.test(member)) throw new Error("Invalid fixture member");
  const expiredCode = codeFor(member, "operator");
  compose("db", ["psql", "-X", "-U", "portable", "-v", "ON_ERROR_STOP=1"],
    `UPDATE access_codes SET expires_at = now() WHERE workspace_id = 'alpha' AND member_id = '${member}';`);
  expect((await request.post("/api/session", { headers, data: { code: expiredCode } })).status()).toBe(401);
  const code = codeFor(member, "operator");

  expect((await request.get("/api/checks")).status()).toBe(401);
  expect((await request.post("/api/session", { headers: { Origin: "https://foreign.example" }, data: { code } })).status()).toBe(403);
  const sessions = await Promise.all([0, 1].map(() => request.post("/api/session", { headers, data: { code } })));
  expect(sessions.map((response) => response.status()).sort()).toEqual([204, 401]);
  const list = await request.get("/api/checks");
  expect(list.status()).toBe(200);
  const { checks } = await list.json();
  expect(checks.map((check: { title: string }) => check.title)).toEqual(["Alpha internal check", "Alpha shared check"]);
  const exportRequest = { headers, data: { workspaceId: "alpha" } };
  expect((await request.post("/api/checks/shared/export", { ...exportRequest, headers: { Origin: "https://foreign.example" } })).status()).toBe(403);
  expect((await request.post("/api/checks/shared/export", { headers, data: {} })).status()).toBe(400);
  const exported = await request.post("/api/checks/shared/export", exportRequest);
  expect(exported.status()).toBe(200);
  expect(exported.headers()["cache-control"]).toBe("no-store");
  expect((await exported.json()).observations[0].label).toBe("Alpha observation");
  const audited = compose("db", ["psql", "-XAt", "-U", "portable", "-v", "ON_ERROR_STOP=1"],
    `SELECT count(*) FROM access_events WHERE workspace_id = 'alpha' AND member_id = '${member}' AND kind = 'evidence_exported' AND check_id = 'shared';`);
  expect(audited).toBe("1");
  const readEvents = compose("db", ["psql", "-XAt", "-U", "portable", "-v", "ON_ERROR_STOP=1"],
    `SELECT count(*) FROM access_events WHERE workspace_id = 'alpha' AND member_id = '${member}' AND kind = 'evidence_read';`);
  expect(readEvents).toBe("1");

  compose("db", ["psql", "-X", "-U", "portable", "-v", "ON_ERROR_STOP=1"],
    `UPDATE sessions SET expires_at = now() WHERE workspace_id = 'alpha' AND member_id = '${member}';`);
  expect((await request.get("/api/checks")).status()).toBe(401);
  expect((await request.post("/api/checks/shared/export", exportRequest)).status()).toBe(401);

  const replacement = codeFor(member, "operator");
  expect((await request.post("/api/session", { headers, data: { code: replacement } })).status()).toBe(204);
  const outstanding = codeFor(member, "operator");
  compose("app", ["open-compliance-api", "revoke-access", "alpha", member]);
  expect((await request.get("/api/checks")).status()).toBe(401);
  expect((await request.post("/api/checks/shared/export", exportRequest)).status()).toBe(401);
  expect((await request.post("/api/session", { headers, data: { code: outstanding } })).status()).toBe(401);

  const contender = codeFor(member, "operator");
  const [raced] = await Promise.all([
    request.post("/api/session", { headers, data: { code: contender } }),
    promisify(execFile)("docker", composeArgs("app", ["open-compliance-api", "revoke-access", "alpha", member]), { cwd: repoRoot }),
  ]);
  expect([204, 401]).toContain(raced.status());
  expect((await request.get("/api/session")).status()).toBe(401);
  expect((await request.post("/api/session", { headers, data: { code: contender } })).status()).toBe(401);
});

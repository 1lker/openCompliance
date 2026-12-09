import { execFile, execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import { expect, test, type Page } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import { expectOneToastOnly, notifications } from "./support/toast";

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

async function expectAccountRole(page: Page, role: "Operator" | "Reviewer") {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText(role, { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    return;
  }
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByText(role, { exact: true })).toBeVisible();
}

test("operators and reviewers see their scope in the browser", { tag: "@matrix" }, async ({ page, browser, baseURL }, info) => {
  const operator = `operator-${info.project.name}`;
  const reviewer = `reviewer-${info.project.name}`;
  const operatorCode = codeFor(operator, "operator");
  const reviewerCode = codeFor(reviewer, "reviewer");
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await page.getByLabel("Access code").fill(operatorCode);
  await page.getByLabel("Access code").press("Enter");
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("link", { name: /Alpha internal check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Beta/ })).toHaveCount(0);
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
    await expectAccountRole(reviewPage, "Reviewer");
    await expect(reviewPage.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();
    await expect(reviewPage.getByRole("link", { name: /Alpha internal check|Beta/ })).toHaveCount(0);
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
  const nav = (await operatorNavigation.isVisible())
    ? (await operatorNavigation.click(), page.getByRole("dialog", { name: "Navigation", exact: true }))
    : page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("button", { name: "Operator", exact: true }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
});

test("export stays bound to the workspace shown after the shared cookie changes", { tag: "@matrix" }, async ({ page, baseURL }, info) => {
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
  await expectAccountRole(page, "Operator");
  await page.getByRole("link", { name: /Alpha shared check/ }).click();
  await expect(page.getByText("Alpha observation detail")).toBeVisible();

  expect((await signIn(betaCode)).status()).toBe(204);
  await expectAccountRole(page, "Operator");
  const [staleExport] = await Promise.all([
    waitForExport(),
    page.getByRole("button", { name: "Download evidence" }).click(),
  ]);
  expect(staleExport.request().postDataJSON()).toEqual({ workspaceId: "alpha" });
  expect(staleExport.status()).toBe(404);
  expect(staleExport.headers()["content-disposition"]).toBeUndefined();
  await expect(notifications(page).getByText("Could not download this evidence.", { exact: true })).toBeVisible();
  await expectOneToastOnly(page);
  const mismatch = await page.request.post("/api/checks/shared/export", {
    headers, data: { workspaceId: "alpha" },
  });
  expect(mismatch.status()).toBe(404);
  expect(await mismatch.json()).toEqual({ error: "not_found" });

  await page.reload();
  await expectAccountRole(page, "Operator");
  await page.getByRole("link", { name: /Beta shared check/ }).click();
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

  expect((await request.get("/api/check-summaries")).status()).toBe(401);
  expect((await request.post("/api/session", { headers: { Origin: "https://foreign.example" }, data: { code } })).status()).toBe(403);
  const sessions = await Promise.all([0, 1].map(() => request.post("/api/session", { headers, data: { code } })));
  expect(sessions.map((response) => response.status()).sort()).toEqual([204, 401]);
  const list = await request.get("/api/check-summaries");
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
  expect((await request.get("/api/check-summaries")).status()).toBe(401);
  expect((await request.post("/api/checks/shared/export", exportRequest)).status()).toBe(401);

  const replacement = codeFor(member, "operator");
  expect((await request.post("/api/session", { headers, data: { code: replacement } })).status()).toBe(204);
  const outstanding = codeFor(member, "operator");
  compose("app", ["open-compliance-api", "revoke-access", "alpha", member]);
  expect((await request.get("/api/check-summaries")).status()).toBe(401);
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

test("re-verifies session scope on Overview to Evidence and history navigation after cookie replacement", { tag: "@matrix" }, async ({ page, baseURL }, info) => {
  const suffix = info.project.name;
  const alphaOperator = `nav-op-${suffix}`;
  const alphaReviewer = `nav-rev-${suffix}`;
  const betaOperator = `nav-beta-${suffix}`;
  const headers = { Origin: new URL(baseURL!).origin };
  const signIn = (code: string) => page.request.post("/api/session", { headers, data: { code } });

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const openNavLink = async (name: string) => {
    if (compact) {
      await page.getByRole("button", { name: "Open navigation", exact: true }).click();
      const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
      await expect(drawer).toBeVisible();
      await drawer.getByRole("link", { name, exact: true }).click();
    } else {
      await page.getByRole("navigation", { name: "Workspace navigation", exact: true })
        .getByRole("link", { name, exact: true }).click();
    }
  };
  const startLeakWatch = (targetSearch: string, forbidden: string[]) => page.evaluate(({ expectedSearch, terms }) => {
    const leaks: string[] = [];
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    globalState.__leaks = leaks;
    const observer = new MutationObserver(() => {
      if (window.location.pathname + window.location.search !== expectedSearch) return;
      const text = document.body.textContent ?? "";
      for (const term of terms) {
        if (text.includes(term)) leaks.push(term);
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    globalState.__stopLeakWatch = () => observer.disconnect();
  }, { expectedSearch: targetSearch, terms: forbidden });
  const readLeaks = () => page.evaluate(() => {
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    return globalState.__leaks;
  });

  // 1. Operator A (alpha) loads Overview with both private and shared checks.
  expect((await signIn(codeFor(alphaOperator, "operator", "alpha"))).status()).toBe(204);
  await page.goto("/");
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("link", { name: /Alpha internal check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();

  // 2. Replace the browser cookie with Reviewer B (alpha, shared-only) and navigate Overview -> Evidence.
  expect((await signIn(codeFor(alphaReviewer, "reviewer", "alpha"))).status()).toBe(204);
  await startLeakWatch("/evidence", ["Alpha internal check"]);
  await openNavLink("Evidence");
  await expect(page).toHaveURL("/evidence");
  await expect(page.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha internal check/ })).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);
  await expectAccountRole(page, "Reviewer");

  // 3. Replace the browser cookie with Beta Operator and navigate Back (Evidence -> Overview) and Forward.
  expect((await signIn(codeFor(betaOperator, "operator", "beta"))).status()).toBe(204);
  await startLeakWatch("", ["Alpha shared check", "Alpha internal check", "Alpha observation detail"]);
  await page.goBack();
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("link", { name: /Beta shared check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha/ })).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);
  await expectAccountRole(page, "Operator");

  await page.goForward();
  await expect(page).toHaveURL("/evidence");
  await expect(page.getByRole("link", { name: /Beta shared check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha/ })).toHaveCount(0);

  // 4. Navigate to Audit engagements, revoke Beta Operator, and press Back -> Sign in without flashing Beta evidence.
  await openNavLink("Audit engagements");
  await expect(page).toHaveURL("/audit-engagements");
  await expect(page.getByRole("heading", { name: "Audit engagements", exact: true, level: 1 })).toBeVisible();
  compose("app", ["open-compliance-api", "revoke-access", "beta", betaOperator]);
  await startLeakWatch("/evidence", ["Beta shared check", "Beta observation detail"]);
  await page.goBack();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);
});

test("refreshes authorized checks when re-issued access for the same reviewer narrows review_grants", { tag: "@matrix" }, async ({ page, baseURL }, info) => {
  const reviewer = `external-reviewer-${info.project.name}`;
  const headers = { Origin: new URL(baseURL!).origin };
  const signIn = (code: string) => page.request.post("/api/session", { headers, data: { code } });
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  let overviewGets = 0;
  let checksGets = 0;
  page.on("request", (request) => {
    if (request.method() !== "GET") return;
    const pathname = new URL(request.url()).pathname;
    if (pathname === "/api/overview") overviewGets += 1;
    if (pathname === "/api/check-summaries") checksGets += 1;
  });

  const startLeakWatch = (targetSearch: string, forbidden: string[]) => page.evaluate(({ expectedSearch, terms }) => {
    const leaks: string[] = [];
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    globalState.__leaks = leaks;
    const observer = new MutationObserver(() => {
      if (window.location.pathname + window.location.search !== expectedSearch) return;
      const text = document.body.textContent ?? "";
      for (const term of terms) {
        if (text.includes(term)) leaks.push(term);
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    globalState.__stopLeakWatch = () => observer.disconnect();
  }, { expectedSearch: targetSearch, terms: forbidden });
  const readLeaks = () => page.evaluate(() => {
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    return globalState.__leaks;
  });

  // Grant alpha / external-reviewer-<project> both "shared" and "private".
  const firstGrantCode = compose("app", ["open-compliance-api", "issue-access", "alpha", reviewer, "reviewer", "shared"]);
  const broadCode = compose("app", ["open-compliance-api", "issue-access", "alpha", reviewer, "reviewer", "private"]);
  expect(firstGrantCode).toMatch(/^[0-9a-f]{64}$/);
  expect(broadCode).toMatch(/^[0-9a-f]{64}$/);
  expect((await signIn(broadCode)).status()).toBe(204);

  await page.goto("/");
  await expectAccountRole(page, "Reviewer");
  const revokedLink = page.getByRole("link", { name: /Alpha internal check/ });
  await expect(revokedLink).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();
  expect(overviewGets).toBeGreaterThanOrEqual(1);
  expect(checksGets).toBe(0);
  const spaMarker = await page.evaluate(() => {
    const win = window as unknown as { __spaMarker?: string };
    win.__spaMarker ??= `${Date.now()}-${Math.random()}`;
    return win.__spaMarker;
  });
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();

  // Revoke and re-issue access for the EXACT SAME { workspaceId, memberId, role } with only "shared".
  compose("app", ["open-compliance-api", "revoke-access", "alpha", reviewer]);
  const narrowCode = compose("app", ["open-compliance-api", "issue-access", "alpha", reviewer, "reviewer", "shared"]);
  expect((await signIn(narrowCode)).status()).toBe(204);
  expect(await (await page.request.get("/api/session")).json()).toEqual({
    workspaceId: "alpha",
    memberId: reviewer,
    role: "reviewer",
  });

  // Navigate directly to the now-revoked check (/?view=evidence&check=private).
  await startLeakWatch("/evidence?check=private", [
    "Alpha internal check",
    "Download evidence",
    "Download verification bundle",
  ]);
  await revokedLink.click();
  await expect(page).toHaveURL("/evidence?check=private");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  await expect(page.getByText("Alpha internal check")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);
  expect(checksGets).toBeGreaterThanOrEqual(1);
  expect(await page.evaluate(() => (window as unknown as { __spaMarker?: string }).__spaMarker)).toBe(spaMarker);
  if (originalSidebar) {
    expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
  }

  // Navigate to /?view=evidence and verify only "shared" is exposed.
  await startLeakWatch("/evidence", ["Alpha internal check"]);
  await page.getByRole("link", { name: "Back to checks", exact: true }).click();
  await expect(page).toHaveURL("/evidence");
  await expect(page.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha internal check/ })).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  // Navigate Back to /?view=evidence&check=private and Back to / (Overview), then Forward.
  await startLeakWatch("/evidence?check=private", ["Alpha internal check", "Download evidence"]);
  await page.goBack();
  await expect(page).toHaveURL("/evidence?check=private");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);

  const checksBeforeOverviewBack = checksGets;
  const overviewsBeforeBack = overviewGets;
  await startLeakWatch("", ["Alpha internal check"]);
  await page.goBack();
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("link", { name: /Alpha shared check/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha internal check/ })).toHaveCount(0);
  expect(overviewGets).toBeGreaterThan(overviewsBeforeBack);
  expect(checksGets).toBe(checksBeforeOverviewBack);
  expect(await readLeaks()).toEqual([]);

  await startLeakWatch("/evidence?check=private", ["Alpha internal check", "Download evidence"]);
  await page.goForward();
  await expect(page).toHaveURL("/evidence?check=private");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);
  expect(await page.evaluate(() => (window as unknown as { __spaMarker?: string }).__spaMarker)).toBe(spaMarker);
  if (originalSidebar) {
    expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
  }
});

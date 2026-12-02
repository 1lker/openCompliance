import { expect, test, type Page } from "@playwright/test";

import type { Check, WorkspaceAccess } from "../src/api";

const checksPath = "**/api/checks";
const access = { workspaceId: "transition-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const check = {
  id: "change-approval",
  title: "Fixture change approval",
  description: "Recorded result for an approved change.",
  repository: "example/transition-fixture",
  checkedAt: "2026-10-15T14:20:32Z",
  status: "passed",
  rule: "An independent approval must precede the merge.",
  observations: [],
} satisfies Check;

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

test("keeps navigation and protected data hidden during initial session loading", async ({ page }) => {
  let releaseChecks!: () => void;
  const pendingChecks = new Promise<void>((resolve) => { releaseChecks = resolve; });
  await page.route(checksPath, async (route) => {
    await pendingChecks;
    await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace" })).toHaveText("Loading workspace");
    await expect(page.getByRole("navigation")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Open navigation", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toHaveCount(0);
    await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toHaveCount(0);
    await expectNoHorizontalOverflow(page);
  } finally {
    releaseChecks();
  }

  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.getByLabel("Access code")).toBeVisible();
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expectNoHorizontalOverflow(page);
});

test("retains the authenticated workspace shell across native navigation links", async ({ page }) => {
  await page.route(checksPath, (route) => route.fulfill({ json: { access, checks: [check] } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/roadmap.json", (route) => route.fulfill({
    json: { milestones: [{
      id: "fixture", title: "Evidence sharing", description: "Share records with a reviewer.",
      items: [{ id: "review", title: "Review an evidence bundle", description: "Verify the received file.", status: "planned" }],
    }] },
  }));
  await page.route("**/roadmap-live/progress.json", (route) => route.fulfill({ status: 404 }));
  await page.goto("/");

  const heading = (name: string) => page.getByRole("heading", { name, exact: true, level: 1 });
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  const viewport = page.viewportSize()?.width ?? 1440;
  const compact = viewport < 1024;
  const openNavigation = async () => {
    if (!compact) {
      await expect(sidebar).toBeVisible();
      return sidebar;
    }
    await toggle.press("Enter");
    await expect(drawer).toBeVisible();
    return drawer;
  };

  await expect(heading("Overview")).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent checks", exact: true })
    .getByRole("link", { name: `${check.title} ${check.repository}`, exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);
  const timeOrigin = await page.evaluate(() => performance.timeOrigin);
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();
  if (compact) {
    await openNavigation();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(toggle).toBeFocused();
  }

  let active = "Overview";
  for (const [name, path] of [["Evidence", "/?view=evidence"], ["Roadmap", "/?view=roadmap"], ["Overview", "/"]] as const) {
    const navigation = await openNavigation();
    await expect(navigation.getByRole("link", { name: active, exact: true })).toHaveAttribute("aria-current", "page");
    const link = navigation.getByRole("link", { name, exact: true });
    await expect(link).toHaveAttribute("href", path);
    await link.press("Enter");
    await expect(page).toHaveURL(path);
    await expect(heading(name)).toBeVisible();
    expect(await page.evaluate(() => performance.timeOrigin)).toBe(timeOrigin);
    if (compact) await expect(drawer).toBeHidden();
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }
    if (name === "Evidence") await expect(page.getByRole("table", { name: "Checks", exact: true })).toBeVisible();
    if (name === "Roadmap") await expect(page.getByRole("progressbar", { name: "Roadmap completion", exact: true })).toBeVisible();
    await expectNoHorizontalOverflow(page);
    active = name;
  }
});

test("verifies session scope on protected links and history transitions without flashing prior evidence", async ({ page }) => {
  const operatorAccess = { workspaceId: "alpha", memberId: "operator-a", role: "operator" } satisfies WorkspaceAccess;
  const reviewerAccess = { workspaceId: "alpha", memberId: "reviewer-b", role: "reviewer" } satisfies WorkspaceAccess;
  const privateCheck = {
    ...check,
    id: "private",
    title: "Alpha internal check",
    description: "Private operator-only evidence description.",
    repository: "example/alpha-internal",
    observations: [{
      id: "obs-private",
      label: "Private observation",
      detail: "Sensitive operator-only detail.",
      recordedAt: "2026-10-15T14:20:32Z",
      source: "Synthetic fixture",
    }],
  } satisfies Check;
  const sharedCheck = {
    ...check,
    id: "shared",
    title: "Alpha shared check",
    description: "Shared reviewer evidence description.",
    repository: "example/alpha-shared",
    observations: [{
      id: "obs-shared",
      label: "Shared observation",
      detail: "Visible to reviewer.",
      recordedAt: "2026-10-15T14:20:32Z",
      source: "Synthetic fixture",
    }],
  } satisfies Check;

  let activeSession: "operator" | "reviewer" | "expired" = "operator";
  let holdChecks: Promise<void> | undefined;
  let releaseChecks: (() => void) | undefined;

  await page.route(checksPath, async (route) => {
    if (holdChecks) await holdChecks;
    if (activeSession === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (activeSession === "reviewer") return route.fulfill({ json: { access: reviewerAccess, checks: [sharedCheck] } });
    return route.fulfill({ json: { access: operatorAccess, checks: [privateCheck, sharedCheck] } });
  });
  await page.route("**/api/session", (route) => {
    if (activeSession === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: activeSession === "reviewer" ? reviewerAccess : operatorAccess });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/roadmap.json", (route) => route.fulfill({
    json: { milestones: [{ id: "m1", title: "Milestone", description: "Desc", items: [] }] },
  }));
  await page.route("**/roadmap-live/progress.json", (route) => route.fulfill({ status: 404 }));

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  const clickNav = async (name: string) => {
    if (compact) {
      await toggle.click();
      await expect(drawer).toBeVisible();
      await drawer.getByRole("link", { name, exact: true }).click();
    } else {
      await sidebar.getByRole("link", { name, exact: true }).click();
    }
  };

  await page.goto("/");
  await expect(page.getByRole("link", { name: `${privateCheck.title} ${privateCheck.repository}`, exact: true })).toBeVisible();
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();

  // Replace session with Reviewer B and hold /api/checks during Overview -> Evidence.
  activeSession = "reviewer";
  holdChecks = new Promise<void>((resolve) => { releaseChecks = resolve; });
  await page.evaluate(() => {
    const leaks: string[] = [];
    (window as unknown as { __leaks: string[]; __stopLeakObserver?: () => void }).__leaks = leaks;
    const observer = new MutationObserver(() => {
      const text = document.body.textContent ?? "";
      if (text.includes("Sensitive operator-only detail.") || text.includes("Private operator-only evidence description.")) {
        leaks.push(text.slice(0, 120));
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    (window as unknown as { __stopLeakObserver?: () => void }).__stopLeakObserver = () => observer.disconnect();
  });

  try {
    await clickNav("Evidence");
    await expect(page).toHaveURL("/?view=evidence");
    // While /api/checks is pending, show WorkspacePending inside the mounted shell with zero cached evidence.
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByText("Sensitive operator-only detail.")).toHaveCount(0);
    await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }
  } finally {
    holdChecks = undefined;
    releaseChecks?.();
  }

  await expect(page.getByRole("table", { name: "Checks", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: `${sharedCheck.title} ${sharedCheck.repository}`, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /Alpha internal check/ })).toHaveCount(0);
  await expect(page.getByText("Sensitive operator-only detail.")).toHaveCount(0);
  expect(await page.evaluate(() => {
    (window as unknown as { __stopLeakObserver?: () => void }).__stopLeakObserver?.();
    return (window as unknown as { __leaks: string[] }).__leaks;
  })).toEqual([]);

  // Navigating to Roadmap and returning via Back after expiry must not flash cached Reviewer evidence.
  await clickNav("Roadmap");
  await expect(page).toHaveURL("/?view=roadmap");
  await expect(page.getByRole("heading", { name: "Roadmap", exact: true, level: 1 })).toBeVisible();

  activeSession = "expired";
  await page.evaluate(() => {
    const leaks: string[] = [];
    (window as unknown as { __leaks: string[]; __stopLeakObserver?: () => void }).__leaks = leaks;
    const observer = new MutationObserver(() => {
      const text = document.body.textContent ?? "";
      if (text.includes("Alpha shared check") || text.includes("Visible to reviewer.")) {
        leaks.push(text.slice(0, 120));
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    (window as unknown as { __stopLeakObserver?: () => void }).__stopLeakObserver = () => observer.disconnect();
  });

  await page.goBack();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toBeVisible();
  expect(await page.evaluate(() => {
    (window as unknown as { __stopLeakObserver?: () => void }).__stopLeakObserver?.();
    return (window as unknown as { __leaks: string[] }).__leaks;
  })).toEqual([]);
  await expectNoHorizontalOverflow(page);
});

test("refreshes authorized checks when a new session for the same reviewer identity has narrower grants", async ({ page }) => {
  const sameReviewer = {
    workspaceId: "alpha",
    memberId: "external-reviewer",
    role: "reviewer",
  } satisfies WorkspaceAccess;
  const revokedCheck = {
    ...check,
    id: "revoked-grant",
    title: "Revoked audit check",
    description: "Evidence previously shared with external-reviewer.",
    repository: "example/revoked-repo",
    bundleAvailable: true,
    observations: [{
      id: "obs-revoked",
      label: "Revoked observation",
      detail: "Revoked grant observation detail.",
      recordedAt: "2026-10-15T14:20:32Z",
      source: "Synthetic fixture",
    }],
  } satisfies Check;
  const sharedCheck = {
    ...check,
    id: "shared",
    title: "Retained shared check",
    description: "Still granted to external-reviewer.",
    repository: "example/shared-repo",
  } satisfies Check;
  const secondSharedCheck = {
    ...check,
    id: "shared-two",
    title: "Second retained check",
    description: "Second check granted to external-reviewer.",
    repository: "example/shared-two",
  } satisfies Check;

  let narrowed = false;
  let holdChecks: Promise<void> | undefined;
  let releaseChecks: (() => void) | undefined;

  await page.route(checksPath, async (route) => {
    if (holdChecks) await holdChecks;
    return route.fulfill({
      json: {
        access: sameReviewer,
        checks: narrowed ? [sharedCheck, secondSharedCheck] : [revokedCheck, sharedCheck, secondSharedCheck],
      },
    });
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: sameReviewer }));

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const compact = viewportWidth < 1024;
  const narrowDetail = viewportWidth < 768;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const startLeakWatch = (targetSearch: string, terms: string[]) => page.evaluate(({ expectedSearch, forbidden }) => {
    const leaks: string[] = [];
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    globalState.__leaks = leaks;
    const observer = new MutationObserver(() => {
      if (window.location.search !== expectedSearch) return;
      const text = document.body.textContent ?? "";
      for (const term of forbidden) {
        if (text.includes(term)) leaks.push(term);
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    globalState.__stopLeakWatch = () => observer.disconnect();
  }, { expectedSearch: targetSearch, forbidden: terms });
  const readLeaks = () => page.evaluate(() => {
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    return globalState.__leaks;
  });

  await page.goto("/");
  const revokedLink = page.getByRole("link", { name: `${revokedCheck.title} ${revokedCheck.repository}`, exact: true });
  await expect(revokedLink).toBeVisible();
  const timeOrigin = await page.evaluate(() => performance.timeOrigin);
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();

  // Narrow grants for the exact same { workspaceId, memberId, role } and click the revoked check link.
  narrowed = true;
  holdChecks = new Promise<void>((resolve) => { releaseChecks = resolve; });
  await startLeakWatch("?view=evidence&check=revoked-grant", [
    "Revoked audit check",
    "Revoked grant observation detail.",
    "Download evidence",
    "Download verification bundle",
  ]);

  try {
    await revokedLink.click();
    await expect(page).toHaveURL("/?view=evidence&check=revoked-grant");
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Download verification bundle", exact: true })).toHaveCount(0);
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }
  } finally {
    holdChecks = undefined;
    releaseChecks?.();
  }

  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Download verification bundle", exact: true })).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  // Navigate to Back to checks (/?view=evidence) and verify keyboard CheckTable selection focus after refresh.
  await startLeakWatch("?view=evidence", ["Revoked audit check", "Revoked grant observation detail."]);
  await page.getByRole("link", { name: "Back to checks", exact: true }).click();
  await expect(page).toHaveURL("/?view=evidence");
  await expect(page.getByRole("button", { name: `${sharedCheck.title} ${sharedCheck.repository}`, exact: true })).toBeVisible();
  await expect(page.getByText("Revoked audit check")).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  const secondRowButton = page.getByRole("button", {
    name: `${secondSharedCheck.title} ${secondSharedCheck.repository}`,
    exact: true,
  });
  await secondRowButton.focus();
  await secondRowButton.press("Enter");
  await expect(page).toHaveURL("/?view=evidence&check=shared-two");
  if (narrowDetail) {
    await expect(page.getByRole("heading", { name: secondSharedCheck.title, exact: true, level: 2 })).toBeFocused();
  } else {
    await expect(page.getByRole("button", {
      name: `${secondSharedCheck.title} ${secondSharedCheck.repository}`,
      exact: true,
    })).toBeFocused();
  }

  // History Back/Forward also refreshes checks without exposing the revoked check or unmounting the shell.
  await startLeakWatch("?view=evidence&check=revoked-grant", [
    "Revoked audit check",
    "Download evidence",
    "Download verification bundle",
  ]);
  await page.goBack();
  await expect(page).toHaveURL("/?view=evidence&check=revoked-grant");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);

  await startLeakWatch("", ["Revoked audit check"]);
  await page.goBack();
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("link", { name: `${sharedCheck.title} ${sharedCheck.repository}`, exact: true })).toBeVisible();
  await expect(page.getByText("Revoked audit check")).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  await startLeakWatch("?view=evidence&check=revoked-grant", ["Revoked audit check", "Download evidence"]);
  await page.goForward();
  await expect(page).toHaveURL("/?view=evidence&check=revoked-grant");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(timeOrigin);
  if (originalSidebar) {
    expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
  }
  await expectNoHorizontalOverflow(page);
});

import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";

import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { paths } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";

/** Home's check result links, each named by its result and count ("Failed: 2 of 12 checks"), in order. */
async function expectCheckResultCounts(results: Locator, counts: readonly string[]) {
  const links = results.getByRole("link");
  await expect(links).toHaveCount(counts.length);
  for (const [index, count] of counts.entries()) {
    await expect(links.nth(index)).toHaveAccessibleName(new RegExp(`: ${count}$`));
  }
}

type ReviewResponse =
  paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

const checksPath = "**/api/check-summaries*";
const overviewPath = "**/api/overview";
const reviewDigest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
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

function toOverviewPayload(checks: readonly Check[], activeAccess?: WorkspaceAccess | null): Overview {
  let latestCheckedAt: string | null = null;
  let latestMs = -Infinity;
  for (const entry of checks) {
    const ms = Date.parse(entry.checkedAt);
    if (Number.isFinite(ms) && ms > latestMs) {
      latestMs = ms;
      latestCheckedAt = entry.checkedAt;
    }
  }
  return {
    ...(activeAccess !== undefined ? { access: activeAccess } : {}),
    total: checks.length,
    passed: checks.filter((entry) => entry.status === "passed").length,
    failed: checks.filter((entry) => entry.status === "failed").length,
    insufficientEvidence: checks.filter((entry) => entry.status === "insufficient_evidence").length,
    tenantCount: 0, repositoryCount: new Set(checks.map((entry) => entry.repository)).size,
    latestCheckedAt,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt, status }) => ({
      id,
      title,
      repository,
      checkedAt,
      status,
    })),
  };
}

async function mockOptionalOperatorPanels(page: Page) {
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
}

function mockReviewEndpoint(
  page: Page,
  resolveScope: () => { access: WorkspaceAccess; checks: Check[] } | null,
) {
  return page.route("**/api/checks/*/review", (route) => {
    const current = resolveScope();
    if (!current) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    const match = /\/api\/checks\/([^/]+)\/review$/.exec(new URL(route.request().url()).pathname);
    const checkId = match?.[1] ? decodeURIComponent(match[1]) : "";
    const target = current.checks.find((entry) => entry.id === checkId);
    if (!target) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    const payload: ReviewResponse = {
      workspaceId: current.access.workspaceId,
      memberId: current.access.memberId,
      role: current.access.role,
      checkId: target.id,
      evidenceRevisionDigest: reviewDigest,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: target,
    };
    return route.fulfill({ json: payload });
  });
}

function staleRefreshRetry(page: Page) {
  return page
    .getByRole("region", { name: "Workspace refresh status", exact: true })
    .getByRole("button", { name: "Retry", exact: true });
}

function evidenceLoadErrorRetry(page: Page) {
  return page
    .getByRole("region", { name: "Could not load evidence", exact: true })
    .getByRole("button", { name: "Retry", exact: true });
}

async function markSpaInstance(page: Page): Promise<string> {
  return page.evaluate(() => {
    const win = window as unknown as { __ocSpaInstance?: string };
    win.__ocSpaInstance ??= `${Date.now()}-${Math.random()}`;
    return win.__ocSpaInstance;
  });
}

async function readSpaInstance(page: Page): Promise<string | undefined> {
  return page.evaluate(() => (window as unknown as { __ocSpaInstance?: string }).__ocSpaInstance);
}

test("keeps navigation and protected data hidden during initial session loading", async ({ page }) => {
  let releaseSession!: () => void;
  const pendingSession = new Promise<void>((resolve) => { releaseSession = resolve; });
  let checksRequests = 0;
  let overviewRequests = 0;
  await page.route("**/api/session", async (route) => {
    await pendingSession;
    await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route(overviewPath, (route) => {
    overviewRequests += 1;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await routeChecks(page, (route) => {
    checksRequests += 1;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace" })).toHaveText("Loading workspace");
    await expect(page.getByRole("navigation")).toHaveCount(0);
    await expect(navigationToggle(page)).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toHaveCount(0);
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toHaveCount(0);
  } finally {
    releaseSession();
  }

  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();
  await expect(page.getByRole("navigation")).toHaveCount(0);
  expect(checksRequests).toBe(0);
  expect(overviewRequests).toBe(0);
});

test("retains the authenticated workspace shell across native navigation links", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  await mockOptionalOperatorPanels(page);
  await page.route(overviewPath, (route) => route.fulfill({ json: toOverviewPayload([check], access) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [check] } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await mockReviewEndpoint(page, () => ({ access, checks: [check] }));
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access, engagements: [], nextAfter: null } }));
  await page.goto("/");

  const heading = (name: string) => page.getByRole("heading", { name, exact: true, level: 1 });
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = navigationToggle(page);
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

  await expect(heading("Home")).toBeVisible();
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results").getByRole("link", { name: /: 1 of 1 check$/ })).toBeVisible();
  const spaInstance = await markSpaInstance(page);
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();
  if (compact) {
    await openNavigation();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(toggle).toBeFocused();
  }

  let active = "Home";
  for (const [name, linkHref, expectedPath, expectedHeading] of [
    ["Evidence", "/evidence", "/evidence", "Evidence"],
    ["Audits", "/audits", "/audits/engagements", "Audits"],
    ["Home", "/", "/", "Home"],
  ] as const) {
    const navigation = await openNavigation();
    await expect(navigation.getByRole("link", { name: active, exact: true })).toHaveAttribute("aria-current", "page");
    const link = navigation.getByRole("link", { name, exact: true });
    await expect(link).toHaveAttribute("href", linkHref);
    await link.press("Enter");
    await expect(page).toHaveURL(expectedPath);
    await expect(heading(expectedHeading)).toBeVisible();
    expect(await readSpaInstance(page)).toBe(spaInstance);
    if (compact) await expect(drawer).toBeHidden();
    // Below 640 px the sheet holds input while it slides away and then returns focus to More; the next key press
    // waits for that, as a member's next tap does.
    if (viewport < 640) await expect(toggle).toBeFocused();
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }
    if (name === "Evidence") await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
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

  await mockOptionalOperatorPanels(page);
  await page.route(overviewPath, (route) => {
    if (activeSession === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (activeSession === "reviewer") return route.fulfill({ json: toOverviewPayload([sharedCheck], reviewerAccess) });
    return route.fulfill({ json: toOverviewPayload([privateCheck, sharedCheck], operatorAccess) });
  });
  await routeChecks(page, async (route) => {
    if (holdChecks) await holdChecks;
    if (activeSession === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (activeSession === "reviewer") return route.fulfill({ json: { access: reviewerAccess, checks: [sharedCheck] } });
    return route.fulfill({ json: { access: operatorAccess, checks: [privateCheck, sharedCheck] } });
  });
  await page.route("**/api/session", (route) => {
    if (activeSession === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: activeSession === "reviewer" ? reviewerAccess : operatorAccess });
  });
  await mockReviewEndpoint(page, () => {
    if (activeSession === "expired") return null;
    if (activeSession === "reviewer") return { access: reviewerAccess, checks: [sharedCheck] };
    return { access: operatorAccess, checks: [privateCheck, sharedCheck] };
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/audit-engagements*", (route) => {
    if (activeSession === "expired") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({
      json: { access: activeSession === "reviewer" ? reviewerAccess : operatorAccess, engagements: [], nextAfter: null },
    });
  });

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = navigationToggle(page);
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
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results").getByRole("link", { name: /: 2 of 2 checks$/ })).toBeVisible();
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();

  // Replace session with Reviewer B and hold /api/check-summaries during Overview -> Evidence.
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
    await expect(page).toHaveURL("/evidence");
    // While /api/check-summaries is pending, show WorkspacePending inside the mounted shell with zero cached evidence.
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByText("Sensitive operator-only detail.")).toHaveCount(0);
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }
  } finally {
    holdChecks = undefined;
    releaseChecks?.();
  }

  await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: `${sharedCheck.title} ${sharedCheck.repository}`, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /Alpha internal check/ })).toHaveCount(0);
  await expect(page.getByText("Sensitive operator-only detail.")).toHaveCount(0);
  expect(await page.evaluate(() => {
    (window as unknown as { __stopLeakObserver?: () => void }).__stopLeakObserver?.();
    return (window as unknown as { __leaks: string[] }).__leaks;
  })).toEqual([]);

  // Navigating to Audit engagements and returning via Back after expiry must not flash cached Reviewer evidence.
  await clickNav("Audits");
  await expect(page).toHaveURL("/audits/engagements");
  await expect(page.getByRole("heading", { name: "Audits", exact: true, level: 1 })).toBeVisible();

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

  await page.route(overviewPath, (route) => route.fulfill({
    json: toOverviewPayload(
      narrowed ? [sharedCheck, secondSharedCheck] : [revokedCheck, sharedCheck, secondSharedCheck],
      sameReviewer,
    ),
  }));
  await routeChecks(page, async (route) => {
    if (holdChecks) await holdChecks;
    return route.fulfill({
      json: {
        access: sameReviewer,
        checks: narrowed ? [sharedCheck, secondSharedCheck] : [revokedCheck, sharedCheck, secondSharedCheck],
      },
    });
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: sameReviewer }));
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: sameReviewer,
      asOf: "2026-10-15T14:20:32Z",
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
  await mockReviewEndpoint(page, () => ({
    access: sameReviewer,
    checks: narrowed ? [sharedCheck, secondSharedCheck] : [revokedCheck, sharedCheck, secondSharedCheck],
  }));

  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const startLeakWatch = (targetSearch: string, terms: string[]) => page.evaluate(({ expectedSearch, forbidden }) => {
    const leaks: string[] = [];
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    globalState.__leaks = leaks;
    const observer = new MutationObserver(() => {
      if (window.location.pathname + window.location.search !== expectedSearch) return;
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

  await page.goto("/evidence");
  await expect(page.getByRole("link", { name: `${revokedCheck.title} ${revokedCheck.repository}`, exact: true })).toBeVisible();
  const spaInstance = await markSpaInstance(page);
  const originalSidebar = await sidebar.elementHandle();
  expect(originalSidebar).not.toBeNull();

  await sidebar.getByRole("link", { name: "My work", exact: true }).click();
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();

  await page.getByRole("main").evaluate((main, href) => {
    const link = document.createElement("a");
    link.href = href;
    link.textContent = "Open target check";
    link.dataset.testRevokedLink = "1";
    main.appendChild(link);
  }, `/evidence?check=${revokedCheck.id}`);
  const revokedLink = page.getByRole("link", { name: "Open target check", exact: true });
  await expect(revokedLink).toBeVisible();

  // Narrow grants for the exact same { workspaceId, memberId, role } and click the revoked check link.
  narrowed = true;
  holdChecks = new Promise<void>((resolve) => { releaseChecks = resolve; });
  await startLeakWatch("/evidence?check=revoked-grant", [
    "Revoked audit check",
    "Revoked grant observation detail.",
    "Download evidence",
    "Download verification bundle",
  ]);

  try {
    await revokedLink.click();
    await expect(page).toHaveURL("/evidence?check=revoked-grant");
    await page.evaluate(() => document.querySelector("[data-test-revoked-link]")?.remove());
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
    expect(await sidebar.evaluate((element, original) => element === original, originalSidebar!)).toBe(true);
  } finally {
    holdChecks = undefined;
    releaseChecks?.();
  }

  await expect(page.getByRole("heading", { name: "Check not found", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  // Navigate to Back to checks (/evidence) and verify keyboard CheckTable selection focus after refresh.
  await startLeakWatch("/evidence", ["Revoked audit check", "Revoked grant observation detail."]);
  await page.getByRole("link", { name: "Back to checks", exact: true }).click();
  await expect(page).toHaveURL("/evidence");
  await expect(page.getByRole("link", { name: `${sharedCheck.title} ${sharedCheck.repository}`, exact: true })).toBeVisible();
  await expect(page.getByText("Revoked audit check")).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  const secondRowLink = page.getByRole("link", {
    name: `${secondSharedCheck.title} ${secondSharedCheck.repository}`,
    exact: true,
  });
  await secondRowLink.focus();
  await secondRowLink.press("Enter");
  await expect(page).toHaveURL("/evidence?check=shared-two");
  await expect(secondRowLink).toBeFocused();

  // History Back/Forward also refreshes checks without exposing the revoked check or unmounting the shell.
  await startLeakWatch("/evidence?check=revoked-grant", [
    "Revoked audit check",
    "Download evidence",
    "Download verification bundle",
  ]);
  await page.goBack();
  await expect(page).toHaveURL("/evidence?check=revoked-grant");
  await expect(page.getByRole("heading", { name: "Check not found", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);

  await startLeakWatch("/my-work", ["Revoked audit check"]);
  await page.goBack();
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  await expect(page.getByText("Revoked audit check")).toHaveCount(0);
  expect(await readLeaks()).toEqual([]);

  await startLeakWatch("/evidence?check=revoked-grant", ["Revoked audit check", "Download evidence"]);
  await page.goForward();
  await expect(page).toHaveURL("/evidence?check=revoked-grant");
  await expect(page.getByRole("heading", { name: "Check not found", exact: true })).toBeVisible();
  expect(await readLeaks()).toEqual([]);
  expect(await readSpaInstance(page)).toBe(spaInstance);
  expect(await sidebar.evaluate((element, original) => element === original, originalSidebar!)).toBe(true);
  await originalSidebar!.dispose();

  // Verify the < 1024 px EvidenceWorkspace heading-focus branch inline at 360 x 800 without a separate @narrow run.
  await page.setViewportSize({ width: 360, height: 800 });
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 64rem)").matches))
    .toBe(true);
  await page.goto("/evidence");
  const compactSecondRowLink = page.getByRole("link", {
    name: `${secondSharedCheck.title} ${secondSharedCheck.repository}`,
    exact: true,
  });
  await expect(compactSecondRowLink).toBeVisible();
  await compactSecondRowLink.focus();
  await compactSecondRowLink.press("Enter");
  await expect(page).toHaveURL("/evidence?check=shared-two");
  await expect(page.getByRole("heading", { name: secondSharedCheck.title, exact: true, level: 2 })).toBeFocused();
  await page.goto("/evidence?check=shared");
  await expect(page.getByRole("heading", { name: sharedCheck.title, exact: true, level: 2 })).toBeFocused();
});

test("ignores stale in-flight session monitor 401 after newer checks confirm the same identity, then honors newer 401", async ({ page }) => {
  let releaseStaleSession!: () => void;
  let staleSessionSettled!: () => void;
  const holdStaleSession = new Promise<void>((resolve) => { releaseStaleSession = resolve; });
  const staleCompleted = new Promise<void>((resolve) => { staleSessionSettled = resolve; });
  let staleSessionHeld!: () => void;
  const staleSessionArrived = new Promise<void>((resolve) => { staleSessionHeld = resolve; });
  let sessionCallCount = 0;
  let overviewCallCount = 0;
  let checksCallCount = 0;

  await mockOptionalOperatorPanels(page);
  await page.route(overviewPath, (route) => {
    overviewCallCount += 1;
    return route.fulfill({ json: toOverviewPayload([check], access) });
  });
  await routeChecks(page, (route) => {
    checksCallCount += 1;
    return route.fulfill({ json: { access, checks: [check] } });
  });
  await mockReviewEndpoint(page, () => ({ access, checks: [check] }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", async (route) => {
    sessionCallCount += 1;
    if (sessionCallCount === 1) return route.fulfill({ json: access });
    if (sessionCallCount === 2) {
      staleSessionHeld();
      await holdStaleSession;
      try {
        await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      } finally {
        staleSessionSettled();
      }
      return;
    }
    await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = navigationToggle(page);
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });

  try {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
    await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results").getByRole("link", { name: /: 1 of 1 check$/ })).toBeVisible();
    expect(overviewCallCount).toBeGreaterThanOrEqual(1);
    expect(checksCallCount).toBe(0);
    const spaInstance = await markSpaInstance(page);
    const originalSidebar = compact ? undefined : await sidebar.elementHandle();

    // 1. Start an old in-flight GET /api/session monitor check and hold it. Wait for the route to hold it: the request
    // event fires before the route handler counts the call.
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await staleSessionArrived;
    expect(sessionCallCount).toBe(2);

    // 2. Start & complete a newer GET /api/check-summaries confirming authorization for the exact same identity.
    const newerChecksDone = page.waitForResponse(checksPath);
    if (compact) {
      await toggle.click();
      await expect(drawer).toBeVisible();
      await drawer.getByRole("link", { name: "Evidence", exact: true }).click();
    } else {
      await sidebar.getByRole("link", { name: "Evidence", exact: true }).click();
    }
    await newerChecksDone;
    expect(checksCallCount).toBeGreaterThanOrEqual(1);
    await expect(page).toHaveURL("/evidence");
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();

    // 3. Release the older in-flight GET /api/session with 401 -> must NOT sign out or unmount shell.
    const staleSessionResponse = page.waitForResponse("**/api/session");
    releaseStaleSession();
    await staleCompleted;
    expect((await staleSessionResponse).status()).toBe(401);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
    expect(await readSpaInstance(page)).toBe(spaInstance);
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }

    // 4. Trigger a genuinely newer GET /api/session returning 401 -> must sign out cleanly.
    const secondSessionResponse = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await secondSessionResponse).status()).toBe(401);
    expect(sessionCallCount).toBe(3);
    await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
  } finally {
    releaseStaleSession();
  }
});

test("honors held session 401 when a newer checks Retry fails with 503 after or during the probe", async ({ page }) => {
  const bundledCheck = {
    ...check,
    id: "bundled-approval",
    title: "Bundled approval check",
    description: "Confidential check description.",
    bundleAvailable: true,
    observations: [{
      id: "obs-1",
      label: "Merged pull request",
      detail: "Confidential observation detail.",
      recordedAt: "2026-10-15T14:20:32Z",
      source: "Synthetic fixture",
    }],
  } satisfies Check;

  let checksMode: "ok" | "503" = "ok";
  let sessionStatus: 503 | 401 = 503;
  let admitSession = true;
  let holdNextSession401 = false;
  const session401Gates: Array<() => void> = [];
  const checks503Gates: Array<() => void> = [];
  let holdChecks503 = false;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReviewEndpoint(page, () => ({ access, checks: [bundledCheck] }));
  await page.route("**/api/session", async (route) => {
    if (route.request().method() === "POST") {
      admitSession = true;
      return route.fulfill({ status: 204 });
    }
    if (admitSession) {
      admitSession = false;
      return route.fulfill({ json: access });
    }
    if (sessionStatus === 503) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (holdNextSession401) {
      holdNextSession401 = false;
      await new Promise<void>((resolve) => { session401Gates.push(resolve); });
    }
    await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await routeChecks(page, async (route) => {
    if (checksMode === "ok") {
      return route.fulfill({ json: { access, checks: [bundledCheck] } });
    }
    if (holdChecks503) {
      await new Promise<void>((resolve) => { checks503Gates.push(resolve); });
    }
    await route.fulfill({ status: 503, json: { error: "unavailable" } });
  });

  try {
    // --- Case A: Retry /api/check-summaries returns 503 BEFORE held /api/session 401 is released ---
    await page.goto("/?view=evidence");
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
    await expect(page.getByText("Confidential observation detail.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toBeVisible();

    // Transient monitor 503 shows workspace stale Retry banner while retaining cached view.
    const transientSession = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await transientSession).status()).toBe(503);
    const retryButton = staleRefreshRetry(page);
    await expect(retryButton).toBeVisible();

    // Hold next /api/session probe's 401 (sessionSeq = S).
    sessionStatus = 401;
    holdNextSession401 = true;
    const heldProbeStarted = page.waitForRequest("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await heldProbeStarted;

    // Trigger same-view /api/check-summaries Retry (checksSeq = C > S) returning 503.
    checksMode = "503";
    const retryChecksDone = page.waitForResponse(checksPath);
    await retryButton.click();
    expect((await retryChecksDone).status()).toBe(503);

    // Release the held 401 -> must discard all cached rows, details, and download controls!
    const deniedSession = page.waitForResponse("**/api/session");
    session401Gates.shift()?.();
    expect((await deniedSession).status()).toBe(401);
    await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByText("Confidential check description.")).toHaveCount(0);
    await expect(page.getByText("Confidential observation detail.")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);

    // --- Case B: Held /api/session 401 is released WHILE 503 /api/check-summaries Retry is STILL in flight ---
    checksMode = "ok";
    sessionStatus = 503;
    await page.getByLabel("Sign-in link or code").fill("synthetic-code");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toBeVisible();

    const compact = (page.viewportSize()?.width ?? 1440) < 1024;
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const originalSidebar = compact ? undefined : await sidebar.elementHandle();

    const transientSession2 = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await transientSession2).status()).toBe(503);
    await expect(retryButton).toBeVisible();

    // Hold next /api/session probe's 401, then start and hold same-view /api/check-summaries Retry.
    sessionStatus = 401;
    holdNextSession401 = true;
    const heldProbe2Started = page.waitForRequest("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await heldProbe2Started;

    checksMode = "503";
    holdChecks503 = true;
    const heldRetryStarted = page.waitForRequest(checksPath);
    await retryButton.click();
    await heldRetryStarted;

    // Release 401 WHILE /api/check-summaries Retry is still pending -> protected content & downloads hide immediately!
    const deniedSession2 = page.waitForResponse("**/api/session");
    session401Gates.shift()?.();
    expect((await deniedSession2).status()).toBe(401);

    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByText("Confidential check description.")).toHaveCount(0);
    await expect(page.getByText("Confidential observation detail.")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }

    // Watch for any synchronous flash when the held /api/check-summaries Retry resolves with 503.
    await page.evaluate(() => {
      const leaks: string[] = [];
      (window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void }).__leaks = leaks;
      const observer = new MutationObserver(() => {
        const text = document.body.textContent ?? "";
        for (const forbidden of [
          "Bundled approval check",
          "Confidential check description.",
          "Confidential observation detail.",
          "Download evidence",
          "Download verification bundle",
        ]) {
          if (text.includes(forbidden)) leaks.push(forbidden);
        }
      });
      observer.observe(document.body, { childList: true, subtree: true, characterData: true });
      (window as unknown as { __stopLeakWatch?: () => void }).__stopLeakWatch = () => observer.disconnect();
    });

    const retryChecks2Done = page.waitForResponse(checksPath);
    holdChecks503 = false;
    checks503Gates.shift()?.();
    expect((await retryChecks2Done).status()).toBe(503);

    await expect(page.getByRole("heading", { name: "Sign in to view evidence", exact: true })).toBeVisible();
    expect(await page.evaluate(() => {
      (window as unknown as { __stopLeakWatch?: () => void }).__stopLeakWatch?.();
      return (window as unknown as { __leaks: string[] }).__leaks;
    })).toEqual([]);
  } finally {
    while (session401Gates.length) session401Gates.shift()?.();
    while (checks503Gates.length) checks503Gates.shift()?.();
  }
});

test("keeps cached evidence hidden across 401 then same-identity 200 session probes until fresh post-session checks succeed", async ({ page }) => {
  const reviewerIdentity = {
    workspaceId: "alpha",
    memberId: "external-reviewer",
    role: "reviewer",
  } satisfies WorkspaceAccess;
  const revokedBundledCheck = {
    ...check,
    id: "revoked-bundled",
    title: "Revoked bundled check",
    description: "Revoked check description.",
    repository: "example/revoked-bundled",
    bundleAvailable: true,
    observations: [{
      id: "obs-revoked-bundle",
      label: "Revoked observation",
      detail: "Revoked confidential detail.",
      recordedAt: "2026-10-15T14:20:32Z",
      source: "Synthetic fixture",
    }],
  } satisfies Check;
  const retainedCheck = {
    ...check,
    id: "retained-shared",
    title: "Retained shared check",
    description: "Authorized narrower check description.",
    repository: "example/retained-shared",
  } satisfies Check;

  type ChecksPlan = "broad_200" | "narrow_200" | "hold_broad_200" | "hold_narrow_200" | "hold_503";
  type HeldChecksHandle = {
    release: () => Promise<void>;
  };

  let checksPlan: ChecksPlan = "broad_200";
  let sessionBehavior: "503" | "hold_401" | "200" = "200";
  const sessionGates: Array<() => void> = [];
  const heldChecksQueue: HeldChecksHandle[] = [];

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReviewEndpoint(page, () => ({
    access: reviewerIdentity,
    checks: [revokedBundledCheck, retainedCheck],
  }));
  await page.route("**/api/session", async (route) => {
    if (sessionBehavior === "503") {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (sessionBehavior === "hold_401") {
      await new Promise<void>((resolve) => { sessionGates.push(resolve); });
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: reviewerIdentity });
  });
  await routeChecks(page, async (route) => {
    const mode = checksPlan;
    if (mode === "broad_200") {
      return route.fulfill({ json: { access: reviewerIdentity, checks: [revokedBundledCheck, retainedCheck] } });
    }
    if (mode === "narrow_200") {
      return route.fulfill({ json: { access: reviewerIdentity, checks: [retainedCheck] } });
    }
    let releaseGate!: () => void;
    let markSettled!: () => void;
    const gate = new Promise<void>((resolve) => { releaseGate = resolve; });
    const settled = new Promise<void>((resolve) => { markSettled = resolve; });
    heldChecksQueue.push({
      release: async () => {
        releaseGate();
        await settled;
      },
    });
    await gate;
    try {
      if (mode === "hold_503") {
        await route.fulfill({ status: 503, json: { error: "unavailable" } });
      } else if (mode === "hold_broad_200") {
        await route.fulfill({ json: { access: reviewerIdentity, checks: [revokedBundledCheck, retainedCheck] } });
      } else {
        await route.fulfill({ json: { access: reviewerIdentity, checks: [retainedCheck] } });
      }
    } catch {
      // Client AbortController cancellation may settle the request before route.fulfill completes.
    } finally {
      markSettled();
    }
  });

  const startLeakWatch = () => page.evaluate(() => {
    const leaks: string[] = [];
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    globalState.__leaks = leaks;
    const observer = new MutationObserver(() => {
      const text = document.body.textContent ?? "";
      for (const forbidden of [
        "Revoked bundled check",
        "Revoked check description.",
        "Revoked confidential detail.",
        "Download verification bundle",
      ]) {
        if (text.includes(forbidden)) leaks.push(forbidden);
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    globalState.__stopLeakWatch = () => observer.disconnect();
  });
  const readLeaks = () => page.evaluate(() => {
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    return globalState.__leaks;
  });

  try {
    // --- Subcase A: Held broader GET /api/check-summaries #1 (200) is superseded after /api/session 401 -> same-identity 200 ---
    await page.goto("/?view=evidence");
    await expect(page.getByText("Revoked confidential detail.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toBeVisible();

    sessionBehavior = "503";
    const staleSession = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await staleSession).status()).toBe(503);
    const staleRetry = staleRefreshRetry(page);
    await expect(staleRetry).toBeVisible();

    // Start Probe #1 (held 401), then start and hold broader GET /api/check-summaries #1 ([revokedBundledCheck, retainedCheck]).
    sessionBehavior = "hold_401";
    const probe1Started = page.waitForRequest("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await probe1Started;

    checksPlan = "hold_broad_200";
    const broadChecks1Started = page.waitForRequest(checksPath);
    await staleRetry.click();
    await broadChecks1Started;
    await expect.poll(() => heldChecksQueue.length).toBe(1);

    // 1) Probe #1 returns 401 while broader GET /api/check-summaries #1 is held -> gate hides cached evidence & downloads.
    const probe1Done = page.waitForResponse("**/api/session");
    sessionGates.shift()?.();
    expect((await probe1Done).status()).toBe(401);
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByText("Revoked confidential detail.")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);

    // 2) Newer /api/session Probe #2 returns 200 OK (sameAccess) -> supersedes #1 and starts fresh held GET /api/check-summaries #2!
    await startLeakWatch();
    checksPlan = "hold_narrow_200";
    sessionBehavior = "200";
    const freshChecks2Started = page.waitForRequest(checksPath);
    const probe2Done = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await probe2Done).status()).toBe(200);
    await freshChecks2Started;
    await expect.poll(() => heldChecksQueue.length).toBe(2);

    // 3) Release held broader GET /api/check-summaries #1 (200 returning [revokedBundledCheck, retainedCheck]) while #2 is STILL held!
    const broadChecks1 = heldChecksQueue.shift()!;
    await broadChecks1.release();
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByText("Revoked bundled check")).toHaveCount(0);
    await expect(page.getByText("Revoked confidential detail.")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
    expect(await readLeaks()).toEqual([]);

    // 4) Release fresh post-session GET /api/check-summaries #2 (200 returning [retainedCheck]) -> only retainedCheck renders!
    await startLeakWatch();
    const freshChecks2Done = page.waitForResponse(checksPath);
    const freshChecks2 = heldChecksQueue.shift()!;
    await freshChecks2.release();
    expect((await freshChecks2Done).status()).toBe(200);
    await expect(page.getByRole("link", { name: `${retainedCheck.title} ${retainedCheck.repository}`, exact: true })).toBeVisible();
    await expect(page.getByText("Revoked bundled check")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
    expect(await readLeaks()).toEqual([]);

    // --- Subcase B: Post-session GET /api/check-summaries #2 fails with 503 -> transitions to error + Retry (never exposes cached evidence) ---
    checksPlan = "broad_200";
    sessionBehavior = "200";
    await page.reload();
    await expect(page.getByText("Revoked confidential detail.")).toBeVisible();
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toBeVisible();

    sessionBehavior = "503";
    const staleSessionB = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await staleSessionB).status()).toBe(503);
    await expect(staleRetry).toBeVisible();

    sessionBehavior = "hold_401";
    const probe1BStarted = page.waitForRequest("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await probe1BStarted;

    checksPlan = "hold_broad_200";
    const checks1BStarted = page.waitForRequest(checksPath);
    await staleRetry.click();
    await checks1BStarted;

    const probe1BDone = page.waitForResponse("**/api/session");
    sessionGates.shift()?.();
    expect((await probe1BDone).status()).toBe(401);
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();

    await startLeakWatch();
    checksPlan = "hold_503";
    sessionBehavior = "200";
    const checks2BStarted = page.waitForRequest(checksPath);
    const probe2BDone = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await probe2BDone).status()).toBe(200);
    await checks2BStarted;
    await expect.poll(() => heldChecksQueue.length).toBe(2);

    // Release superseded #1 (broad 200), then release post-session #2 (503) -> error banner with Retry, zero cached leak!
    await heldChecksQueue.shift()!.release();
    const checks2B503Done = page.waitForResponse(checksPath);
    await heldChecksQueue.shift()!.release();
    expect((await checks2B503Done).status()).toBe(503);

    await expect(page.getByRole("heading", { name: "Could not load evidence", exact: true })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByText("Revoked confidential detail.")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Download evidence", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
    expect(await readLeaks()).toEqual([]);

    // Scoped workspace error Retry succeeds with narrower grants -> only retainedCheck renders!
    await startLeakWatch();
    checksPlan = "narrow_200";
    await evidenceLoadErrorRetry(page).click();
    await expect(page.getByRole("link", { name: `${retainedCheck.title} ${retainedCheck.repository}`, exact: true })).toBeVisible();
    await expect(page.getByText("Revoked bundled check")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More check actions", exact: true })).toHaveCount(0);
    expect(await readLeaks()).toEqual([]);
  } finally {
    while (sessionGates.length) sessionGates.shift()?.();
    while (heldChecksQueue.length) await heldChecksQueue.shift()!.release();
  }
});

test("renders Home from GET /api/overview without fetching GET /api/check-summaries and gates Home <-> Evidence transitions", async ({ page }) => {
  const recentFive: Check[] = [
    { ...check, id: "recent-1", title: "Recent check one", repository: "example/repo-a", checkedAt: "2026-11-26T10:05:00Z", status: "passed" },
    { ...check, id: "recent-2", title: "Recent check two", repository: "example/repo-b", checkedAt: "2026-11-26T10:04:00Z", status: "failed" },
    { ...check, id: "recent-3", title: "Recent check three", repository: "example/repo-c", checkedAt: "2026-11-26T10:03:00Z", status: "insufficient_evidence" },
    { ...check, id: "recent-4", title: "Recent check four", repository: "example/repo-d", checkedAt: "2026-11-26T10:02:00Z", status: "passed" },
    { ...check, id: "recent-5", title: "Recent check five", repository: "example/repo-a", checkedAt: "2026-11-26T10:01:00Z", status: "passed" },
  ];
  const fullEvidenceChecks: Check[] = [
    ...recentFive,
    { ...check, id: "older-6", title: "Older sixth check", repository: "example/repo-b", checkedAt: "2026-11-25T09:00:00Z", status: "passed" },
  ];
  const aggregateOverview: Overview = {
    access,
    total: 12,
    passed: 7,
    failed: 2,
    insufficientEvidence: 3,
    tenantCount: 0, repositoryCount: 4,
    latestCheckedAt: "2026-11-26T10:05:00Z",
    recentChecks: recentFive.map(({ id, title, repository, checkedAt, status }) => ({
      id,
      title,
      repository,
      checkedAt,
      status,
    })),
  };

  let overviewCalls = 0;
  let checksCalls = 0;
  let sessionStatus: 200 | 503 = 200;
  let holdOverview: Promise<void> | undefined;
  let releaseOverview: (() => void) | undefined;
  let holdChecks: Promise<void> | undefined;
  let releaseChecks: (() => void) | undefined;

  await mockOptionalOperatorPanels(page);
  await mockReviewEndpoint(page, () => ({ access, checks: fullEvidenceChecks }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access, engagements: [], nextAfter: null } }));
  await page.route("**/api/session", (route) =>
    sessionStatus === 503
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ json: access }),
  );
  await page.route(overviewPath, async (route) => {
    overviewCalls += 1;
    if (holdOverview) await holdOverview;
    return route.fulfill({ json: aggregateOverview });
  });
  await routeChecks(page, async (route) => {
    checksCalls += 1;
    if (holdChecks) await holdChecks;
    return route.fulfill({ json: { access, checks: fullEvidenceChecks } });
  });

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = navigationToggle(page);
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

  // 1. Initial Overview load fetches GET /api/overview ONLY (checksCalls === 0) and renders aggregate totals > recentChecks.length!
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
  expect(overviewCalls).toBeGreaterThanOrEqual(1);
  expect(checksCalls).toBe(0);

  const results = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");
  await expectCheckResultCounts(results, ["2 of 12 checks", "3 of 12 checks", "7 of 12 checks"]);

  const spaInstance = await markSpaInstance(page);
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();

  // 2. Same-view Overview Retry fetches GET /api/overview ONLY (checksCalls stays 0).
  sessionStatus = 503;
  const staleProbe = page.waitForResponse("**/api/session");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  expect((await staleProbe).status()).toBe(503);
  await expect(staleRefreshRetry(page)).toBeVisible();
  sessionStatus = 200;
  const overviewBeforeRetry = overviewCalls;
  await staleRefreshRetry(page).click();
  await expect.poll(() => overviewCalls).toBeGreaterThan(overviewBeforeRetry);
  expect(checksCalls).toBe(0);

  // 3. Overview -> Evidence waits behind WorkspacePending("evidence") inside mounted shell until GET /api/check-summaries succeeds.
  holdChecks = new Promise<void>((resolve) => { releaseChecks = resolve; });
  try {
    await clickNav("Evidence");
    await expect(page).toHaveURL("/evidence");
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
    if (originalSidebar) {
      expect(await sidebar.evaluate((el, orig) => el === orig, originalSidebar)).toBe(true);
    }
  } finally {
    holdChecks = undefined;
    releaseChecks?.();
  }
  await expect(page.getByRole("link", { name: "Older sixth check example/repo-b", exact: true })).toBeVisible();
  const checksAfterEvidence = checksCalls;
  expect(checksAfterEvidence).toBeGreaterThanOrEqual(1);

  // 4. Evidence -> Overview waits behind WorkspacePending("overview") until GET /api/overview succeeds, making ZERO GET /api/check-summaries calls!
  holdOverview = new Promise<void>((resolve) => { releaseOverview = resolve; });
  try {
    await clickNav("Home");
    await expect(page).toHaveURL("/");
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace overview" })).toBeVisible();
    await expect(results).toHaveCount(0);
  } finally {
    holdOverview = undefined;
    releaseOverview?.();
  }
  await expectCheckResultCounts(results, ["2 of 12 checks", "3 of 12 checks", "7 of 12 checks"]);
  expect(checksCalls).toBe(checksAfterEvidence);

  // 5. Audit engagements -> Overview and Back/Forward into Overview also issue GET /api/overview ONLY (checksCalls unchanged).
  await clickNav("Audits");
  await expect(page).toHaveURL("/audits/engagements");
  const overviewBeforeBack = overviewCalls;
  await page.goBack();
  await expect(page).toHaveURL("/");
  await expectCheckResultCounts(results, ["2 of 12 checks", "3 of 12 checks", "7 of 12 checks"]);
  expect(overviewCalls).toBeGreaterThan(overviewBeforeBack);
  expect(checksCalls).toBe(checksAfterEvidence);
  expect(await readSpaInstance(page)).toBe(spaInstance);
});

test("offers a retry when an Overview timestamp cannot be rendered", async ({ page }) => {
  let valid = false;
  await mockOptionalOperatorPanels(page);
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route(overviewPath, (route) => route.fulfill({ json: {
    ...toOverviewPayload([check], access),
    latestCheckedAt: valid ? check.checkedAt : "unavailable",
  } }));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Could not load evidence", exact: true })).toBeVisible();
  const results = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");
  await expect(results).toHaveCount(0);
  valid = true;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(results.getByRole("link", { name: /: 1 of 1 check$/ })).toBeVisible();
});

test("supersedes held broader GET /api/overview 200 after 401 then same-identity 200 session probes and handles Overview 503 Retry", async ({ page }) => {
  const operatorIdentity = {
    workspaceId: "alpha",
    memberId: "scoped-operator",
    role: "operator",
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  const revokedCheck = {
    ...check,
    id: "revoked-overview",
    title: "Revoked overview check",
    repository: "example/revoked-overview",
    status: "failed",
  } satisfies Check;
  const sharedCheck = {
    ...check,
    id: "retained-overview",
    title: "Retained overview check",
    repository: "example/retained-overview",
    status: "passed",
  } satisfies Check;

  type OverviewPlan = "503" | "broad_200" | "narrow_200" | "hold_broad_200" | "hold_narrow_200";
  type HeldOverviewHandle = { release: () => Promise<void> };

  let overviewPlan: OverviewPlan = "503";
  let sessionBehavior: "200" | "503" | "hold_401" = "200";
  let checksCalls = 0;
  const sessionGates: Array<() => void> = [];
  const heldOverviews: HeldOverviewHandle[] = [];

  await mockOptionalOperatorPanels(page);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: operatorIdentity,
      asOf: "2026-10-15T14:20:32Z",
      dueSoonDays: 7,
      asked: [],
      groups: {
        overdue: { total: 0, items: [], nextCursor: null },
        dueSoon: { total: 0, items: [], nextCursor: null },
        upcoming: { total: 0, items: [], nextCursor: null },
        waiting: { total: 0, items: [], nextCursor: null },
        noDate: { total: 0, items: [], nextCursor: null },
      },
    },
  }));
  await mockReviewEndpoint(page, () => ({ access: operatorIdentity, checks: [revokedCheck, sharedCheck] }));
  await page.route("**/api/session", async (route) => {
    if (sessionBehavior === "503") {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (sessionBehavior === "hold_401") {
      await new Promise<void>((resolve) => { sessionGates.push(resolve); });
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: operatorIdentity });
  });
  await routeChecks(page, (route) => {
    checksCalls += 1;
    return route.fulfill({ json: { access: operatorIdentity, checks: [revokedCheck, sharedCheck] } });
  });
  await page.route(overviewPath, async (route) => {
    const mode = overviewPlan;
    if (mode === "503") {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (mode === "broad_200") {
      return route.fulfill({ json: toOverviewPayload([revokedCheck, sharedCheck], operatorIdentity) });
    }
    if (mode === "narrow_200") {
      return route.fulfill({ json: toOverviewPayload([sharedCheck], operatorIdentity) });
    }
    let releaseGate!: () => void;
    let markSettled!: () => void;
    const gate = new Promise<void>((resolve) => { releaseGate = resolve; });
    const settled = new Promise<void>((resolve) => { markSettled = resolve; });
    heldOverviews.push({
      release: async () => {
        releaseGate();
        await settled;
      },
    });
    await gate;
    try {
      const payload = mode === "hold_broad_200"
        ? toOverviewPayload([revokedCheck, sharedCheck], operatorIdentity)
        : toOverviewPayload([sharedCheck], operatorIdentity);
      await route.fulfill({ json: payload });
    } catch {
      // Client AbortController cancellation may settle the request before fulfill completes.
    } finally {
      markSettled();
    }
  });

  const startLeakWatch = () => page.evaluate(() => {
    const leaks: string[] = [];
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    globalState.__leaks = leaks;
    const observer = new MutationObserver(() => {
      // Home's check result links carry their counts ("Passed: 1 of 2 checks") in their accessible names.
      const labels = Array.from(document.querySelectorAll("[aria-label]"), (element) => element.getAttribute("aria-label")).join(" ");
      const text = `${document.body.textContent ?? ""} ${labels}`;
      if (text.includes("1 of 2 checks") || text.includes("Revoked overview check") || text.includes("example/revoked-overview")) {
        leaks.push("Revoked overview check");
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["aria-label"] });
    globalState.__stopLeakWatch = () => observer.disconnect();
  });
  const readLeaks = () => page.evaluate(() => {
    const globalState = window as unknown as { __leaks: string[]; __stopLeakWatch?: () => void };
    globalState.__stopLeakWatch?.();
    return globalState.__leaks;
  });

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = navigationToggle(page);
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
  const checkResults = () => page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");

  try {
    // 1. Initial Overview 503 fails closed to error banner + Retry recovery (checksCalls === 0).
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Could not load evidence", exact: true })).toBeVisible();
    expect(checksCalls).toBe(0);

    overviewPlan = "broad_200";
    await evidenceLoadErrorRetry(page).click();
    await expect(checkResults().getByRole("link", { name: /: 1 of 2 checks$/ })).toHaveCount(2);
    expect(checksCalls).toBe(0);

    // 2. Evidence -> Home navigation 503 fails closed to error banner + Retry recovery.
    await clickNav("Evidence");
    await expect(page).toHaveURL("/evidence");
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
    const checksAfterEvidence = checksCalls;

    overviewPlan = "503";
    await clickNav("Home");
    await expect(page).toHaveURL("/");
    await expect(page.getByRole("heading", { name: "Could not load evidence", exact: true })).toBeVisible();
    await expect(checkResults()).toHaveCount(0);
    expect(checksCalls).toBe(checksAfterEvidence);

    overviewPlan = "broad_200";
    await evidenceLoadErrorRetry(page).click();
    await expect(checkResults().getByRole("link", { name: /: 1 of 2 checks$/ })).toHaveCount(2);

    // 3. Same-view Overview refresh 503 shows stale warning banner + Retry; then held broader Overview #1 is superseded after 401 -> 200!
    sessionBehavior = "503";
    const staleResp = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await staleResp).status()).toBe(503);
    const staleRetry = staleRefreshRetry(page);
    await expect(staleRetry).toBeVisible();

    overviewPlan = "503";
    const failedSameViewRefresh = page.waitForResponse(overviewPath);
    await staleRetry.click();
    expect((await failedSameViewRefresh).status()).toBe(503);
    await expect(staleRetry).toBeVisible();
    await expect(checkResults().getByRole("link", { name: /: 1 of 2 checks$/ })).toHaveCount(2);

    sessionBehavior = "hold_401";
    const probe1Started = page.waitForRequest("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await probe1Started;

    overviewPlan = "hold_broad_200";
    const broadOverview1Started = page.waitForRequest(overviewPath);
    await staleRetry.click();
    await broadOverview1Started;
    await expect.poll(() => heldOverviews.length).toBe(1);

    const probe1Done = page.waitForResponse("**/api/session");
    sessionGates.shift()?.();
    expect((await probe1Done).status()).toBe(401);
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace overview" })).toBeVisible();
    await expect(checkResults()).toHaveCount(0);

    await startLeakWatch();
    overviewPlan = "hold_narrow_200";
    sessionBehavior = "200";
    const freshOverview2Started = page.waitForRequest(overviewPath);
    const probe2Done = page.waitForResponse("**/api/session");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await probe2Done).status()).toBe(200);
    await freshOverview2Started;
    await expect.poll(() => heldOverviews.length).toBe(2);

    // Release broader GET /api/overview #1 (200) while fresh #2 is still held -> gate stays closed, broader counts never render!
    await heldOverviews.shift()!.release();
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace overview" })).toBeVisible();
    await expect(checkResults()).toHaveCount(0);
    expect(await readLeaks()).toEqual([]);

    // Release fresh post-session GET /api/overview #2 (200 narrower) -> only sharedCheck count renders!
    await startLeakWatch();
    const freshOverview2Done = page.waitForResponse(overviewPath);
    await heldOverviews.shift()!.release();
    expect((await freshOverview2Done).status()).toBe(200);
    await expect(checkResults().getByRole("link", { name: /: 1 of 1 check$/ })).toHaveCount(1);
    await expect(checkResults().getByRole("link", { name: /: 0 of 1 check$/ })).toHaveCount(2);
    await expect(page.getByText("1 of 2 checks")).toHaveCount(0);
    await expect(page.getByRole("link", { name: /1 of 2 checks/ })).toHaveCount(0);
    expect(checksCalls).toBe(checksAfterEvidence);
    expect(await readLeaks()).toEqual([]);
  } finally {
    while (sessionGates.length) sessionGates.shift()?.();
    while (heldOverviews.length) await heldOverviews.shift()!.release();
  }
});

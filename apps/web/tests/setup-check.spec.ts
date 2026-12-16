import { expect, test, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { observeLayoutShift } from "./support/layoutShift";
import { expectNotSetUp } from "./support/notSetUp";

type SetupCheck = components["schemas"]["SetupCheck"];
type Probe = components["schemas"]["Probe"];
type SigningKey = components["schemas"]["SigningKey"];

const setupCheckPath = /\/api\/workspace\/setup-check(?:\?|$)/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const scopeHint = "Install the App on the configured repository, then run this check again.";
const minimumFreeSetting = "OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES";
const clockSkewSetting = "OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS";

const working: Probe[] = [
  { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
  { id: "oidc_acr", status: "ok", code: "acr_advertised" },
  { id: "tls_certificate", status: "ok", code: "certificate_valid", expiresAt: "2027-03-14T09:00:00Z" },
  { id: "github_app", status: "ok", code: "repository_visible" },
  { id: "github_workspace", status: "ok", code: "workspace_exists" },
  { id: "google_client", status: "skipped", code: "not_configured", hint: "Google Workspace is not enabled for this install." },
  {
    id: "evidence_directory", status: "ok", code: "directory_writable", freeMebibytes: 48213,
    hint: `No minimum is set, so free space is shown for information. Set ${minimumFreeSetting} to fail when it runs low.`,
  },
  {
    id: "clock_skew", status: "ok", code: "clock_in_sync", clockSkewSeconds: 0,
    hint: `No limit is set, so the measured difference is shown for information. Set ${clockSkewSetting} to fail when it grows.`,
  },
  { id: "active_operator", status: "ok", code: "operator_present" },
];

const expiring: Probe[] = working.map((probe) => probe.id === "tls_certificate"
  ? {
    id: "tls_certificate", status: "warning", code: "certificate_expires_soon",
    hint: "Renew the HTTPS certificate before it expires.", expiresAt: "2026-12-20T09:00:00Z",
  } satisfies Probe
  : probe);

const broken: Probe[] = working.map((probe) => {
  if (probe.id === "github_app") {
    return {
      id: "github_app", status: "failed", code: "repository_scope_denied",
      hint: scopeHint,
    } satisfies Probe;
  }
  if (probe.id === "tls_certificate") {
    return {
      id: "tls_certificate", status: "warning", code: "certificate_expires_soon",
      hint: "Renew the HTTPS certificate before it expires.", expiresAt: "2026-12-20T09:00:00Z",
    } satisfies Probe;
  }
  if (probe.id === "clock_skew") {
    return { ...probe, clockSkewSeconds: -3 } satisfies Probe;
  }
  return probe;
});

function report(probes: Probe[], nextStep: SetupCheck["nextStep"], access: WorkspaceAccess = operator): SetupCheck {
  return {
    access,
    checkedAt: "2026-12-03T09:30:00Z",
    ready: probes.every((probe) => probe.status !== "failed"),
    probes,
    nextStep,
  };
}

async function mockSession(
  page: Page,
  access: WorkspaceAccess | undefined,
  { signingConfigured = true }: { signingConfigured?: boolean } = {},
) {
  await page.route("**/api/session", (route) => access
    ? route.fulfill({ json: access })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/handoff-signing-keys", (route) => route.fulfill({
    json: { access, configured: signingConfigured, keys: [], nextAfter: null },
  }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access, drills: [], nextBefore: null },
  }));
}

function showFullCheck(page: Page) {
  return page.getByRole("region", { name: "Setup check", exact: true }).getByRole("button", { name: "Show full check", exact: true });
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

test("a workspace lookup cannot turn a skipped credential check into a working one", async ({ page }) => {
  await mockSession(page, operator);
  let probes: Probe[] = [{ id: "github_app", status: "skipped", code: "not_enabled" }];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(probes, "open_evidence") }));
  await page.goto("/setup-check");

  const setup = page.getByRole("region", { name: "Setup check", exact: true });
  await expect(setup.getByRole("link", { name: "Not checked" })).toHaveAttribute("href", "/connectors");

  probes = [
    { id: "github_app", status: "skipped", code: "collection_paused" },
    { id: "github_workspace", status: "ok", code: "workspace_exists" },
  ];
  await setup.getByRole("button", { name: "Run again" }).click();
  await expect(setup).toContainText("1 working, 1 not set up.");
  await expect(setup.getByRole("link", { name: "Not checked" })).toBeVisible();

  probes = working;
  await setup.getByRole("button", { name: "Run again" }).click();
  await expect(setup.getByRole("link", { name: "1 working" })).toHaveAttribute("href", "/connectors");
});

test("shows an operator which sign-in, connector and endpoint checks work and what to fix first", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(broken, "fix_failed_probes") }));
  await page.goto("/settings/workspace");

  await expect(page.getByRole("heading", { name: "Workspace", level: 1 })).toBeVisible();
  const identity = page.getByRole("region", { name: "Workspace identity", exact: true });
  const identityRows = identity.getByRole("list", { name: "Workspace identity", exact: true }).getByRole("listitem");
  await expect(identityRows).toHaveCount(4);
  await expect(identityRows.nth(0)).toContainText("Name");
  await expect(identityRows.nth(1)).toContainText("Website");
  await expect(identityRows.nth(2)).toContainText("Logo");
  await expect(identityRows.nth(3)).toContainText("Sign-in method");
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("heading", { name: "Server health", level: 1 })).toBeVisible();
  const setupCheck = page.getByRole("region", { name: "Setup check", exact: true });
  const facts = setupCheck.locator("dl").first();
  await expect(facts.locator("dt")).toHaveText(["Tested live", "Result", "Storage", "Server credentials"]);
  await expect(facts.locator("time")).toHaveAttribute("datetime", "2026-12-03T09:30:00Z");
  await expect(facts).toContainText("6 working, 2 need attention, 1 not set up.");
  await expect(facts).toContainText("47.1 GB free");
  await expect(facts).toContainText("1 needs attention");
  await expect(facts.getByRole("link", { name: "1 needs attention" })).toHaveAttribute("href", "/connectors");
  const attentionList = page.getByRole("list", { name: "Items needing attention" });
  await expect(attentionList.getByRole("listitem")).toHaveCount(2);
  await expect(attentionList).toContainText(scopeHint);
  await expect(page.getByRole("list", { name: "Sign-in items" })).toHaveCount(0);

  await showFullCheck(page).click();
  const signIn = page.getByRole("list", { name: "Sign-in items" });
  await expect(signIn.getByRole("listitem").filter({ hasText: "Identity provider" })).toContainText("Working");
  const connectors = page.getByRole("list", { name: "Connectors items" });
  const github = connectors.getByRole("listitem").filter({ hasText: "GitHub connection" }).first();
  // A connector probe that failed is a failing connection: a badge in the error tone.
  await expect(github.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(github).not.toContainText("Failed");
  await expect(github).toContainText(scopeHint);
  // Unconfigured connectors collapse into a single summary row until expanded.
  const collapsed = connectors.getByRole("listitem").filter({ hasText: "1 connector not enabled" });
  await expect(collapsed).toBeVisible();
  await collapsed.getByRole("button", { name: "Show list", exact: true }).click();
  // Each connector state takes its own form: on when connected, a badge when broken, a plain word when not set up.
  await expect(connectors.getByRole("listitem").filter({ hasText: "Google Workspace connection" }).locator('[data-status-form="plain"]')).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "GitHub connector workspace" }).locator('[data-status-form="done"]')).toBeVisible();
  const endpoint = page.getByRole("list", { name: "Endpoint and storage items" });
  const certificate = endpoint.getByRole("listitem").filter({ hasText: "HTTPS certificate" });
  await expect(certificate).toContainText("Needs attention");
  await expect(certificate).toContainText("20 Dec 2026");
  await expect(certificate.locator("time")).toHaveAttribute("datetime", "2026-12-20T09:00:00Z");
  await expect(endpoint.getByRole("listitem").filter({ hasText: "Document storage" })).toContainText("47.1 GB free");
  await expect(endpoint.getByRole("listitem").filter({ hasText: "Database clock" })).toContainText("3 s behind the application server");
  const nextStep = page.getByRole("region", { name: "Next step" });
  await expect(nextStep).toBeVisible();
  await expect(nextStep.getByRole("link")).toHaveCount(0);
  await expect(nextStep.locator("time")).toHaveAttribute("datetime", "2026-12-20T09:00:00Z");
  // Healthy probes omit internal OPEN_COMPLIANCE_PREFLIGHT_* tuning variable names.
  for (const setting of [minimumFreeSetting, clockSkewSetting]) {
    await expect(page.getByText(setting)).toHaveCount(0);
  }
  await expect(page.getByText(/%/)).toHaveCount(0);
  await expectAccessible(page);
});

test("asks for the certificate to be renewed instead of saying everything works when one item needs attention", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(expiring, "open_github_connection") }));
  await page.goto("/?view=setup-check");

  await expect(page.getByText("7 working, 1 needs attention, 1 not set up.")).toBeVisible();
  const nextStep = page.getByRole("region", { name: "Next step" });
  await expect(nextStep).toContainText("HTTPS certificate");
  await expect(nextStep.locator("time")).toHaveAttribute("datetime", "2026-12-20T09:00:00Z");
  await expect(nextStep).not.toContainText("working");
  await expect(nextStep.getByRole("link")).toHaveCount(0);
  await expectAccessible(page);
});

test("the first check arriving moves nothing already on screen", { tag: "@narrow" }, async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "Only Chromium reports layout shifts.");
  await mockSession(page, operator);
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(setupCheckPath, async (route) => {
    await held;
    return route.fulfill({ json: report(working, "open_evidence") });
  });
  const drills = page.getByRole("heading", { name: "Restore drills", level: 2 });
  await page.goto("/setup-check");
  await expect(page.getByRole("heading", { name: "Server health", level: 1 })).toBeVisible();
  // Run again shows once the session is verified; the screen has drawn once its code has loaded and two frames passed.
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
  await expect.poll(() => page.evaluate(() => performance.getEntriesByType("resource")
    .some((entry) => /\/SetupCheckScreen-[^/]*\.js$/.test(entry.name)))).toBe(true);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  // Workspace settings opens as a dialog over Home, which may still be loading behind its scrim.
  const layoutShift = await observeLayoutShift(page, '[role="dialog"]');
  await expect(drills).toHaveCount(0);
  release();
  await expect(showFullCheck(page)).toBeEnabled();
  await expect(drills).toBeVisible();
  expect(await layoutShift()).toBe(0);
});

test("lists Settings last in the operator navigation", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(working, "open_github_connection") }));
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("heading", { name: "Server health", level: 1 })).toBeVisible();

  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await navigationToggle(page).press("Enter");
  }
  const navigation = page.getByRole("navigation", { name: "Workspace navigation" }).or(page.getByRole("dialog", { name: "Navigation" }));
  const links = navigation.getByRole("link");
  await expect(links.last()).toHaveAccessibleName("Settings");
  await expect(links.last()).toHaveAttribute("href", "/settings");
  await expect(links.last()).toHaveAttribute("aria-current", "page");
  await expect(navigation.getByText("success", { exact: true })).toHaveCount(0);
});

test("runs again on request, keeps the last result when the refresh fails and leads to the first check", async ({ page }) => {
  await mockSession(page, operator);
  let requests = 0;
  await page.route(setupCheckPath, (route) => {
    requests += 1;
    if (requests === 1) return route.fulfill({ json: report(broken, "fix_failed_probes") });
    if (requests === 2) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ json: report(working, "open_github_connection") });
  });
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("region", { name: "Next step" }).getByRole("link")).toHaveCount(0);

  await page.getByRole("button", { name: "Run again", exact: true }).click();
  const banner = page.getByRole("status").filter({ hasText: "The setup check could not be refreshed" });
  await expect(banner).toBeVisible();
  await expect(page.getByRole("list", { name: "Items needing attention" })).toContainText(scopeHint);

  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(banner).toHaveCount(0);
  await expect(page.getByText("8 working, 1 not set up.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open the GitHub connection" })).toHaveAttribute("href", "/github");
  expect(requests).toBe(3);
  await expectAccessible(page);
});

test("omits stale Next step onboarding copy once checks exist", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(working, "open_evidence") }));
  await page.goto("/?view=setup-check");
  await expect(page.getByText("8 working, 1 not set up.")).toBeVisible();
  await expect(page.getByRole("region", { name: "Next step" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open evidence" })).toHaveCount(0);
});

test("shows a retry banner when the first run cannot be completed", async ({ page }) => {
  await mockSession(page, operator);
  let attempts = 0;
  await page.route(setupCheckPath, (route) => {
    attempts += 1;
    return attempts === 1
      ? route.fulfill({ status: 500, json: { error: "internal" } })
      : route.fulfill({ json: report(working, "open_github_connection") });
  });
  await page.goto("/?view=setup-check");
  const alert = page.getByRole("alert").filter({ hasText: "Could not run the setup check" });
  await expect(alert).toBeVisible();
  await expect(showFullCheck(page)).toHaveCount(0);
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(showFullCheck(page)).toBeVisible();
});

test("never requests the setup check for a reviewer", async ({ page }) => {
  await mockSession(page, reviewer);
  let requests = 0;
  await page.route(setupCheckPath, (route) => {
    requests += 1;
    return route.fulfill({ json: report(working, "open_evidence", reviewer) });
  });
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Sign-in items" })).toHaveCount(0);
  expect(requests).toBe(0);
});

test("shows the unavailable state when the server refuses the operator", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(setupCheckPath, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("alert").filter({ has: page.getByRole("heading", { name: "View unavailable", level: 2 }) })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Sign-in items" })).toHaveCount(0);
});

test("refuses a result that belongs to another workspace", async ({ page }) => {
  await mockSession(page, operator);
  const other = { workspaceId: "contoso", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(working, "open_evidence", other) }));
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toHaveCount(0);
  await expect(page.getByText("contoso")).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Sign-in items" })).toHaveCount(0);
});

test("asks for sign-in before running the setup check", async ({ page }) => {
  await mockSession(page, undefined);
  let requests = 0;
  await page.route(setupCheckPath, (route) => {
    requests += 1;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/?view=setup-check");
  await expect(page.getByRole("heading", { name: "Sign in to open Workspace settings" })).toBeVisible();
  expect(requests).toBe(0);
});

test("uses Run again in the Setup check region, links to Connectors, and names no server variable when handoff signing is not set up", async ({ page }) => {
  await mockSession(page, operator, { signingConfigured: false });
  let runs = 0;
  await page.route(setupCheckPath, (route) => {
    runs += 1;
    return route.fulfill({ json: report(working, "open_evidence") });
  });
  await page.goto("/setup-check");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { name: "Server health", level: 1 }) });
  await expect(header.getByRole("button", { name: "Run again", exact: true })).toHaveCount(0);
  const setupCheck = page.getByRole("region", { name: "Setup check", exact: true });
  const runAgain = setupCheck.getByRole("button", { name: "Run again", exact: true });
  await expect(runAgain).toBeVisible();
  await runAgain.click();
  await expect.poll(() => runs).toBe(2);

  await showFullCheck(page).click();
  const connectorsSection = page.getByRole("region", { name: "Connectors" });
  await expect(connectorsSection.getByRole("link", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await expect(page.getByRole("button", { name: "Manage connectors" })).toHaveCount(0);

  await page.goto("/settings/workspace?section=audits");
  const signingSection = page.getByRole("region", { name: "Audit handoff signing" });
  const signingGroup = signingSection.getByRole("group", { name: "Audit handoff signing" });
  await expectNotSetUp(signingGroup, { isOperator: true, onSetupCheck: true, inSetupCheck: false });
  await expect(signingGroup.locator('a[href="/settings/workspace?section=server-health"]')).toHaveCount(0);
  await expect(signingGroup.getByRole("link", { name: /Workspace settings|Setup check/i })).toHaveCount(0);
  await expect(signingSection).not.toContainText("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE");
  await expect(signingSection).not.toContainText(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}\b/);
  await expect(signingGroup.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/offline-verification\.md#[a-z0-9-]+$/);
  await expect(signingSection.getByRole("region", { name: "How to turn it on" }).getByRole("list", { name: "Steps to turn on audit handoff signing" })).toContainText("compose.encryption-secret.yaml");
  await expect(signingGroup).not.toContainText(/32 bytes/i);
  await expectAccessible(page);
});

test("keeps the older signing keys readable and a failed load retryable while signing is not set up", async ({ page }) => {
  await mockSession(page, operator, { signingConfigured: false });
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(working, "open_evidence") }));
  const retired: SigningKey = {
    id: "2", publicKey: "q3s7HkPz1wF0b9cXr2LmV5uT8yN4eJ6aD1gK0oQ3iZE=", fingerprint: "b04e 1d9a 62f3 8c57",
    activatedAt: "2026-11-02T09:00:00Z", retiredAt: "2026-11-24T08:30:00Z", createdBy: null, createdForExportId: "1",
  };
  const earlier: SigningKey = { ...retired, id: "1", fingerprint: "3f1c 9a0e 7b42 d815" };
  const reads: Array<string | null> = [];
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after);
    if (reads.length === 2) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({
      json: { access: operator, configured: false, keys: after ? [earlier] : [retired], nextAfter: after ? null : "2" },
    });
  });
  await page.goto("/settings/workspace?section=audits");

  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const list = signing.getByRole("list", { name: "Signing keys" });
  const pager = signing.getByRole("navigation", { name: "Signing key pages" });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(retired.fingerprint, { exact: true })).toBeVisible();
  await expect(signing.getByRole("button", { name: /^(Rotate|Create) key$/ })).toHaveCount(0);
  await expect(signing.getByRole("button", { name: "Show older keys" })).toHaveCount(0);

  await pager.getByRole("button", { name: "Next page" }).click();
  const statusBanner = page.getByRole("main").getByRole("status").filter({ hasText: "Signing keys could not be loaded" });
  await expect(statusBanner).toBeVisible();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(retired.fingerprint, { exact: true })).toBeVisible();
  await expect(pager.getByRole("button", { name: "Previous page" })).toBeEnabled();
  await expect(pager.getByRole("button", { name: "Next page" })).toBeDisabled();

  const retryRead = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return response.request().method() === "GET"
      && url.pathname === "/api/handoff-signing-keys"
      && url.searchParams.get("after") === "2";
  });
  await statusBanner.getByRole("button", { name: "Retry", exact: true }).click();
  const retryResponse = await retryRead;
  expect(retryResponse.ok()).toBe(true);
  expect(await retryResponse.finished()).toBeNull();
  await expect(statusBanner).toHaveCount(0);
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(earlier.fingerprint, { exact: true })).toBeVisible();
  await expect(list.getByText(retired.fingerprint, { exact: true })).toHaveCount(0);
  expect(reads).toEqual([null, "2", "2"]);

  await pager.getByRole("button", { name: "Previous page" }).click();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(retired.fingerprint, { exact: true })).toBeVisible();
  await expect(pager.getByRole("button", { name: "Previous page" })).toBeDisabled();
  await expect(pager.getByRole("button", { name: "Next page" })).toBeEnabled();
});

test("lists Microsoft Entra ID, Okta, Rippling and JumpCloud probes with their marks, connection states and setting names", async ({ page }) => {
  await mockSession(page, operator);
  const identityProbes: Probe[] = [
    ...working,
    { id: "entra_connection", status: "ok", code: "entra_configured" },
    { id: "entra_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "okta_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE before restarting.",
    },
    { id: "okta_workspace", status: "ok", code: "workspace_exists" },
    { id: "rippling_connection", status: "skipped", code: "not_configured" },
    { id: "rippling_workspace", status: "skipped", code: "not_configured" },
    {
      id: "jumpcloud_connection",
      status: "failed",
      code: "api_key_unreadable",
      hint: "Check OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE before restarting.",
    },
    { id: "jumpcloud_workspace", status: "ok", code: "workspace_exists" },
  ];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(identityProbes, "fix_failed_probes") }));
  await page.goto("/setup-check");
  await showFullCheck(page).click();

  const connectors = page.getByRole("list", { name: "Connectors items" });
  await connectors.getByRole("button", { name: "Show list", exact: true }).click();
  const entra = connectors.getByRole("listitem").filter({ hasText: "Microsoft Entra ID connection" });
  await expect(entra.locator('[data-status-form="done"]')).toBeVisible();
  await expect(entra.locator("[data-mark]")).toHaveCount(1);

  const okta = connectors.getByRole("listitem").filter({ hasText: "Okta connection" });
  await expect(okta.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(okta.locator("[data-mark]")).toHaveCount(1);
  const oktaSetting = okta.locator("code", { hasText: "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE" });
  await expect(oktaSetting).toHaveCount(1);
  expect(await oktaSetting.evaluate((element) => element.getClientRects().length)).toBe(1);

  const rippling = connectors.getByRole("listitem").filter({ hasText: "Rippling connection" });
  await expect(rippling.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(rippling.locator("[data-mark]")).toHaveCount(1);

  const jumpcloud = connectors.getByRole("listitem").filter({ hasText: "JumpCloud connection" });
  await expect(jumpcloud.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(jumpcloud.locator("[data-mark]")).toHaveCount(1);
  await expect(jumpcloud.locator("code", { hasText: "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE" })).toHaveCount(1);

  await expect(connectors.getByRole("listitem").filter({ hasText: "Microsoft Entra ID connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "Okta connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "Rippling connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "JumpCloud connector workspace" })).toBeVisible();
});

test("lists Supabase, Vercel, Cloudflare and Netlify probes with their marks, connection states and setting names", async ({ page }) => {
  await mockSession(page, operator);
  const platformProbes: Probe[] = [
    ...working,
    {
      id: "supabase_connection",
      status: "ok",
      code: "configured",
      hint: "Reads the access token from OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE.",
    },
    { id: "supabase_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "vercel_connection",
      status: "failed",
      code: "token_unreadable",
      hint: "Check OPEN_COMPLIANCE_VERCEL_TOKEN_FILE names a readable token file on the server.",
    },
    { id: "vercel_workspace", status: "ok", code: "workspace_exists" },
    { id: "cloudflare_connection", status: "skipped", code: "not_enabled" },
    { id: "cloudflare_workspace", status: "skipped", code: "not_enabled" },
    {
      id: "netlify_connection",
      status: "failed",
      code: "token_file_missing",
      hint: "Set OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE to the API token file on the server.",
    },
    { id: "netlify_workspace", status: "ok", code: "workspace_exists" },
  ];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(platformProbes, "fix_failed_probes") }));
  await page.goto("/setup-check");
  await showFullCheck(page).click();

  const connectors = page.getByRole("list", { name: "Connectors items" });
  await connectors.getByRole("button", { name: "Show list", exact: true }).click();
  const supabase = connectors.getByRole("listitem").filter({ hasText: "Supabase connection" });
  await expect(supabase.locator('[data-status-form="done"]')).toBeVisible();
  await expect(supabase.locator("[data-mark]")).toHaveCount(1);
  await expect(supabase.locator("code", { hasText: "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE" })).toHaveCount(1);

  const vercel = connectors.getByRole("listitem").filter({ hasText: "Vercel connection" });
  await expect(vercel.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(vercel.locator("[data-mark]")).toHaveCount(1);
  await expect(vercel.locator("code", { hasText: "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE" })).toHaveCount(1);

  const cloudflare = connectors.getByRole("listitem").filter({ hasText: "Cloudflare connection" });
  await expect(cloudflare.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(cloudflare.locator("[data-mark]")).toHaveCount(1);

  const netlify = connectors.getByRole("listitem").filter({ hasText: "Netlify connection" });
  await expect(netlify.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(netlify.locator("[data-mark]")).toHaveCount(1);
  await expect(netlify.locator("code", { hasText: "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE" })).toHaveCount(1);

  for (const label of [
    "Supabase connector workspace",
    "Vercel connector workspace",
    "Cloudflare connector workspace",
    "Netlify connector workspace",
  ]) {
    const row = connectors.getByRole("listitem").filter({ hasText: label });
    await expect(row).toBeVisible();
    await expect(row.locator("[data-mark]")).toHaveCount(1);
  }
});

test("lists Heroku, Render, DigitalOcean and MongoDB Atlas probes with their marks, connection states and setting names", async ({ page }) => {
  await mockSession(page, operator);
  const platformProbes: Probe[] = [
    ...working,
    { id: "heroku_connection", status: "ok", code: "heroku_configured" },
    { id: "heroku_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "render_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_RENDER_TOKEN_FILE before restarting.",
    },
    { id: "render_workspace", status: "ok", code: "workspace_exists" },
    { id: "digitalocean_connection", status: "warning", code: "scope_incomplete" },
    { id: "digitalocean_workspace", status: "ok", code: "workspace_exists" },
    { id: "mongodb_atlas_connection", status: "skipped", code: "not_configured" },
    { id: "mongodb_atlas_workspace", status: "skipped", code: "not_configured" },
  ];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(platformProbes, "fix_failed_probes") }));
  await page.goto("/setup-check");
  await showFullCheck(page).click();

  const connectors = page.getByRole("list", { name: "Connectors items" });
  await connectors.getByRole("button", { name: "Show list", exact: true }).click();
  const heroku = connectors.getByRole("listitem").filter({ hasText: "Heroku connection" });
  await expect(heroku.locator('[data-status-form="done"]')).toBeVisible();
  await expect(heroku.locator("[data-mark]")).toHaveCount(1);

  const render = connectors.getByRole("listitem").filter({ hasText: "Render connection" });
  await expect(render.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(render.locator("[data-mark]")).toHaveCount(1);
  await expect(render.locator("code", { hasText: "OPEN_COMPLIANCE_RENDER_TOKEN_FILE" })).toHaveCount(1);

  const digitalocean = connectors.getByRole("listitem").filter({ hasText: "DigitalOcean connection" });
  await expect(digitalocean.locator('[data-status-tone="warning"]')).toBeVisible();
  await expect(digitalocean.locator("[data-mark]")).toHaveCount(1);

  const atlas = connectors.getByRole("listitem").filter({ hasText: "MongoDB Atlas connection" });
  await expect(atlas.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(atlas.locator("[data-mark]")).toHaveCount(1);

  await expect(connectors.getByRole("listitem").filter({ hasText: "Heroku connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "Render connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "DigitalOcean connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "MongoDB Atlas connector workspace" })).toBeVisible();
});

test("lists Microsoft Intune and Jamf Pro probes with their marks, connection states and setting names", async ({ page }) => {
  await mockSession(page, operator);
  const deviceProbes: Probe[] = [
    ...working,
    { id: "intune_connection", status: "ok", code: "intune_configured" },
    { id: "intune_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "jamf_pro_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE before restarting.",
    },
    { id: "jamf_pro_workspace", status: "skipped", code: "not_configured" },
    {
      id: "kandji_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE before restarting.",
    },
    { id: "kandji_workspace", status: "skipped", code: "not_configured" },
  ];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(deviceProbes, "fix_failed_probes") }));
  await page.goto("/setup-check");
  await showFullCheck(page).click();

  const connectors = page.getByRole("list", { name: "Connectors items" });
  const intune = connectors.getByRole("listitem").filter({ hasText: "Microsoft Intune connection" });
  await expect(intune.locator('[data-status-form="done"]')).toBeVisible();
  await expect(intune.locator("[data-mark]")).toHaveCount(1);

  const jamfPro = connectors.getByRole("listitem").filter({ hasText: "Jamf Pro connection" });
  await expect(jamfPro.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(jamfPro.locator("[data-mark]")).toHaveCount(1);
  await expect(jamfPro.locator("code", { hasText: "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE" })).toHaveCount(1);

  const intuneWorkspace = connectors.getByRole("listitem").filter({ hasText: "Microsoft Intune connector workspace" });
  await expect(intuneWorkspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(intuneWorkspace.locator("[data-mark]")).toHaveCount(1);

  const jamfWorkspace = connectors.getByRole("listitem").filter({ hasText: "Jamf Pro connector workspace" });
  await expect(jamfWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(jamfWorkspace.locator("[data-mark]")).toHaveCount(1);

  const kandji = connectors.getByRole("listitem").filter({ hasText: "Kandji (Iru) connection" });
  await expect(kandji.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(kandji.locator("[data-mark]")).toHaveCount(1);
  await expect(kandji.locator("code", { hasText: "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE" })).toHaveCount(1);

  const kandjiWorkspace = connectors.getByRole("listitem").filter({ hasText: "Kandji (Iru) connector workspace" });
  await expect(kandjiWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(kandjiWorkspace.locator("[data-mark]")).toHaveCount(1);
});

test("lists Azure DevOps, Bitbucket Cloud and GitLab probes with their marks, connection states and setting names", async ({ page }) => {
  await mockSession(page, operator);
  const codeHostProbes: Probe[] = [
    ...working,
    { id: "azure_devops_connection", status: "ok", code: "azure_devops_configured" },
    { id: "azure_devops_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "bitbucket_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE before restarting.",
    },
    { id: "bitbucket_workspace", status: "ok", code: "workspace_exists" },
    { id: "gitlab_connection", status: "skipped", code: "not_configured" },
    { id: "gitlab_workspace", status: "skipped", code: "not_configured" },
  ];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(codeHostProbes, "fix_failed_probes") }));
  await page.goto("/setup-check");
  await showFullCheck(page).click();

  const connectors = page.getByRole("list", { name: "Connectors items" });
  await connectors.getByRole("button", { name: "Show list", exact: true }).click();
  const ado = connectors.getByRole("listitem").filter({ hasText: "Azure DevOps connection" });
  await expect(ado.locator('[data-status-form="done"]')).toBeVisible();
  await expect(ado.locator("[data-mark]")).toHaveCount(1);

  const bitbucket = connectors.getByRole("listitem").filter({ hasText: "Bitbucket Cloud connection" });
  await expect(bitbucket.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(bitbucket.locator("[data-mark]")).toHaveCount(1);
  await expect(bitbucket.locator("code", { hasText: "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE" })).toHaveCount(1);

  const gitlab = connectors.getByRole("listitem").filter({ hasText: "GitLab connection" });
  await expect(gitlab.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(gitlab.locator("[data-mark]")).toHaveCount(1);

  await expect(connectors.getByRole("listitem").filter({ hasText: "Azure DevOps connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "Bitbucket Cloud connector workspace" })).toBeVisible();
  await expect(connectors.getByRole("listitem").filter({ hasText: "GitLab connector workspace" })).toBeVisible();
});

test("lists CrowdStrike Falcon, Microsoft Defender for Endpoint, Datadog, KnowBe4, 1Password, PagerDuty, BambooHR, Deel, Jira Cloud, Linear and Snyk probes with their marks, connection states and setting names", async ({ page }) => {
  await mockSession(page, operator);
  const connectorProbes: Probe[] = [
    ...working,
    { id: "crowdstrike_falcon_connection", status: "ok", code: "crowdstrike_falcon_configured" },
    { id: "crowdstrike_falcon_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "microsoft_defender_endpoint_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE before restarting.",
    },
    { id: "microsoft_defender_endpoint_workspace", status: "skipped", code: "not_configured" },
    {
      id: "datadog_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_DATADOG_API_KEY_FILE and OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE before restarting.",
    },
    { id: "datadog_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "knowbe4_connection",
      status: "failed",
      code: "api_key_unreadable",
      hint: "Check OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE names a readable file on the server.",
    },
    { id: "knowbe4_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "onepassword_connection",
      status: "failed",
      code: "client_secret_unreadable",
      hint: "Check OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE names a readable file on the server.",
    },
    { id: "onepassword_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "pagerduty_connection",
      status: "failed",
      code: "secret_unreadable",
      hint: "Check OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE names a readable secret file before restarting.",
    },
    { id: "pagerduty_workspace", status: "ok", code: "workspace_exists" },
    { id: "bamboohr_connection", status: "ok", code: "bamboohr_configured" },
    { id: "bamboohr_workspace", status: "ok", code: "workspace_exists" },
    {
      id: "deel_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_DEEL_TOKEN_FILE before restarting.",
    },
    { id: "deel_workspace", status: "skipped", code: "not_configured" },
    {
      id: "jira_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_JIRA_TOKEN_FILE before restarting.",
    },
    { id: "jira_workspace", status: "skipped", code: "not_configured" },
    {
      id: "linear_connection",
      status: "failed",
      code: "missing_setting",
      hint: "Set OPEN_COMPLIANCE_LINEAR_TOKEN_FILE before restarting.",
    },
    { id: "linear_workspace", status: "skipped", code: "not_configured" },
    {
      id: "snyk_connection",
      status: "failed",
      code: "api_token_unreadable",
      hint: "Check OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE names a readable, non-empty regular file on the server.",
    },
    { id: "snyk_workspace", status: "skipped", code: "not_configured" },
  ];
  await page.route(setupCheckPath, (route) => route.fulfill({ json: report(connectorProbes, "fix_failed_probes") }));
  await page.goto("/setup-check");
  await showFullCheck(page).click();

  const connectors = page.getByRole("list", { name: "Connectors items" });
  const falcon = connectors.getByRole("listitem").filter({ hasText: "CrowdStrike Falcon connection" });
  await expect(falcon.locator('[data-status-form="done"]')).toBeVisible();
  await expect(falcon.locator("[data-mark]")).toHaveCount(1);

  const falconWorkspace = connectors.getByRole("listitem").filter({ hasText: "CrowdStrike Falcon connector workspace" });
  await expect(falconWorkspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(falconWorkspace.locator("[data-mark]")).toHaveCount(1);

  const defender = connectors.getByRole("listitem").filter({ hasText: "Microsoft Defender for Endpoint connection" });
  await expect(defender.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(defender.locator("[data-mark]")).toHaveCount(1);
  await expect(defender.locator("code", { hasText: "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" })).toHaveCount(1);

  const defenderWorkspace = connectors.getByRole("listitem").filter({ hasText: "Microsoft Defender for Endpoint connector workspace" });
  await expect(defenderWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(defenderWorkspace.locator("[data-mark]")).toHaveCount(1);

  const datadog = connectors.getByRole("listitem").filter({ hasText: "Datadog connection" });
  await expect(datadog.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(datadog.locator("[data-mark]")).toHaveCount(1);
  await expect(datadog.locator("code", { hasText: "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE" })).toHaveCount(1);
  await expect(datadog.locator("code", { hasText: "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE" })).toHaveCount(1);

  const datadogWorkspace = connectors.getByRole("listitem").filter({ hasText: "Datadog connector workspace" });
  await expect(datadogWorkspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(datadogWorkspace.locator("[data-mark]")).toHaveCount(1);

  const knowbe4 = connectors.getByRole("listitem").filter({ hasText: "KnowBe4 connection" });
  await expect(knowbe4.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(knowbe4.locator("[data-mark]")).toHaveCount(1);
  await expect(knowbe4.locator("code", { hasText: "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE" })).toHaveCount(1);

  const knowbe4Workspace = connectors.getByRole("listitem").filter({ hasText: "KnowBe4 connector workspace" });
  await expect(knowbe4Workspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(knowbe4Workspace.locator("[data-mark]")).toHaveCount(1);

  const onePassword = connectors.getByRole("listitem").filter({ hasText: "1Password connection" });
  await expect(onePassword.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(onePassword.locator("[data-mark]")).toHaveCount(1);
  await expect(onePassword.locator("code", { hasText: "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE" })).toHaveCount(1);

  const onePasswordWorkspace = connectors.getByRole("listitem").filter({ hasText: "1Password connector workspace" });
  await expect(onePasswordWorkspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(onePasswordWorkspace.locator("[data-mark]")).toHaveCount(1);

  const pagerduty = connectors.getByRole("listitem").filter({ hasText: "PagerDuty connection" });
  await expect(pagerduty.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(pagerduty.locator("[data-mark]")).toHaveCount(1);
  await expect(pagerduty.locator("code", { hasText: "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE" })).toHaveCount(1);

  const pagerdutyWorkspace = connectors.getByRole("listitem").filter({ hasText: "PagerDuty connector workspace" });
  await expect(pagerdutyWorkspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(pagerdutyWorkspace.locator("[data-mark]")).toHaveCount(1);

  const bamboohr = connectors.getByRole("listitem").filter({ hasText: "BambooHR connection" });
  await expect(bamboohr.locator('[data-status-form="done"]')).toBeVisible();
  await expect(bamboohr.locator("[data-mark]")).toHaveCount(1);

  const bamboohrWorkspace = connectors.getByRole("listitem").filter({ hasText: "BambooHR connector workspace" });
  await expect(bamboohrWorkspace.locator('[data-status-form="done"]')).toBeVisible();
  await expect(bamboohrWorkspace.locator("[data-mark]")).toHaveCount(1);

  const deel = connectors.getByRole("listitem").filter({ hasText: "Deel connection" });
  await expect(deel.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(deel.locator("[data-mark]")).toHaveCount(1);
  await expect(deel.locator("code", { hasText: "OPEN_COMPLIANCE_DEEL_TOKEN_FILE" })).toHaveCount(1);

  const deelWorkspace = connectors.getByRole("listitem").filter({ hasText: "Deel connector workspace" });
  await expect(deelWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(deelWorkspace.locator("[data-mark]")).toHaveCount(1);

  const jira = connectors.getByRole("listitem").filter({ hasText: "Jira Cloud connection" });
  await expect(jira.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(jira.locator("[data-mark]")).toHaveCount(1);
  await expect(jira.locator("code", { hasText: "OPEN_COMPLIANCE_JIRA_TOKEN_FILE" })).toHaveCount(1);

  const jiraWorkspace = connectors.getByRole("listitem").filter({ hasText: "Jira Cloud connector workspace" });
  await expect(jiraWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(jiraWorkspace.locator("[data-mark]")).toHaveCount(1);

  const linear = connectors.getByRole("listitem").filter({ hasText: "Linear connection" });
  await expect(linear.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(linear.locator("[data-mark]")).toHaveCount(1);
  await expect(linear.locator("code", { hasText: "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE" })).toHaveCount(1);

  const linearWorkspace = connectors.getByRole("listitem").filter({ hasText: "Linear connector workspace" });
  await expect(linearWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(linearWorkspace.locator("[data-mark]")).toHaveCount(1);

  const snyk = connectors.getByRole("listitem").filter({ hasText: "Snyk connection" });
  await expect(snyk.locator('[data-status-tone="error"]')).toBeVisible();
  await expect(snyk.locator("[data-mark]")).toHaveCount(1);
  await expect(snyk.locator("code", { hasText: "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE" })).toHaveCount(1);

  const snykWorkspace = connectors.getByRole("listitem").filter({ hasText: "Snyk connector workspace" });
  await expect(snykWorkspace.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(snykWorkspace.locator("[data-mark]")).toHaveCount(1);
});

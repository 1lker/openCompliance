import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { chooseSectionPicker, escapeRegExp } from "./support/sectionPicker";

type RetentionOverviewResponse = components["schemas"]["RetentionOverviewResponse"];

const complianceManager: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "sam-manager",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const emptyRetention: RetentionOverviewResponse = {
  access: operator,
  canConfigureRetention: true,
  canManageLegalHolds: true,
  rules: [],
  activeHoldCount: 0,
  tombstoneCount: 0,
  lastRun: null,
};

async function mockSettingsWorkspace(page: Page, access: WorkspaceAccess = operator, oidc = false) {
  await mockOperatorWorkspace(page);
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc } }));
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({ json: { ...emptyRetention, access } }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({ json: { access, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: { access, events: [], nextBefore: null } }),
  );
}

const ALL_SETTINGS_SECTIONS = [
  { label: "Workspace", path: "/settings/workspace", heading: "Workspace" },
  { label: "Members", path: "/settings/members", heading: "Members" },
  { label: "API tokens", path: "/settings/api-tokens", heading: "API tokens" },
  { label: "Notifications", path: "/settings/notifications", heading: "Notifications" },
  { label: "Program scope", path: "/settings/program-scope", heading: "Program scope" },
  { label: "Evidence retention", path: "/settings/evidence-retention", heading: "Evidence retention" },
  { label: "Activity log", path: "/settings/activity", heading: "Activity log" },
  { label: "Import", path: "/settings/import", heading: "Import" },
] as const;

test("/settings redirects to the first allowed section by capability for operator and compliance manager", async ({ page }) => {
  await mockSettingsWorkspace(page, operator, true);

  // Full operator cold-loading /settings lands on /settings/workspace with live auth method + Setup check.
  await page.goto("/settings");
  await expect(page).toHaveURL(/\/settings\/workspace$/);
  await expect(page.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
  await expect(page.getByText("Single sign-on (OpenID Connect)", { exact: true })).toBeVisible();
  await expect(page.getByText("Tested live", { exact: true })).toBeVisible();

  // Compliance manager lacks workspace_administration, so cold-loading /settings lands on /settings/program-scope.
  await mockSettingsWorkspace(page, complianceManager, false);
  await page.goto("/settings");
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  await expect(page.getByRole("heading", { level: 1, name: "Program scope", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: "View unavailable", exact: true })).toHaveCount(0);

  const innerNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(innerNav).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "Program scope", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(innerNav.getByRole("link", { name: "Members", exact: true })).toHaveCount(0);
  await expect(innerNav.getByRole("link", { name: "API tokens", exact: true })).toHaveCount(0);
});

test("all 8 Settings sections render at their own URLs with Settings breadcrumbs, selected nav states, and Back/Forward", async ({ page }) => {
  await mockSettingsWorkspace(page, operator, false);

  await page.goto("/settings/workspace");
  const outerNav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const innerNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(innerNav).toBeVisible();
  await expect(page.getByText("Access codes", { exact: true })).toBeVisible();

  // Exact 8-section order and count in the Settings inner sidebar.
  const sectionLabels = (await innerNav.getByRole("link").allInnerTexts())
    .map((text) => text.trim())
    .filter(Boolean);
  expect(sectionLabels).toEqual(ALL_SETTINGS_SECTIONS.map((section) => section.label));
  expect(sectionLabels).toHaveLength(8);

  // Verify every section via inner sidebar click, breadcrumb, heading, and outer Settings selection.
  for (const section of ALL_SETTINGS_SECTIONS) {
    const link = innerNav.getByRole("link", { name: section.label, exact: true });
    await expect(link).toBeVisible();
    if (new URL(page.url()).pathname !== section.path) {
      await link.click();
    }
    await expect(page).toHaveURL(new RegExp(`${escapeRegExp(section.path)}$`));
    await expect(page.getByRole("heading", { level: 1, name: section.heading, exact: true })).toBeVisible();
    await expect(link).toHaveAttribute("aria-current", "page");
    await expect(outerNav.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("aria-current", "page");

    const breadcrumb = page.getByRole("navigation", { name: "Page location", exact: true });
    await expect(breadcrumb).toBeVisible();
    await expect(breadcrumb).toContainText("Settings");
    await expect(breadcrumb).toContainText(section.label);
  }

  // Deep link + Browser Back/Forward across sections.
  await page.goto("/settings/members");
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  await innerNav.getByRole("link", { name: "API tokens", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/api-tokens$/);
  await expect(page.getByRole("heading", { level: 1, name: "API tokens", exact: true })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();

  await page.goForward();
  await expect(page).toHaveURL(/\/settings\/api-tokens$/);
  await expect(page.getByRole("heading", { level: 1, name: "API tokens", exact: true })).toBeVisible();
});

test(
  "Settings inner sidebar becomes a below-header section picker below 1024 px and switches sections without horizontal overflow",
  { tag: "@narrow" },
  async ({ page }) => {
    const width = page.viewportSize()?.width ?? 1440;
    test.skip(width >= 1024, "Compact picker only applies below 1024 px.");

    await mockSettingsWorkspace(page, operator, false);
    await page.goto("/settings/workspace");
    await expect(page.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    const breadcrumb = page.getByRole("navigation", { name: "Page location", exact: true });
    await expect(breadcrumb).toBeVisible();
    await expect(breadcrumb).toContainText("Settings");
    await expect(breadcrumb).toContainText("Workspace");

    const innerSidebar = page.getByRole("navigation", { name: "Settings sections", exact: true });
    await expect(innerSidebar).toHaveCount(0);
    await chooseSectionPicker(page, "Settings sections", "Members");

    await expect(page).toHaveURL(/\/settings\/members$/);
    await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
    await expect(breadcrumb).toContainText("Settings");
    await expect(breadcrumb).toContainText("Members");
    await expect(page.getByRole("button", { name: "Add member", exact: true })).toBeVisible();

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.clientWidth);
  },
);

test("Workspace identity shows a single-line skeleton while authentication loads and a retryable error on failure", async ({ page }) => {
  await mockSettingsWorkspace(page, operator, true);

  let releasePending!: () => void;
  const held = new Promise<void>((resolve) => {
    releasePending = resolve;
  });
  let phase: "pending" | "fail" | "ok" = "pending";
  let retryReads = 0;
  await page.route("**/api/authentication", async (route) => {
    if (phase === "pending") {
      await held;
    }
    if (phase === "fail") {
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    retryReads += 1;
    return route.fulfill({ json: { oidc: true } });
  });

  await page.goto("/settings/workspace");
  const identity = page.getByRole("region", { name: "Workspace identity", exact: true });
  await expect(identity).toBeVisible();
  await expect(identity.getByRole("status", { name: "Loading sign-in method", exact: true })).toBeVisible();
  await expect(identity.getByText("Loading...", { exact: true })).toHaveCount(0);
  await expect(identity.getByText("Configured on server", { exact: true })).toHaveCount(0);

  phase = "fail";
  releasePending();
  const errorAlert = page.getByRole("main").getByRole("alert").filter({ hasText: "Could not load sign-in method" });
  await expect(errorAlert).toBeVisible();
  await expect(identity.getByText("Configured on server", { exact: true })).toHaveCount(0);

  phase = "ok";
  await page.getByRole("main").getByRole("button", { name: "Retry", exact: true }).click();
  await expect(errorAlert).toHaveCount(0);
  await expect(identity.getByText("Single sign-on (OpenID Connect)", { exact: true })).toBeVisible();
  expect(retryReads).toBeGreaterThanOrEqual(1);
});

test("InnerNavLayout keeps one fixed desktop sidebar width across Settings and Connectors hosts", async ({ page }) => {
  await mockSettingsWorkspace(page, operator, false);

  await page.goto("/settings/workspace");
  const outerNav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const settingsNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(settingsNav).toBeVisible();
  const outerWidth = Math.round((await outerNav.boundingBox())!.width);
  const settingsWidth = Math.round((await settingsNav.boundingBox())!.width);

  await page.goto("/aws");
  const connectorsNav = page.getByRole("navigation", { name: "Connectors navigation", exact: true });
  await expect(connectorsNav).toBeVisible();
  const awsWidth = Math.round((await connectorsNav.boundingBox())!.width);

  await page.goto("/microsoft-defender-endpoint");
  await expect(connectorsNav).toBeVisible();
  const defenderWidth = Math.round((await connectorsNav.boundingBox())!.width);

  expect(awsWidth).toBe(settingsWidth);
  expect(defenderWidth).toBe(settingsWidth);
  expect(defenderWidth).toBeLessThan(outerWidth);
});

test("an inner sidebar row follows its link when clicked in the row's padding, outside the link text", async ({ page }) => {
  await mockSettingsWorkspace(page);
  await page.goto("/settings/workspace");
  const settingsNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(settingsNav.getByRole("link", { name: "Workspace", exact: true })).toHaveAttribute("aria-current", "page");

  const clickRowPadding = async (name: string, edge: "end" | "top") => {
    const link = settingsNav.getByRole("link", { name, exact: true });
    const row = settingsNav.getByRole("listitem").filter({ has: page.getByRole("link", { name, exact: true }) });
    const rowBox = (await row.boundingBox())!;
    const linkBox = (await link.boundingBox())!;
    const point = edge === "end"
      ? { x: rowBox.x + rowBox.width - 2, y: rowBox.y + rowBox.height / 2 }
      : { x: rowBox.x + rowBox.width / 2, y: rowBox.y + 2 };
    expect(point.x > linkBox.x + linkBox.width || point.y < linkBox.y).toBe(true);
    await page.mouse.click(point.x, point.y);
  };

  await clickRowPadding("Members", "end");
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(settingsNav.getByRole("link", { name: "Members", exact: true })).toHaveAttribute("aria-current", "page");

  await clickRowPadding("Workspace", "top");
  await expect(page).toHaveURL(/\/settings\/workspace$/);
});

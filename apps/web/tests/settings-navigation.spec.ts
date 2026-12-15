import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { escapeRegExp } from "./support/regExp";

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
  await page.route("**/api/program/responsibilities", (route) =>
    route.fulfill({ json: { access, responsibilities: [], history: [] } }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({ json: { access, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: { access, events: [], nextBefore: null } }),
  );
}

/** The sections that open in the Settings dialog, in list order. */
const DIALOG_SECTIONS = [
  { label: "Workspace", path: "/settings/workspace", heading: "Workspace" },
  { label: "Members", path: "/settings/members", heading: "Members" },
  { label: "Server health", path: "/settings/workspace?section=server-health", heading: "Server health" },
  { label: "Program scope", path: "/settings/program-scope", heading: "Program scope" },
  { label: "Responsibilities", path: "/settings/responsibilities", heading: "Responsibilities" },
  { label: "Audits", path: "/settings/workspace?section=audits", heading: "Audits" },
  { label: "Notifications", path: "/settings/notifications", heading: "Notifications" },
  { label: "Evidence retention", path: "/settings/evidence-retention", heading: "Evidence retention" },
  { label: "API tokens", path: "/settings/api-tokens", heading: "API tokens" },
  { label: "AI assistants", path: "/settings/ai-assistants", heading: "AI assistants" },
] as const;

/** The sections that open as their own page, from the foot of the list. */
const PAGE_SECTIONS = [
  { label: "Import", path: "/settings/import", heading: "Import" },
  { label: "Activity log", path: "/settings/activity", heading: "Activity log" },
] as const;

test("/settings redirects to the first allowed section by capability for operator and compliance manager", async ({ page }) => {
  await mockSettingsWorkspace(page, operator, true);

  // Full operator cold-loading /settings lands on /settings/workspace with the live sign-in method.
  await page.goto("/settings");
  await expect(page).toHaveURL(/\/settings\/workspace$/);
  await expect(page.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
  await expect(page.getByText("Single sign-on (OpenID Connect)", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Setup check" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Audit handoff signing" })).toHaveCount(0);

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
  await expect(innerNav.getByRole("link", { name: "Server health", exact: true })).toHaveCount(0);
  await expect(innerNav.getByRole("link", { name: "Audits", exact: true })).toHaveCount(0);
  await expect(innerNav.getByRole("link", { name: "API tokens", exact: true })).toHaveCount(0);
});

test("Settings sections open in the dialog at their own URLs, and Import and the Activity log open as pages from the foot of the list", async ({ page }) => {
  await mockSettingsWorkspace(page, operator, false);

  await page.goto("/settings/workspace");
  const outerNav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const dialog = page.getByRole("dialog", { name: "Settings", exact: true });
  const innerNav = dialog.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(innerNav).toBeVisible();
  await expect(page.getByText("Access codes", { exact: true })).toBeVisible();

  // The list's order: the dialog's sections, then the two pages at its foot.
  const sectionLabels = (await innerNav.getByRole("link").allInnerTexts())
    .map((text) => text.trim())
    .filter(Boolean);
  expect(sectionLabels).toEqual([...DIALOG_SECTIONS, ...PAGE_SECTIONS].map((section) => section.label));

  // Every dialog section via the list: its address, its heading in the dialog, and the rail's Settings item selected.
  for (const section of DIALOG_SECTIONS) {
    const link = innerNav.getByRole("link", { name: section.label, exact: true });
    await expect(link).toBeVisible();
    if (new URL(page.url()).pathname !== section.path) {
      await link.click();
    }
    await expect(page).toHaveURL(new RegExp(`${escapeRegExp(section.path)}$`));
    await expect(dialog.getByRole("heading", { level: 1, name: section.heading, exact: true })).toBeVisible();
    await expect(link).toHaveAttribute("aria-current", "page");
    await expect(outerNav.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("aria-current", "page");
    // The dialog names Settings and the list names the section, so the pane carries no breadcrumb.
    await expect(page.getByRole("navigation", { name: "Page location", exact: true })).toHaveCount(0);
  }

  // Each page section leaves the dialog for its own page, whose Settings breadcrumb opens the dialog over it.
  for (const section of PAGE_SECTIONS) {
    await page.goto("/settings/workspace");
    await innerNav.getByRole("link", { name: section.label, exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`${escapeRegExp(section.path)}$`));
    await expect(dialog).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 1, name: section.heading, exact: true })).toBeVisible();
    const location = page.getByRole("navigation", { name: "Page location", exact: true });
    await expect(location.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("href", "/settings");
    await location.getByRole("link", { name: "Settings", exact: true }).click();
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    await dialog.getByRole("button", { name: "Close settings", exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`${escapeRegExp(section.path)}$`));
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
  "Settings is a full-screen sheet below 640 px: a section loaded directly has a back row to the list, and the list switches sections without horizontal overflow",
  { tag: "@narrow" },
  async ({ page }) => {
    const width = page.viewportSize()?.width ?? 1440;
    test.skip(width >= 640, "The sheet only applies below 640 px.");

    await mockSettingsWorkspace(page, operator, false);
    await page.goto("/settings/workspace");
    const dialog = page.getByRole("dialog", { name: "Settings", exact: true });
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    const sections = dialog.getByRole("navigation", { name: "Settings sections", exact: true });
    await expect(sections).toHaveCount(0);

    await dialog.getByRole("button", { name: "Settings", exact: true }).click();
    await sections.getByRole("link", { name: "Members", exact: true }).click();

    await expect(page).toHaveURL(/\/settings\/members$/);
    await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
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
  // The sign-in method has no edit control: the muted line under it says who sets it, while loading, on failure and when read.
  const serverNote = identity.getByText("Set by your server administrator.", { exact: true });
  await expect(serverNote).toBeVisible();
  await expect(identity.getByRole("status", { name: "Loading sign-in method", exact: true })).toBeVisible();
  await expect(identity.getByText("Loading...", { exact: true })).toHaveCount(0);
  await expect(identity.getByText("Configured on server", { exact: true })).toHaveCount(0);

  phase = "fail";
  releasePending();
  const errorAlert = page.getByRole("main").getByRole("alert").filter({ hasText: "Could not load sign-in method" });
  await expect(errorAlert).toBeVisible();
  await expect(serverNote).toBeVisible();
  await expect(identity.getByText("Configured on server", { exact: true })).toHaveCount(0);

  phase = "ok";
  await page.getByRole("main").getByRole("button", { name: "Retry", exact: true }).click();
  await expect(errorAlert).toHaveCount(0);
  await expect(identity.getByText("Single sign-on (OpenID Connect)", { exact: true })).toBeVisible();
  await expect(serverNote).toBeVisible();
  expect(retryReads).toBeGreaterThanOrEqual(1);
});

test("a Settings section row follows its link when clicked in the row's padding, outside the label text", async ({ page }) => {
  await mockSettingsWorkspace(page);
  await page.goto("/settings/workspace");
  const settingsNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(settingsNav.getByRole("link", { name: "Workspace", exact: true })).toHaveAttribute("aria-current", "page");

  const clickRowPadding = async (name: string, edge: "end" | "top") => {
    const row = settingsNav.getByRole("link", { name, exact: true });
    const label = row.getByText(name, { exact: true });
    const rowBox = (await row.boundingBox())!;
    const labelBox = (await label.boundingBox())!;
    const point = edge === "end"
      ? { x: rowBox.x + rowBox.width - 2, y: rowBox.y + rowBox.height / 2 }
      : { x: rowBox.x + rowBox.width / 2, y: rowBox.y + 2 };
    expect(point.x > labelBox.x + labelBox.width || point.y < labelBox.y).toBe(true);
    await page.mouse.click(point.x, point.y);
  };

  await clickRowPadding("Members", "end");
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(settingsNav.getByRole("link", { name: "Members", exact: true })).toHaveAttribute("aria-current", "page");

  await clickRowPadding("Workspace", "top");
  await expect(page).toHaveURL(/\/settings\/workspace$/);
});

test("Settings keeps Workspace, Server health and Audits separate through Back and reload", { tag: "@matrix" }, async ({ page }) => {
  await mockSettingsWorkspace(page);
  const dialog = page.getByRole("dialog", { name: "Settings", exact: true });
  const openSection = async (name: string) => {
    if ((page.viewportSize()?.width ?? 1440) < 640) {
      await dialog.getByRole("button", { name: "Settings", exact: true }).click();
    }
    await dialog.getByRole("link", { name, exact: true }).click();
    await expect(dialog.getByRole("heading", { name, level: 1, exact: true })).toBeVisible();
  };
  const identity = dialog.getByRole("region", { name: "Workspace identity" });
  const drills = dialog.getByRole("region", { name: "Restore drills" });
  const signing = dialog.getByRole("region", { name: "Audit handoff signing" });
  await page.goto("/settings/workspace");
  await expect(identity).toBeVisible();
  await expect(drills).toHaveCount(0);
  await openSection("Server health");
  await expect(dialog.getByText("Tested live", { exact: true })).toBeVisible();
  await expect(drills).toBeVisible();
  await expect(identity).toHaveCount(0);
  await expect(signing).toHaveCount(0);
  await openSection("Audits");
  await expect(signing).toBeVisible();
  await expect(drills).toHaveCount(0);
  await expect(dialog.getByRole("region", { name: "Setup check" })).toHaveCount(0);
  await page.reload();
  await expect(signing).toBeVisible();
  await page.goBack();
  await expect(drills).toBeVisible();
  await page.goBack();
  await expect(identity).toBeVisible();
});

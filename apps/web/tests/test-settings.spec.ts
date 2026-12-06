import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { SettingChange, SettingState, TestSetting } from "../src/test-catalog/settings";
import { scanAccessibility } from "./support/accessibility";

type Entry = components["schemas"]["TestCatalogEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const controlOwner = {
  ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;

const ruleId = "google-workspace.super-admin-count";
const version = `${ruleId}@1`;
const cisa = { source: "CISA SCuBA Google Workspace baseline", version: "GWS.COMMONCONTROLS.6.2v1" };
const defaultRange = { value: { kind: "range" as const, min: 2, max: 8 }, ...cisa };

const superAdmins: Entry = {
  ruleId, title: "Super admin count", provider: "google_workspace", version,
  permissions: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
  resourceScope: "Every active user of the connected Google Workspace tenant.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [{ framework: "iso-iec-27001", frameworkName: "ISO/IEC 27001", edition: "2022", identifier: "A.8.2", title: "Privileged access rights" }],
  howToFix: "Keep the number of super admins within the range.",
  versions: [{ version, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
  connectorHealth: "configured",
  state: "run",
  scopes: [],
};

const changeApproval: Entry = {
  ...superAdmins, ruleId: "github.change-approval", title: "Change approval", provider: "github",
  version: "github.change-approval@1",
  versions: [{ version: "github.change-approval@1", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

function settings(): TestSetting[] {
  return [
    {
      key: "break_glass_accounts", label: "Break-glass accounts", description: "Emergency super admin accounts the count leaves out.",
      kind: "names", nameHint: "Google Directory user ID", current: { state: "unset" }, default: null, setBy: null, setAt: null,
    },
    {
      key: "super_admin_range", label: "Super admins allowed", description: "The fewest and the most active super admins that pass.",
      kind: "range", nameHint: "", current: { state: "default", ...defaultRange }, default: defaultRange, setBy: null, setAt: null,
    },
  ];
}

/** The workspace's settings as the API keeps them: a change applies to the next read. */
async function mockTest(page: Page, access: WorkspaceAccess, options: { status?: number; entries?: Entry[] } = {}) {
  const entries = options.entries ?? [superAdmins];
  const current = settings();
  const changes: { key: string; body: SettingChange }[] = [];
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: access });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: { access, entries, unknown: [] } }));
  for (const entry of entries) {
    await page.route(`**/api/test-catalog/${entry.ruleId}*`, (route) => route.fulfill({
      json: {
        access, entry, runs: [], controls: [], intendedControls: [], starterControls: [], detachedControls: [],
        ...(entry.ruleId === ruleId ? { settings: current } : {}),
      },
    }));
  }
  await page.route(`**/api/test-catalog/${ruleId}/settings/*`, (route) => {
    const key = decodeURIComponent(new URL(route.request().url()).pathname.split("/").pop() ?? "");
    const body = route.request().postDataJSON() as SettingChange;
    changes.push({ key, body });
    if (options.status) return route.fulfill({ status: options.status, json: { error: "refused" } });
    const setting = current.find((item) => item.key === key)!;
    const next: SettingState = body.state === "operator" ? { state: "operator", value: body.value }
      : body.state === "none" ? { state: "none" }
        : setting.default ? { state: "default", ...setting.default } : { state: "unset" };
    const stored = next.state === "operator" || next.state === "none";
    Object.assign(setting, {
      current: next,
      setBy: stored ? { id: access.memberId, displayName: "Priya Shah", active: true } : null,
      setAt: stored ? new Date(Date.now() - 60_000).toISOString() : null,
    });
    return route.fulfill({ json: { ruleId, settings: current } });
  });
  return { changes, sessionReads: () => sessionReads };
}

async function openSettings(page: Page) {
  await page.goto(`/?view=tests&rule=${ruleId}`);
  await expect(page.getByRole("heading", { name: "Super admin count", level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  return page.getByRole("region", { name: "Settings" });
}

const row = (section: ReturnType<Page["getByRole"]>, label: string) =>
  section.getByRole("row").filter({ hasText: label });

test("an operator sets, confirms none and returns each setting to its default, and each value shows where it comes from", { tag: "@matrix" }, async ({ page }) => {
  const api = await mockTest(page, operator);
  const section = await openSettings(page);
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
  await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
  await expect(row(section, "Super admins allowed")).toContainText(cisa.version);
  expect((await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]))).violations).toEqual([]);

  await section.getByRole("button", { name: "More actions for break-glass accounts" }).click();
  await page.getByRole("menuitem", { name: "Change break-glass accounts" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill(" 1002\n\n1003 ");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual({
    key: "break_glass_accounts", body: { state: "operator", value: { kind: "names", names: ["1002", "1003"] } },
  });
  await expect(row(section, "Break-glass accounts")).toContainText("1002, 1003");
  await expect(row(section, "Break-glass accounts")).toContainText("Priya Shah");

  await section.getByRole("button", { name: "More actions for break-glass accounts" }).click();
  await page.getByRole("menuitem", { name: "Confirm none" }).click();
  await expect.poll(() => api.changes.at(-1)).toEqual({ key: "break_glass_accounts", body: { state: "none" } });
  await expect(row(section, "Break-glass accounts").getByText("None", { exact: true })).toBeVisible();

  await section.getByRole("button", { name: "More actions for break-glass accounts" }).click();
  await page.getByRole("menuitem", { name: "Clear setting" }).click();
  await expect.poll(() => api.changes.at(-1)).toEqual({ key: "break_glass_accounts", body: { state: "cleared" } });
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");

  await section.getByRole("button", { name: "More actions for super admins allowed" }).click();
  await expect(page.getByRole("menuitem", { name: "Use the default" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Change super admins allowed" }).click();
  await expect(dialog.getByRole("textbox", { name: "Fewest" })).toHaveValue("2");
  await dialog.getByRole("textbox", { name: "Fewest" }).fill("6");
  await dialog.getByRole("textbox", { name: "Most" }).fill("3");
  await expect(dialog.getByRole("button", { name: "Save setting" })).toBeDisabled();
  await dialog.getByRole("textbox", { name: "Most" }).fill("7");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual({ key: "super_admin_range", body: { state: "operator", value: { kind: "range", min: 6, max: 7 } } });
  await expect(row(section, "Super admins allowed")).toContainText("6 to 7");
  await expect(row(section, "Super admins allowed")).not.toContainText(cisa.version);

  await section.getByRole("button", { name: "More actions for super admins allowed" }).click();
  await page.getByRole("menuitem", { name: "Use the default" }).click();
  await expect.poll(() => api.changes.at(-1)).toEqual({ key: "super_admin_range", body: { state: "cleared" } });
  await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
  await expect(row(section, "Super admins allowed")).toContainText(cisa.version);
  expect(api.changes).toHaveLength(5);
});

for (const [who, access] of [["a reviewer", reviewer], ["an operator whose presets do not grant test settings", controlOwner]] as const) {
  test(`${who} reads each setting and where it comes from, with nothing to change`, async ({ page }) => {
    const api = await mockTest(page, access);
    const section = await openSettings(page);
    await expect(row(section, "Break-glass accounts")).toContainText("Not set");
    await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
    await expect(row(section, "Super admins allowed")).toContainText(cisa.version);
    await expect(section.getByRole("button", { name: /^More actions for/ })).toHaveCount(0);
    expect(api.changes).toHaveLength(0);
  });
}

test("a value the API refuses keeps the dialog open with its reason", async ({ page }) => {
  const api = await mockTest(page, operator, { status: 400 });
  const section = await openSettings(page);
  await section.getByRole("button", { name: "More actions for break-glass accounts" }).click();
  await page.getByRole("menuitem", { name: "Change break-glass accounts" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("not-an-id");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByRole("textbox")).toHaveValue("not-an-id");
  expect(api.changes).toHaveLength(1);
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
});

test("a change the session no longer allows closes the dialog and reads the session again", async ({ page }) => {
  const api = await mockTest(page, operator, { status: 403 });
  const section = await openSettings(page);
  const before = api.sessionReads();
  await section.getByRole("button", { name: "More actions for break-glass accounts" }).click();
  await page.getByRole("menuitem", { name: "Change break-glass accounts" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("1002");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  await expect.poll(() => api.sessionReads()).toBeGreaterThan(before);
});

test("a test with no settings has no Settings section", async ({ page }) => {
  await mockTest(page, operator, { entries: [superAdmins, changeApproval] });
  await page.goto("/?view=tests&rule=github.change-approval");
  await expect(page.getByRole("heading", { name: "Change approval", level: 2 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Mappings", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Settings", exact: true })).toHaveCount(0);
});

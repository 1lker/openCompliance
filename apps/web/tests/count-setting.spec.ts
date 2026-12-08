import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { SettingChange, SettingState, TestSetting } from "../src/test-catalog/settings";
import { scanAccessibility } from "./support/accessibility";

type Entry = components["schemas"]["TestCatalogEntry"];

const administrator = {
  workspaceId: "northwind",
  memberId: "ada-lovelace",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const reviewer = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
} satisfies WorkspaceAccess;

const ruleId = "crowdstrike-falcon-sensor-coverage";
const settingKey = "max_computers_without_serial";
const settingLabel = "Computers without a serial number allowed";

const falconRule: Entry = {
  ruleId,
  title: "CrowdStrike Falcon sensor coverage of managed computers",
  provider: "crowdstrike_falcon",
  version: `${ruleId}@1`,
  permissions: ["Hosts: READ"],
  resourceScope: "Managed computers matched against CrowdStrike Falcon hosts.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [],
  howToFix: "Install the CrowdStrike Falcon sensor on managed computers.",
  versions: [{ version: `${ruleId}@1`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
  connectorHealth: "verified",
  state: "run",
  scopes: [],
};

type RecordedChange = { method: string; ruleId: string; key: string; body: SettingChange };

async function mockFalconSettings(page: Page, access: WorkspaceAccess, initialState: SettingState = { state: "unset" }) {
  const settings: TestSetting[] = [
    {
      key: "max_days_since_last_seen",
      label: "Last-seen window",
      description: "Longest whole number of days since a Falcon host's last_seen timestamp.",
      kind: "days",
      control: "days",
      nameHint: "",
      current: { state: "unset" },
      default: null,
      setBy: null,
      setAt: null,
    },
    {
      key: settingKey,
      label: settingLabel,
      description: "Maximum managed computers without a serial number allowed before the join stays undecided.",
      kind: "count",
      control: "count",
      nameHint: "",
      current: initialState,
      default: null,
      setBy: initialState.state === "operator" ? { id: access.memberId, displayName: "Ada Lovelace", active: true } : null,
      setAt: initialState.state === "operator" ? "2026-12-08T08:00:00Z" : null,
    },
  ];
  const changes: RecordedChange[] = [];
  const failures: number[] = [];
  let signedIn = true;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, entries: [falconRule], unknown: [] } }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, rules: [], nextAfter: null, total: 0 } }));
  await page.route(`**/api/test-catalog/${ruleId}*`, (route) =>
    route.fulfill({
      json: {
        access,
        entry: falconRule,
        runs: [],
        controls: [],
        intendedControls: [],
        starterControls: [],
        detachedControls: [],
        settings,
      },
    }));
  await page.route(/\/api\/test-catalog\/[^/]+\/settings\/[^/?]+$/, (route) => {
    const [, , , rule = "", , key = ""] = new URL(route.request().url()).pathname.split("/").map(decodeURIComponent);
    const body = route.request().postDataJSON() as SettingChange;
    changes.push({ method: route.request().method(), ruleId: rule, key, body });
    const status = failures.shift();
    if (status === 401) signedIn = false;
    if (status) return route.fulfill({ status, json: { error: status === 401 ? "sign_in_required" : "invalid_test_setting" } });

    const target = settings.find((item) => item.key === key)!;
    target.current = body.state === "operator" ? { state: "operator", value: body.value } : { state: "unset" };
    target.setBy = body.state === "operator" ? { id: access.memberId, displayName: "Ada Lovelace", active: true } : null;
    target.setAt = body.state === "operator" ? "2026-12-08T09:00:00Z" : null;
    return route.fulfill({ json: { ruleId: rule, settings } });
  });

  return {
    changes,
    failNext: (status: number) => failures.push(status),
  };
}

test("validates, saves 0 and positive counts, clears back to unset, and omits Confirm none for count settings", { tag: "@matrix" }, async ({ page }) => {
  const api = await mockFalconSettings(page, administrator);
  await page.goto(`/?view=tests&rule=${ruleId}`);
  await expect(page.getByRole("heading", { name: falconRule.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: /^Settings\b/ }).click();

  const settingsTable = page.getByRole("table", { name: "Settings" });
  const row = settingsTable.getByRole("row").filter({ hasText: settingLabel });
  await expect(row).toContainText("Not set");

  // Menu offers Change (and never Confirm none for count settings).
  await row.getByRole("button", { name: `More actions for ${settingLabel.toLowerCase()}` }).click();
  await expect(page.getByRole("menuitem", { name: "Confirm none" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: `Change ${settingLabel.toLowerCase()}` }).click();

  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  const input = dialog.getByRole("textbox", { name: "Count" });
  const save = dialog.getByRole("button", { name: "Save setting" });

  // Empty, negative, fractional, non-numeric, and above u32::MAX inputs keep Save disabled.
  await expect(save).toBeDisabled();
  for (const invalid of ["-1", "1.5", "abc", "4294967296"]) {
    await input.fill(invalid);
    await expect(save).toBeDisabled();
  }

  // Accessibility check on the open count setting dialog.
  await input.fill("0");
  await expect(save).toBeEnabled();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  // Save 0 and verify exact API payload.
  await save.click();
  await expect(dialog).toBeHidden();
  expect(api.changes.at(-1)).toEqual({
    method: "PUT",
    ruleId,
    key: settingKey,
    body: { state: "operator", value: { kind: "count", count: 0 } },
  });
  await expect(row).toContainText("0");

  // Update to a positive whole number.
  await row.getByRole("button", { name: `More actions for ${settingLabel.toLowerCase()}` }).click();
  await page.getByRole("menuitem", { name: `Change ${settingLabel.toLowerCase()}` }).click();
  await expect(dialog.getByRole("textbox", { name: "Count" })).toHaveValue("0");
  await dialog.getByRole("textbox", { name: "Count" }).fill("15");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toBeHidden();
  expect(api.changes.at(-1)).toEqual({
    method: "PUT",
    ruleId,
    key: settingKey,
    body: { state: "operator", value: { kind: "count", count: 15 } },
  });
  await expect(row).toContainText("15");

  // Clear back to unset.
  await row.getByRole("button", { name: `More actions for ${settingLabel.toLowerCase()}` }).click();
  await page.getByRole("menuitem", { name: "Clear setting" }).click();
  await expect.poll(() => api.changes.at(-1)).toEqual({
    method: "PUT",
    ruleId,
    key: settingKey,
    body: { state: "cleared" },
  });
  await expect(row).toContainText("Not set");
});

test("handles 400 validation refusal, 401 session expiry, and read-only access for reviewers on count settings", async ({ page }) => {
  const api = await mockFalconSettings(page, administrator, { state: "operator", value: { kind: "count", count: 3 } });
  await page.goto(`/?view=tests&rule=${ruleId}`);
  await page.getByRole("button", { name: /^Settings\b/ }).click();
  const row = page.getByRole("table", { name: "Settings" }).getByRole("row").filter({ hasText: settingLabel });
  await expect(row).toContainText("3");

  // 400 keeps the dialog open with an error banner.
  api.failNext(400);
  await row.getByRole("button", { name: `More actions for ${settingLabel.toLowerCase()}` }).click();
  await page.getByRole("menuitem", { name: `Change ${settingLabel.toLowerCase()}` }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Count" }).fill("5");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert")).toBeVisible();

  // 401 exits to sign-in.
  api.failNext(401);
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer reads the count value but has no edit menu.
  await page.unrouteAll();
  await mockFalconSettings(page, reviewer, { state: "operator", value: { kind: "count", count: 4 } });
  await page.goto(`/?view=tests&rule=${ruleId}`);
  await page.getByRole("button", { name: /^Settings\b/ }).click();
  const reviewerRow = page.getByRole("table", { name: "Settings" }).getByRole("row").filter({ hasText: settingLabel });
  await expect(reviewerRow).toContainText("4");
  await expect(reviewerRow.getByRole("button")).toHaveCount(0);
});

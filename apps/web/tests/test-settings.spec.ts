import { expect, test, type Page, type Route } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { REQUEST_TIMEOUT_MS } from "../src/requestTimeout";
import type { SettingChange, SettingState, TestSetting } from "../src/test-catalog/settings";
import { scanAccessibility } from "./support/accessibility";
import { fieldError } from "./support/fields";
import { dismissToasts, notifications } from "./support/toast";

type Entry = components["schemas"]["TestCatalogEntry"];

/** Sessions as the API serves them: each preset with the capabilities its row of the matrix grants. */
const administrator = {
  workspaceId: "northwind", memberId: "ada-lovelace", role: "operator", presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }, { capability: "test_settings", reach: "workspace" }],
} satisfies WorkspaceAccess;
const complianceManager = {
  workspaceId: "northwind", memberId: "priya-shah", role: "operator", presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;
const controlOwner = {
  workspaceId: "northwind", memberId: "omar-haddad", role: "operator", presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;
const contributor = {
  workspaceId: "northwind", memberId: "cara-chen", role: "operator", presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
} satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "mara-lindqvist", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "marco-alvarez", role: "participant" } satisfies WorkspaceAccess;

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

/** A test judged with a number of days and a label, the two kinds the other tests do not have. */
const securityIssues: Entry = {
  ...superAdmins, ruleId: "github.security-issues-resolved-within-time", title: "Security issues resolved in time",
  provider: "github", version: "github.security-issues-resolved-within-time@1",
  versions: [{ version: "github.security-issues-resolved-within-time@1", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

const awsAppControlLogging: Entry = {
  ...superAdmins,
  ruleId: "aws-cloudwatch-app-control-event-logging",
  title: "Application control event logging in CloudWatch",
  provider: "aws",
  version: "aws-cloudwatch-app-control-event-logging@2",
  versions: [{ version: "aws-cloudwatch-app-control-event-logging@2", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

const awsBackupResilience: Entry = {
  ...superAdmins,
  ruleId: "aws-backup-vault-security-and-resilience",
  title: "AWS Backup vault security and resilience",
  provider: "aws",
  version: "aws-backup-vault-security-and-resilience@2",
  versions: [{ version: "aws-backup-vault-security-and-resilience@2", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

const azureBackupResilience: Entry = {
  ...superAdmins,
  ruleId: "azure-backup-vault-security-and-resilience",
  title: "Azure Backup vault security and resilience",
  provider: "azure",
  version: "azure-backup-vault-security-and-resilience@2",
  versions: [{ version: "azure-backup-vault-security-and-resilience@2", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

const awsOsEol: Entry = {
  ...superAdmins,
  ruleId: "aws-ssm-os-version-and-eol",
  title: "EC2 operating system versions and support lifecycle",
  provider: "aws",
  version: "aws-ssm-os-version-and-eol@2",
  versions: [{ version: "aws-ssm-os-version-and-eol@2", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

const gcpAppControlLogging: Entry = {
  ...superAdmins,
  ruleId: "google-cloud.cloud-logging-app-control-events",
  title: "Application control events in Cloud Logging",
  provider: "google_cloud",
  version: "google-cloud.cloud-logging-app-control-events@2",
  versions: [{ version: "google-cloud.cloud-logging-app-control-events@2", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
};

const resilienceOptions = ["cross-region", "cross-account", "air-gapped", "cross-region-or-account"];
const redundancyOptions = ["GeoRedundant", "ZoneRedundant", "ReadAccessGeoRedundant", "ReadAccessGeoZoneRedundant"];

function settings(): Record<string, TestSetting[]> {
  const unset = { current: { state: "unset" } as SettingState, default: null, setBy: null, setAt: null };
  return {
    [ruleId]: [
      {
        key: "break_glass_accounts", label: "Break-glass accounts", description: "Emergency super admin accounts the count leaves out.",
        kind: "names", control: "names", nameHint: "Google Directory user ID", ...unset,
      },
      {
        key: "super_admin_range", label: "Super admins allowed", description: "The fewest and the most active super admins that pass.",
        kind: "range", control: "range", nameHint: "", current: { state: "default", ...defaultRange }, default: defaultRange, setBy: null, setAt: null,
      },
    ],
    [securityIssues.ruleId]: [
      {
        key: "resolution_days", label: "Days to resolve", description: "How many days a labelled issue may stay open.",
        kind: "days", control: "days", nameHint: "", ...unset,
      },
      {
        key: "security_label", label: "Security label", description: "The label that marks an issue as a security issue.",
        kind: "label", control: "label", nameHint: "", ...unset,
      },
    ],
    [awsAppControlLogging.ruleId]: [
      {
        key: "cw_app_control_event_window_hours",
        label: "Event window",
        description: "How many hours of CloudWatch application control events are checked.",
        kind: "label",
        control: "hours",
        bounds: { min: 1, max: 720 },
        nameHint: "",
        ...unset,
      },
      {
        key: "cw_app_control_parameter",
        label: "CloudWatch agent parameter",
        description: "SSM parameter storing the CloudWatch agent configuration.",
        kind: "label",
        control: "label",
        nameHint: "SSM parameter name",
        ...unset,
      },
    ],
    [awsBackupResilience.ruleId]: [
      {
        key: "backup_resilience_mode",
        label: "Backup resilience mode",
        description: "Offsite or immutable resilience mode required for AWS Backup vaults.",
        kind: "label",
        control: "choice",
        options: resilienceOptions,
        nameHint: "",
        ...unset,
      },
      {
        key: "backup_require_cmk",
        label: "Require customer-managed KMS key",
        description: "Whether vaults must be encrypted with a customer-managed KMS key.",
        kind: "label",
        control: "boolean",
        nameHint: "",
        ...unset,
      },
    ],
    [azureBackupResilience.ruleId]: [
      {
        key: "backup_required_redundancy",
        label: "Required backup redundancy",
        description: "Storage redundancy tiers accepted for Azure Recovery Services vaults.",
        kind: "names",
        control: "multi_choice",
        options: redundancyOptions,
        nameHint: "",
        ...unset,
      },
      {
        key: "backup_soft_delete_min_days",
        label: "Soft delete retention",
        description: "Minimum soft delete retention in days for Azure Backup vaults.",
        kind: "days",
        control: "days",
        bounds: { min: 14, max: 180 },
        nameHint: "",
        ...unset,
      },
    ],
    [awsOsEol.ruleId]: [
      {
        key: "support_date_overrides",
        label: "Support date overrides",
        description: "Explicit end-of-support dates for operating systems not covered by the catalog.",
        kind: "names",
        control: "support_date_overrides",
        nameHint: "<OS name>:<version>=<YYYY-MM-DD>",
        ...unset,
      },
    ],
    [gcpAppControlLogging.ruleId]: [
      {
        key: "app_control_log_window_hours",
        label: "Application control log window",
        description: "How many hours of Cloud Logging application control events are inspected.",
        kind: "label",
        control: "hours",
        bounds: { min: 1 },
        nameHint: "",
        ...unset,
      },
    ],
  };
}

type Recorded = { method: string; ruleId: string; key: string; body: SettingChange };
const put = (key: string, body: SettingChange, rule = ruleId): Recorded => ({ method: "PUT", ruleId: rule, key, body });

/**
 * The workspace's settings as the API keeps them: a change applies to the next read. `fail` answers the
 * next change with a status, a 401 also ending the session; `hold` keeps the next change unanswered.
 */
async function mockTest(
  page: Page,
  access: WorkspaceAccess,
  options: {
    entries?: Entry[];
    withSettings?: boolean;
    normalize?: (key: string, body: SettingChange) => SettingChange;
  } = {},
) {
  const entries = options.entries ?? [superAdmins];
  const current = settings();
  const changes: Recorded[] = [];
  const failures: Array<{ status: number; body?: unknown }> = [];
  const held: Route[] = [];
  let holdNext = false;
  let brokenRead: { settings: unknown } | undefined;
  let signedIn = true;
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return signedIn ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: { access, entries, unknown: [] } }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, rules: [], nextAfter: null, total: 0 } }));
  for (const entry of entries) {
    await page.route(`**/api/test-catalog/${entry.ruleId}*`, (route) => {
      const broken = brokenRead;
      brokenRead = undefined;
      return route.fulfill({
        json: {
          access, entry, runs: [], controls: [], intendedControls: [], starterControls: [], detachedControls: [],
          settings: broken ? broken.settings : options.withSettings === false ? [] : current[entry.ruleId] ?? [],
        },
      });
    });
  }
  await page.route(/\/api\/test-catalog\/[^/]+\/settings\/[^/?]+$/, (route) => {
    const [, , , rule = "", , key = ""] = new URL(route.request().url()).pathname.split("/").map(decodeURIComponent);
    const body = route.request().postDataJSON() as SettingChange;
    changes.push({ method: route.request().method(), ruleId: rule, key, body });
    if (holdNext) {
      holdNext = false;
      held.push(route);
      return;
    }
    const failure = failures.shift();
    if (failure?.status === 401) signedIn = false;
    if (failure) {
      return route.fulfill({
        status: failure.status,
        json: failure.body ?? { error: failure.status === 401 ? "sign_in_required" : "refused" },
      });
    }
    const storedBody = options.normalize ? options.normalize(key, body) : body;
    const setting = current[rule]!.find((item) => item.key === key)!;
    const next: SettingState = storedBody.state === "operator" ? { state: "operator", value: storedBody.value }
      : storedBody.state === "none" ? { state: "none" }
        : setting.default ? { state: "default", ...setting.default } : { state: "unset" };
    const stored = next.state === "operator" || next.state === "none";
    Object.assign(setting, {
      current: next,
      setBy: stored ? { id: access.memberId, displayName: "Priya Shah", active: true } : null,
      setAt: stored ? new Date(Date.now() - 60_000).toISOString() : null,
    });
    return route.fulfill({ json: { ruleId: rule, settings: current[rule] } });
  });
  return {
    changes,
    sessionReads: () => sessionReads,
    fail: (status: number) => { failures.push({ status }); },
    failWith: (status: number, body: unknown) => { failures.push({ status, body }); },
    hold: () => { holdNext = true; },
    breakNextRead: (settings: unknown) => { brokenRead = { settings }; },
  };
}

async function openTest(page: Page, entry: Entry = superAdmins) {
  await page.goto(`/?view=tests&rule=${entry.ruleId}`);
  await expect(page.getByRole("heading", { name: entry.title, level: 1 })).toBeVisible();
}

async function openSettings(page: Page, entry: Entry = superAdmins) {
  await openTest(page, entry);
  await page.getByRole("button", { name: /^Settings\b/ }).click();
  return page.getByRole("region", { name: "Settings" });
}

const row = (section: ReturnType<Page["getByRole"]>, label: string) =>
  section.getByRole("row").filter({ hasText: label });

/** Changing a setting opens its row; the row's menu holds the other actions (confirm none, use the default, clear). */
async function menu(page: Page, section: ReturnType<Page["getByRole"]>, setting: string, item: string) {
  if (item.startsWith("Change ")) {
    await section.getByRole("button", { name: item }).click();
    return;
  }
  await section.getByRole("button", { name: `More actions for ${setting.toLowerCase()}` }).click();
  await page.getByRole("menuitem", { name: item }).click();
}

async function workspaceNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await navigationToggle(page).click();
    return page.getByRole("dialog", { name: "Navigation", exact: true });
  }
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

test("a compliance manager sets, confirms none and returns each setting to its default, and each value shows where it comes from", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  const section = await openSettings(page);
  await expect(section.getByRole("table", { name: "Settings" })).toBeVisible();
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
  await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
  await expect(row(section, "Super admins allowed")).toContainText(cisa.version);
  expect((await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]))).violations).toEqual([]);

  await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill(" 1002\n\n1003 ");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(put("break_glass_accounts", { state: "operator", value: { kind: "names", names: ["1002", "1003"] } }));
  await expect(row(section, "Break-glass accounts")).toContainText("1002, 1003");
  await expect(row(section, "Break-glass accounts")).toContainText("Priya Shah");

  await menu(page, section, "Break-glass accounts", "Confirm none");
  await expect.poll(() => api.changes.at(-1)).toEqual(put("break_glass_accounts", { state: "none" }));
  await expect(row(section, "Break-glass accounts").getByText("None", { exact: true })).toBeVisible();

  await menu(page, section, "Break-glass accounts", "Clear setting");
  await expect.poll(() => api.changes.at(-1)).toEqual(put("break_glass_accounts", { state: "cleared" }));
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");

  await expect(section.getByRole("button", { name: "More actions for super admins allowed" })).toHaveCount(0);
  await menu(page, section, "Super admins allowed", "Change super admins allowed");
  await expect(dialog.getByRole("textbox", { name: "Fewest" })).toHaveValue("2");
  await dialog.getByRole("textbox", { name: "Fewest" }).fill("6");
  await dialog.getByRole("textbox", { name: "Most" }).fill("3");
  await expect(dialog.getByRole("button", { name: "Save setting" })).toBeDisabled();
  await dialog.getByRole("textbox", { name: "Most" }).fill("7");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(put("super_admin_range", { state: "operator", value: { kind: "range", min: 6, max: 7 } }));
  await expect(row(section, "Super admins allowed")).toContainText("6 to 7");
  await expect(row(section, "Super admins allowed")).not.toContainText(cisa.version);

  await menu(page, section, "Super admins allowed", "Use the default");
  await expect.poll(() => api.changes.at(-1)).toEqual(put("super_admin_range", { state: "cleared" }));
  await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
  await expect(row(section, "Super admins allowed")).toContainText(cisa.version);
  expect(api.changes.map((change) => change.method)).toEqual(["PUT", "PUT", "PUT", "PUT", "PUT"]);
});

for (const [who, access] of [["an administrator", administrator], ["a compliance manager", complianceManager]] as const) {
  test(`${who} finds Tests in the navigation, opens a test and changes its setting`, { tag: "@narrow" }, async ({ page }) => {
    const api = await mockTest(page, access);
    await page.goto("/tests");
    const navigation = await workspaceNavigation(page);
    await expect(navigation.getByRole("link", { name: "Tests", exact: true })).toBeVisible();
    if ((page.viewportSize()?.width ?? 1440) < 1024) await page.keyboard.press("Escape");
    await page.getByRole("link", { name: superAdmins.title, exact: true }).click();
    if ((page.viewportSize()?.width ?? 1440) >= 640) {
      await page.getByRole("dialog", { name: superAdmins.title }).getByRole("link", { name: "Open full record" }).click();
    }
    await expect(page.getByRole("heading", { name: superAdmins.title, level: 1 })).toBeVisible();
    await page.getByRole("button", { name: /^Settings\b/ }).click();
    const section = page.getByRole("region", { name: "Settings" });
    await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("textbox").fill("1002");
    await dialog.getByRole("button", { name: "Save setting" }).click();
    await expect(dialog).toHaveCount(0);
    expect(api.changes).toEqual([put("break_glass_accounts", { state: "operator", value: { kind: "names", names: ["1002"] } })]);
    await expect(row(section, "Break-glass accounts")).toContainText("1002");
  });
}

test("a reviewer whose test carries no settings sees no Settings section and no error", async ({ page }) => {
  await mockTest(page, reviewer, { withSettings: false });
  await openTest(page);
  await expect(page.getByRole("button", { name: /^Mappings\b/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Settings\b/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("a member whose presets do not grant test settings reads each setting and where it comes from, with nothing to change", async ({ page }) => {
  const api = await mockTest(page, controlOwner);
  const section = await openSettings(page);
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
  await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
  await expect(row(section, "Super admins allowed")).toContainText(cisa.version);
  await expect(section.getByRole("button", { name: /^More actions for/ })).toHaveCount(0);
  expect(api.changes).toHaveLength(0);
});

test("a number of days and a label are checked before they are sent, and show as saved", async ({ page }) => {
  const api = await mockTest(page, complianceManager, { entries: [securityIssues] });
  const section = await openSettings(page, securityIssues);
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Save setting" });

  await menu(page, section, "Days to resolve", "Change days to resolve");
  const days = dialog.getByRole("textbox", { name: "Days" });
  await expect(save).toBeDisabled();
  for (const refused of ["abc", "-1", "2.5", "65536"]) {
    await days.fill(refused);
    await expect(save, refused).toBeDisabled();
  }
  await days.fill(" 1 ");
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(put("resolution_days", { state: "operator", value: { kind: "days", days: 1 } }, securityIssues.ruleId));
  await expect(row(section, "Days to resolve")).toContainText("1 day");

  await menu(page, section, "Days to resolve", "Change days to resolve");
  await expect(days).toHaveValue("1");
  await days.fill("30");
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(put("resolution_days", { state: "operator", value: { kind: "days", days: 30 } }, securityIssues.ruleId));
  await expect(row(section, "Days to resolve")).toContainText("30 days");

  await menu(page, section, "Security label", "Change security label");
  // The field carries the setting's own name, and says what is missing only once the member has edited it.
  const label = dialog.getByRole("textbox", { name: "Security label" });
  const missing = dialog.getByRole("status").filter({ hasText: /\S/ });
  await expect(save).toBeDisabled();
  await expect(missing).toHaveCount(0);
  await label.fill("x");
  await label.fill("   ");
  await expect(save).toBeDisabled();
  await expect(missing).toHaveCount(1);
  await label.fill(" security ");
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(put("security_label", { state: "operator", value: { kind: "label", label: "security" } }, securityIssues.ruleId));
  await expect(row(section, "Security label").getByText("security", { exact: true })).toBeVisible();
  expect(api.changes).toHaveLength(3);
});

test("a value the API refuses keeps the dialog open with its reason", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  api.fail(400);
  const section = await openSettings(page);
  await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("not-an-id");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByRole("textbox")).toHaveValue("not-an-id");
  expect(api.changes).toHaveLength(1);
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
});

test("a save that fails keeps the dialog and its value, and saving again sends the same change", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  api.fail(500);
  const section = await openSettings(page);
  await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("1002");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByRole("textbox")).toHaveValue("1002");
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  const change = put("break_glass_accounts", { state: "operator", value: { kind: "names", names: ["1002"] } });
  expect(api.changes).toEqual([change, change]);
  await expect(row(section, "Break-glass accounts")).toContainText("1002");
});

test("a menu change that fails offers Retry, which sends the same change again", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  const section = await openSettings(page);
  const retry = notifications(page).getByRole("button", { name: "Retry" });

  api.fail(500);
  await menu(page, section, "Break-glass accounts", "Confirm none");
  await retry.click();
  await expect(row(section, "Break-glass accounts").getByText("None", { exact: true })).toBeVisible();
  expect(api.changes).toEqual([put("break_glass_accounts", { state: "none" }), put("break_glass_accounts", { state: "none" })]);

  api.fail(500);
  await menu(page, section, "Break-glass accounts", "Clear setting");
  await retry.click();
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
  expect(api.changes.slice(2)).toEqual([put("break_glass_accounts", { state: "cleared" }), put("break_glass_accounts", { state: "cleared" })]);

  await menu(page, section, "Super admins allowed", "Change super admins allowed");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Most" }).fill("5");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(row(section, "Super admins allowed")).toContainText("2 to 5");
  api.fail(500);
  await menu(page, section, "Super admins allowed", "Use the default");
  await retry.click();
  await expect(row(section, "Super admins allowed")).toContainText("2 to 8");
  expect(api.changes.slice(5)).toEqual([put("super_admin_range", { state: "cleared" }), put("super_admin_range", { state: "cleared" })]);
  await expect(retry).toHaveCount(0);
});

for (const where of ["the dialog", "the menu"] as const) {
  test(`a change from ${where} after the session ended goes to sign-in`, async ({ page }) => {
    const api = await mockTest(page, complianceManager);
    const section = await openSettings(page);
    api.fail(401);
    if (where === "the dialog") {
      await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
      await page.getByRole("dialog").getByRole("textbox").fill("1002");
      await page.getByRole("dialog").getByRole("button", { name: "Save setting" }).click();
    } else {
      await menu(page, section, "Break-glass accounts", "Confirm none");
    }
    await expect(page.getByRole("heading", { name: "Sign in to view tests" })).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    expect(api.changes).toHaveLength(1);
  });
}

test("a change the session no longer allows closes the dialog and reads the session again", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  api.fail(403);
  const section = await openSettings(page);
  const before = api.sessionReads();
  await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("1002");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog).toHaveCount(0);
  await expect.poll(() => api.sessionReads()).toBeGreaterThan(before);
});

test("settings the API sends malformed fail the read with Retry, never the whole view", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  const valid = settings()[ruleId]![0]!;
  for (const broken of [
    null,
    "none",
    [{ ...valid, kind: "percent" }],
    [{ ...valid, current: { state: "operator" } }],
    [{ ...valid, current: { state: "default", value: { kind: "range", min: 2, max: 8 } } }],
    [{ ...valid, current: { state: "operator", value: { kind: "days", days: -1 } } }],
  ]) {
    api.breakNextRead(broken);
    await page.goto(`/?view=tests&rule=${ruleId}`);
    const retry = page.getByRole("main").getByRole("button", { name: "Retry" });
    await expect(retry, JSON.stringify(broken)).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Test navigation" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Could not load this view" })).toHaveCount(0);
    await retry.click();
    await expect(page.getByRole("heading", { name: superAdmins.title, level: 1 })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Settings\b/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  }
});

test("a change still in flight when the settings close is cancelled, and its outcome is never reported", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  const section = await openSettings(page);
  api.hold();
  await menu(page, section, "Break-glass accounts", "Confirm none");
  await expect.poll(() => api.changes.length).toBe(1);
  const sessionReads = api.sessionReads();
  const cancelled = page.waitForEvent("requestfailed", (request) => request.method() === "PUT");
  await page.getByRole("button", { name: /^Runs\b/ }).click();
  await cancelled;

  await page.getByRole("button", { name: /^Settings\b/ }).click();
  await menu(page, section, "Break-glass accounts", "Confirm none");
  await expect(row(section, "Break-glass accounts").getByText("None", { exact: true })).toBeVisible();
  expect(api.changes).toEqual([put("break_glass_accounts", { state: "none" }), put("break_glass_accounts", { state: "none" })]);
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
  expect(api.sessionReads()).toBe(sessionReads);
});

test("a change the API never answers gives up after the request timeout and leaves the dialog free to close", async ({ page }) => {
  const api = await mockTest(page, complianceManager);
  const section = await openSettings(page);
  api.hold();
  await menu(page, section, "Break-glass accounts", "Change break-glass accounts");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("1002");
  await dialog.getByRole("button", { name: "Save setting" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible({ timeout: REQUEST_TIMEOUT_MS * 2 });
  await expect(dialog.getByRole("button", { name: "Save setting" })).toBeEnabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(row(section, "Break-glass accounts")).toContainText("Not set");
  expect(api.changes).toHaveLength(1);
});

test("a test with no settings has no Settings section", async ({ page }) => {
  await mockTest(page, complianceManager, { entries: [superAdmins, changeApproval] });
  await page.goto("/?view=tests&rule=github.change-approval");
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Mappings\b/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Settings\b/ })).toHaveCount(0);
});

test("Essential Eight hours, bounded days, and boolean controls enforce API bounds, start unset, and send exact PUT payloads", async ({ page }) => {
  const api = await mockTest(page, complianceManager, {
    entries: [awsAppControlLogging, gcpAppControlLogging, azureBackupResilience, awsBackupResilience],
  });
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Save setting" });

  // 1a. hours with API-declared bounds { min: 1, max: 720 }
  const loggingSection = await openSettings(page, awsAppControlLogging);
  await expect(row(loggingSection, "Event window")).toContainText("Not set yet");
  await menu(page, loggingSection, "Event window", "Change event window");
  const hoursInput = dialog.getByRole("textbox", { name: "Hours" });
  await expect(hoursInput).toHaveValue("");
  await expect(save).toBeDisabled();
  for (const invalid of ["0", "721", "1.5", "24h", "-1", "  "]) {
    await hoursInput.fill(invalid);
    await expect(save, `hours rejects ${invalid}`).toBeDisabled();
  }
  await hoursInput.fill("24");
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("cw_app_control_event_window_hours", { state: "operator", value: { kind: "label", label: "24" } }, awsAppControlLogging.ruleId),
  );
  await expect(row(loggingSection, "Event window")).toContainText("24 hours");

  // 1b. unbounded hours { min: 1 }: enforces u32::MAX cap, rejects non-digits/zero, canonicalizes leading zeros
  const gcpLoggingSection = await openSettings(page, gcpAppControlLogging);
  await expect(row(gcpLoggingSection, "Application control log window")).toContainText("Not set yet");
  await menu(page, gcpLoggingSection, "Application control log window", "Change application control log window");
  await expect(hoursInput).toHaveValue("");
  await expect(save).toBeDisabled();
  for (const invalid of ["0", "00", "+24", "4294967296"]) {
    await hoursInput.fill(invalid);
    await expect(save, `unbounded hours rejects ${invalid}`).toBeDisabled();
  }
  await hoursInput.fill("024");
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("app_control_log_window_hours", { state: "operator", value: { kind: "label", label: "24" } }, gcpAppControlLogging.ruleId),
  );
  await expect(row(gcpLoggingSection, "Application control log window")).toContainText("24 hours");

  await menu(page, gcpLoggingSection, "Application control log window", "Change application control log window");
  await hoursInput.fill("4294967295");
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("app_control_log_window_hours", { state: "operator", value: { kind: "label", label: "4294967295" } }, gcpAppControlLogging.ruleId),
  );
  await expect(row(gcpLoggingSection, "Application control log window")).toContainText("4294967295 hours");

  // 2. bounded days { min: 14, max: 180 }
  const azureSection = await openSettings(page, azureBackupResilience);
  await expect(row(azureSection, "Soft delete retention")).toContainText("Not set yet");
  await menu(page, azureSection, "Soft delete retention", "Change soft delete retention");
  const daysInput = dialog.getByRole("textbox", { name: "Days" });
  await expect(daysInput).toHaveValue("");
  await expect(save).toBeDisabled();
  for (const invalid of ["13", "181", "0", "14.5"]) {
    await daysInput.fill(invalid);
    await expect(save, `bounded days rejects ${invalid}`).toBeDisabled();
  }
  await daysInput.fill("14");
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("backup_soft_delete_min_days", { state: "operator", value: { kind: "days", days: 14 } }, azureBackupResilience.ruleId),
  );
  await expect(row(azureSection, "Soft delete retention")).toContainText("14 days");

  await menu(page, azureSection, "Soft delete retention", "Change soft delete retention");
  await expect(daysInput).toHaveValue("14");
  await daysInput.fill("180");
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("backup_soft_delete_min_days", { state: "operator", value: { kind: "days", days: 180 } }, azureBackupResilience.ruleId),
  );
  await expect(row(azureSection, "Soft delete retention")).toContainText("180 days");

  // 3. boolean radio pair (unset has neither checked; Save stays disabled until selected)
  const backupSection = await openSettings(page, awsBackupResilience);
  await expect(row(backupSection, "Require customer-managed KMS key")).toContainText("Not set yet");
  await menu(page, backupSection, "Require customer-managed KMS key", "Change require customer-managed kms key");
  const trueRadio = dialog.getByRole("radio", { name: "True", exact: true });
  const falseRadio = dialog.getByRole("radio", { name: "False", exact: true });
  await expect(trueRadio).not.toBeChecked();
  await expect(falseRadio).not.toBeChecked();
  await expect(save).toBeDisabled();
  await trueRadio.check();
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("backup_require_cmk", { state: "operator", value: { kind: "label", label: "true" } }, awsBackupResilience.ruleId),
  );
  await expect(row(backupSection, "Require customer-managed KMS key")).toContainText("True");

  await menu(page, backupSection, "Require customer-managed KMS key", "Change require customer-managed kms key");
  await expect(trueRadio).toBeChecked();
  await falseRadio.check();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("backup_require_cmk", { state: "operator", value: { kind: "label", label: "false" } }, awsBackupResilience.ruleId),
  );
  await expect(row(backupSection, "Require customer-managed KMS key")).toContainText("False");
});

test("Essential Eight choice, multi_choice, and support_date_overrides controls use API options, preserve normalized reloads, and handle Confirm none and Clear setting", async ({ page }) => {
  const api = await mockTest(page, complianceManager, {
    entries: [awsBackupResilience, azureBackupResilience, awsOsEol],
    normalize: (key, body) => {
      if (key === "backup_required_redundancy" && body.state === "operator" && body.value.kind === "names") {
        return { state: "operator", value: { kind: "names", names: body.value.names.map((name) => name.toLowerCase()) } };
      }
      return body;
    },
  });
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Save setting" });

  // 1. choice (backup_resilience_mode)
  const backupSection = await openSettings(page, awsBackupResilience);
  await expect(row(backupSection, "Backup resilience mode")).toContainText("Not set yet");
  await menu(page, backupSection, "Backup resilience mode", "Change backup resilience mode");
  await expect(save).toBeDisabled();
  await dialog.getByRole("combobox", { name: "Backup resilience mode" }).click();
  for (const option of resilienceOptions) {
    await expect(page.getByRole("option", { name: option, exact: true })).toBeVisible();
  }
  await page.getByRole("option", { name: "cross-region", exact: true }).click();
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("backup_resilience_mode", { state: "operator", value: { kind: "label", label: "cross-region" } }, awsBackupResilience.ruleId),
  );
  await expect(row(backupSection, "Backup resilience mode")).toContainText("cross-region");

  // 2. multi_choice (backup_required_redundancy) + case-folded server reload + Confirm none
  const azureSection = await openSettings(page, azureBackupResilience);
  await expect(row(azureSection, "Required backup redundancy")).toContainText("Not set yet");
  await menu(page, azureSection, "Required backup redundancy", "Change required backup redundancy");
  await expect(save).toBeDisabled();
  for (const option of redundancyOptions) {
    await expect(dialog.getByRole("checkbox", { name: option, exact: true })).not.toBeChecked();
  }
  await dialog.getByRole("checkbox", { name: "GeoRedundant", exact: true }).check();
  await dialog.getByRole("checkbox", { name: "ZoneRedundant", exact: true }).check();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("backup_required_redundancy", { state: "operator", value: { kind: "names", names: ["GeoRedundant", "ZoneRedundant"] } }, azureBackupResilience.ruleId),
  );
  await expect(row(azureSection, "Required backup redundancy")).toContainText("GeoRedundant, ZoneRedundant");

  // Reopening matches lowercased server values back to the canonical checkboxes.
  await menu(page, azureSection, "Required backup redundancy", "Change required backup redundancy");
  await expect(dialog.getByRole("checkbox", { name: "GeoRedundant", exact: true })).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: "ZoneRedundant", exact: true })).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: "ReadAccessGeoRedundant", exact: true })).not.toBeChecked();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);

  await menu(page, azureSection, "Required backup redundancy", "Confirm none");
  await expect.poll(() => api.changes.at(-1)).toEqual(
    put("backup_required_redundancy", { state: "none" }, azureBackupResilience.ruleId),
  );
  await expect(row(azureSection, "Required backup redundancy").getByText("None", { exact: true })).toBeVisible();

  // 3. support_date_overrides (add multiple rows, remove one, save, Confirm none, Clear setting)
  const eolSection = await openSettings(page, awsOsEol);
  await expect(row(eolSection, "Support date overrides")).toContainText("Not set yet");
  await menu(page, eolSection, "Support date overrides", "Change support date overrides");
  await expect(save).toBeDisabled();

  const first = dialog.getByRole("group", { name: "Override 1" });
  await first.getByLabel("Identifier").fill("Ubuntu:20.04");
  await first.getByLabel("End of support date").fill("2030-04-30");

  await dialog.getByRole("button", { name: "Add override" }).click();
  const second = dialog.getByRole("group", { name: "Override 2" });
  await second.getByLabel("Identifier").fill("Debian:11");
  await second.getByLabel("End of support date").fill("2028-08-31");

  await dialog.getByRole("button", { name: "Add override" }).click();
  const third = dialog.getByRole("group", { name: "Override 3" });
  await third.getByLabel("Identifier").fill("Amazon Linux:2023");
  await third.getByLabel("End of support date").fill("2031-06-30");

  await second.getByRole("button", { name: "Remove" }).click();
  await expect(dialog.getByRole("group", { name: /^Override / })).toHaveCount(2);
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put(
      "support_date_overrides",
      { state: "operator", value: { kind: "names", names: ["Ubuntu:20.04=2030-04-30", "Amazon Linux:2023=2031-06-30"] } },
      awsOsEol.ruleId,
    ),
  );
  const overridesRow = row(eolSection, "Support date overrides");
  await expect(overridesRow).toContainText("Ubuntu:20.04");
  await expect(overridesRow).toContainText("30 Apr 2030");
  await expect(overridesRow).toContainText("Amazon Linux:2023");
  await expect(overridesRow).toContainText("30 Jun 2031");
  await expect(overridesRow).not.toContainText("2030-04-30");

  await menu(page, eolSection, "Support date overrides", "Confirm none");
  await expect.poll(() => api.changes.at(-1)).toEqual(
    put("support_date_overrides", { state: "none" }, awsOsEol.ruleId),
  );
  await expect(overridesRow.getByText("None", { exact: true })).toBeVisible();

  await menu(page, eolSection, "Support date overrides", "Clear setting");
  await expect.poll(() => api.changes.at(-1)).toEqual(
    put("support_date_overrides", { state: "cleared" }, awsOsEol.ruleId),
  );
  await expect(overridesRow).toContainText("Not set yet");
});

test("HTTP 400 invalid_test_setting detail renders next to the named parameter in the dialog and in the Settings table", async ({ page }) => {
  const api = await mockTest(page, complianceManager, {
    entries: [awsAppControlLogging, awsBackupResilience, awsOsEol],
  });
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Save setting" });

  // 1. Same parameter in an open dialog: detail renders inline on the control (never as a generic dialog alert), input stays intact, editing clears it.
  const loggingSection = await openSettings(page, awsAppControlLogging);
  const hoursDetail = "Event window must divide evenly into 24 hours.";
  api.failWith(400, {
    error: "invalid_test_setting",
    parameter: "cw_app_control_event_window_hours",
    detail: hoursDetail,
  });
  await menu(page, loggingSection, "Event window", "Change event window");
  const hoursInput = dialog.getByRole("textbox", { name: "Hours" });
  await hoursInput.fill("17");
  await save.click();
  await expect(dialog).toBeVisible();
  await expect(hoursInput).toHaveValue("17");
  await expect(hoursInput).toHaveAttribute("aria-invalid", "true");
  await expect(fieldError(dialog, hoursDetail)).toBeVisible();
  await expect(dialog.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ })).toHaveCount(0);

  await hoursInput.fill("24");
  await expect(fieldError(dialog, hoursDetail)).toHaveCount(0);
  await save.click();
  await expect(dialog).toHaveCount(0);
  await expect(row(loggingSection, "Event window")).toContainText("24 hours");

  // 2. Dialog save returns 400 naming a different parameter: dialog closes and detail renders next to the named parameter's row.
  const backupSection = await openSettings(page, awsBackupResilience);
  const crossDetail = "Set backup_resilience_mode before requiring a customer-managed KMS key.";
  api.failWith(400, {
    error: "invalid_test_setting",
    parameter: "backup_resilience_mode",
    detail: crossDetail,
  });
  await menu(page, backupSection, "Require customer-managed KMS key", "Change require customer-managed kms key");
  await dialog.getByRole("radio", { name: "True", exact: true }).check();
  await save.click();
  await expect(dialog).toHaveCount(0);
  await expect(fieldError(row(backupSection, "Backup resilience mode"), crossDetail)).toBeVisible();
  await expect(row(backupSection, "Require customer-managed KMS key")).not.toContainText(crossDetail);

  // 3. Menu action returns 400 naming that parameter: detail renders next to that parameter's row, never as a generic retry toast.
  const eolSection = await openSettings(page, awsOsEol);
  const menuDetail = "Support date overrides cannot be empty while pinned images exist.";
  api.failWith(400, {
    error: "invalid_test_setting",
    parameter: "support_date_overrides",
    detail: menuDetail,
  });
  await menu(page, eolSection, "Support date overrides", "Confirm none");
  await expect(fieldError(row(eolSection, "Support date overrides"), menuDetail)).toBeVisible();
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("HTTP 404 and 409 responses on setting changes inform the operator and preserve input on conflict", async ({ page }) => {
  const api = await mockTest(page, complianceManager, {
    entries: [awsAppControlLogging, awsOsEol],
  });
  const dialog = page.getByRole("dialog");
  const dialogAlert = dialog.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });
  const save = dialog.getByRole("button", { name: "Save setting" });

  // 404 from dialog: informs operator it is unavailable without silently succeeding.
  const loggingSection = await openSettings(page, awsAppControlLogging);
  api.failWith(404, { error: "not_found" });
  await menu(page, loggingSection, "Event window", "Change event window");
  const hoursInput = dialog.getByRole("textbox", { name: "Hours" });
  await hoursInput.fill("24");
  await save.click();
  await expect(dialog).toBeVisible();
  await expect(dialogAlert).toContainText(/available/i);
  await expect(hoursInput).toHaveValue("24");
  await expect(row(loggingSection, "Event window")).toContainText("Not set yet");

  // 409 from dialog: keeps dialog open with user input preserved and lets the operator save again.
  api.failWith(409, { error: "conflict" });
  await hoursInput.fill("48");
  await save.click();
  await expect(dialog).toBeVisible();
  await expect(dialogAlert).toContainText(/changed|conflict/i);
  await expect(hoursInput).toHaveValue("48");
  await expect(row(loggingSection, "Event window")).toContainText("Not set yet");

  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(api.changes.at(-1)).toEqual(
    put("cw_app_control_event_window_hours", { state: "operator", value: { kind: "label", label: "48" } }, awsAppControlLogging.ruleId),
  );
  await expect(row(loggingSection, "Event window")).toContainText("48 hours");
  await dismissToasts(page);

  // 404 and 409 from row menu actions.
  const eolSection = await openSettings(page, awsOsEol);
  api.failWith(404, { error: "not_found" });
  await menu(page, eolSection, "Support date overrides", "Confirm none");
  await expect(notifications(page)).toContainText(/available/i);
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(row(eolSection, "Support date overrides")).toContainText("Not set yet");
  await dismissToasts(page);

  api.failWith(409, { error: "conflict" });
  await menu(page, eolSection, "Support date overrides", "Confirm none");
  await expect(notifications(page)).toContainText(/changed|conflict/i);
  const retry = notifications(page).getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await retry.click();
  await expect(row(eolSection, "Support date overrides").getByText("None", { exact: true })).toBeVisible();
});

test("role affordances for Essential Eight settings match the API route guards", async ({ page }) => {
  // Administrator and ComplianceManager both see edit controls and can save.
  for (const access of [administrator, complianceManager] as const) {
    await page.unrouteAll({ behavior: "wait" });
    const api = await mockTest(page, access, { entries: [awsBackupResilience] });
    const section = await openSettings(page, awsBackupResilience);
    await expect(row(section, "Require customer-managed KMS key")).toContainText("Not set yet");
    await menu(page, section, "Require customer-managed KMS key", "Change require customer-managed kms key");
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("radio", { name: "True", exact: true }).check();
    await dialog.getByRole("button", { name: "Save setting" }).click();
    await expect(dialog).toHaveCount(0);
    expect(api.changes).toEqual([
      put("backup_require_cmk", { state: "operator", value: { kind: "label", label: "true" } }, awsBackupResilience.ruleId),
    ]);
  }

  // ControlOwner reads values including "Not set yet", gets zero edit controls, and sends zero PUTs.
  await page.unrouteAll({ behavior: "wait" });
  const ownerApi = await mockTest(page, controlOwner, { entries: [awsBackupResilience] });
  const ownerSection = await openSettings(page, awsBackupResilience);
  await expect(row(ownerSection, "Backup resilience mode")).toContainText("Not set yet");
  await expect(row(ownerSection, "Require customer-managed KMS key")).toContainText("Not set yet");
  await expect(ownerSection.getByRole("button", { name: /^More actions for/ })).toHaveCount(0);
  await expect(ownerSection.getByRole("button", { name: /Change|Save|Confirm none|Clear/i })).toHaveCount(0);
  expect(ownerApi.changes).toHaveLength(0);

  // Reviewer gets no Settings tab and zero edit controls.
  await page.unrouteAll({ behavior: "wait" });
  await mockTest(page, reviewer, { entries: [awsBackupResilience], withSettings: false });
  await openTest(page, awsBackupResilience);
  await expect(page.getByRole("button", { name: /^Settings\b/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^More actions for/ })).toHaveCount(0);

  // Contributor, Tester, and Participant are refused /tests and send zero catalog or setting requests.
  for (const denied of [contributor, tester, participant] as const) {
    await page.unrouteAll({ behavior: "wait" });
    let catalogReads = 0;
    await page.route("**/api/session", (route) => route.fulfill({ json: denied }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/test-catalog**", (route) => {
      catalogReads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/tests");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Settings\b/ })).toHaveCount(0);
    expect(catalogReads).toBe(0);
  }
});

test("malformed TestSettingView control, bounds, or options metadata fails the read with Retry", async ({ page }) => {
  const api = await mockTest(page, complianceManager, {
    entries: [awsAppControlLogging, awsBackupResilience, azureBackupResilience],
  });
  const hoursSetting = settings()[awsAppControlLogging.ruleId]![0]!;
  const choiceSetting = settings()[awsBackupResilience.ruleId]![0]!;
  const multiChoiceSetting = settings()[azureBackupResilience.ruleId]![0]!;
  const azureSoftDeleteSetting = settings()[azureBackupResilience.ruleId]![1]!;
  const withoutControl = { ...hoursSetting, control: undefined };
  const choiceWithoutOptions = { ...choiceSetting, options: undefined };

  for (const broken of [
    [withoutControl],
    [{ ...hoursSetting, control: "slider" }],
    [{ ...hoursSetting, kind: "days", control: "hours" }],
    [{ ...choiceSetting, kind: "names", control: "choice" }],
    [{ ...hoursSetting, bounds: { min: 10, max: 5 } }],
    [{ ...hoursSetting, bounds: { min: -1, max: 10 } }],
    [{ ...hoursSetting, bounds: { min: 4294967296 } }],
    [{ ...hoursSetting, bounds: { min: 1, max: 4294967296 } }],
    [{ ...azureSoftDeleteSetting, bounds: { min: 70000, max: 80000 } }],
    [choiceWithoutOptions],
    [{ ...choiceSetting, options: [] }],
    [{ ...multiChoiceSetting, options: [] }],
    [{ ...multiChoiceSetting, options: ["  "] }],
  ]) {
    api.breakNextRead(broken);
    await page.goto(`/?view=tests&rule=${awsAppControlLogging.ruleId}`);
    const retry = page.getByRole("main").getByRole("button", { name: "Retry" });
    await expect(retry, JSON.stringify(broken)).toBeVisible();
    await expect(page.getByRole("heading", { name: "Could not load this view" })).toHaveCount(0);
    await retry.click();
    await expect(page.getByRole("heading", { name: awsAppControlLogging.title, level: 1 })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Settings\b/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  }
});

test("Essential Eight test settings table and control dialogs meet WCAG 2.1 AA", { tag: "@narrow" }, async ({ page }) => {
  await mockTest(page, complianceManager, {
    entries: [azureBackupResilience, awsOsEol],
  });
  const dialog = page.getByRole("dialog");

  const azureSection = await openSettings(page, azureBackupResilience);
  await expect(azureSection.getByRole("table", { name: "Settings" })).toBeVisible();
  expect((await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]))).violations).toEqual([]);

  await menu(page, azureSection, "Required backup redundancy", "Change required backup redundancy");
  await expect(dialog).toBeVisible();
  expect((await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]))).violations).toEqual([]);
  await dialog.getByRole("button", { name: "Cancel" }).click();

  const eolSection = await openSettings(page, awsOsEol);
  await menu(page, eolSection, "Support date overrides", "Change support date overrides");
  await expect(dialog).toBeVisible();
  expect((await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]))).violations).toEqual([]);
});

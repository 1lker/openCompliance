import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  BitbucketConnectionDetails,
  BitbucketConnectionView,
  BitbucketManualEvidenceRecord,
  BitbucketRepositoryView,
  BitbucketRetrospectiveApprovalRecord,
  BitbucketRunSummary,
} from "../src/bitbucket-connection/transport";
import type { components } from "../src/generated/schema";
import type { SettingChange, SettingState, TestSetting } from "../src/test-catalog/settings";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type RuleDetail = components["schemas"]["TestRuleDetail"];

const BITBUCKET_PATH = "**/api/connectors/bitbucket";
const EMERGENCY_RULE_ID = "bitbucket-merged-pr-approved";
const EMERGENCY_RULE_PATH = `**/api/test-catalog/${EMERGENCY_RULE_ID}`;

const REPO_PAYMENTS_UUID = "{11111111-1111-1111-1111-111111111111}";
const REPO_SANDBOX_UUID = "{22222222-2222-2222-2222-222222222222}";
const APPROVER_UUID = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
const AUTHOR_UUID = "{99999999-8888-7777-6666-555555555555}";
const SAMPLE_DIGEST = `sha256:${"a".repeat(64)}`;
const FINISHED_AT = "2026-12-07T09:00:00Z";

const administrator = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const adminWithoutTestSettings = {
  workspaceId: "northwind",
  memberId: "elena-rossi",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
  ],
} satisfies WorkspaceAccess;

const adminOnly = {
  workspaceId: "northwind",
  memberId: "soren-lind",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
} satisfies WorkspaceAccess;

const complianceManager = {
  workspaceId: "northwind",
  memberId: "mia-chen",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const controlOwner = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;

const reviewer = {
  workspaceId: "northwind",
  memberId: "marcus-lee",
  role: "reviewer",
} satisfies WorkspaceAccess;

const participant = {
  workspaceId: "northwind",
  memberId: "jonas-weber",
  role: "participant",
} satisfies WorkspaceAccess;

const REQUIRED_SCOPES = [
  {
    scope: "read:pullrequest:bitbucket",
    reason: "Read merged pull requests, participants, and activity logs for change-approval checks (Atlassian's narrowest PR read scope also permits commenting on pull requests; Open Compliance issues GET requests only).",
  },
  {
    scope: "read:repository:bitbucket",
    reason: "List workspace repositories and visibility, and read repository permissions when scoped API tokens require it.",
  },
  {
    scope: "read:workspace:bitbucket",
    reason: "Verify the Bitbucket workspace, list workspace members and permissions, and read effective workspace repository permissions.",
  },
];

function makeConnectionDetails(
  overrides: Partial<BitbucketConnectionDetails> = {},
): BitbucketConnectionDetails {
  return {
    bbWorkspace: "northwind-eng",
    accountEmail: "compliance-bot@northwind.example",
    apiBaseUrl: "https://api.bitbucket.org",
    intervalHours: 24,
    scheduleEnabled: true,
    nextDueAt: "2026-12-08T09:00:00Z",
    connected: true,
    connectedAt: "2026-12-06T10:00:00Z",
    connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    disconnectedAt: null,
    disconnectedBy: null,
    ...overrides,
  };
}

function makeRepositories(): BitbucketRepositoryView[] {
  return [
    {
      repositoryUuid: REPO_PAYMENTS_UUID,
      slug: "payments-api",
      fullName: "northwind-eng/payments-api",
      mainBranch: "main",
      productionBranch: "main",
      isPrivate: true,
      accessible: true,
      decision: "selected",
      decidedName: "northwind-eng/payments-api",
      outOfScopeReason: null,
      decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      decidedAt: "2026-12-06T10:05:00Z",
      lastSeenAt: FINISHED_AT,
    },
    {
      repositoryUuid: REPO_SANDBOX_UUID,
      slug: "sandbox-tools",
      fullName: "northwind-eng/sandbox-tools",
      mainBranch: "develop",
      productionBranch: null,
      isPrivate: false,
      accessible: true,
      decision: null,
      decidedName: null,
      outOfScopeReason: null,
      decidedBy: null,
      decidedAt: null,
      lastSeenAt: FINISHED_AT,
    },
  ];
}

function makeRunSummary(overrides: Partial<BitbucketRunSummary> = {}): BitbucketRunSummary {
  return {
    id: 41,
    bbWorkspace: "northwind-eng",
    trigger: "manual",
    startedAt: "2026-12-07T08:59:10Z",
    finishedAt: FINISHED_AT,
    complete: true,
    failure: null,
    checks: [
      {
        checkId: "bb-pr-approved-01",
        ruleId: "bitbucket-merged-pr-approved",
        targetId: REPO_PAYMENTS_UUID,
        targetName: "northwind-eng/payments-api",
        outcome: "passed",
        description: "All merged pull requests were independently approved.",
      },
      {
        checkId: "bb-repos-covered-01",
        ruleId: "bitbucket-in-scope-repositories-covered",
        targetId: "northwind-eng",
        targetName: "northwind-eng",
        outcome: "failed",
        description: "One repository is undecided.",
      },
    ],
    ...overrides,
  };
}

function makeConnectionView(
  access: WorkspaceAccess = administrator,
  overrides: Partial<BitbucketConnectionView> = {},
): BitbucketConnectionView {
  return {
    access: access as BitbucketConnectionView["access"],
    configured: true,
    encryptionConfigured: true,
    requiredScopes: REQUIRED_SCOPES,
    connection: makeConnectionDetails(),
    repositories: makeRepositories(),
    notCovered: [
      {
        repositoryUuid: REPO_SANDBOX_UUID,
        fullName: "northwind-eng/sandbox-tools",
        previousName: null,
        change: "undecided",
        detail: "Listed by Bitbucket Cloud but not decided yet.",
      },
    ],
    retrospectiveApprovals: [],
    manualEvidence: [],
    latestRun: makeRunSummary(),
    health: "verified",
    ...overrides,
  };
}

function makeEmergencySettings(
  markerState: SettingState = { state: "unset" },
  windowState: SettingState = { state: "unset" },
): TestSetting[] {
  return [
    {
      key: "emergency_title_marker",
      label: "Emergency change title marker",
      description: "Case-insensitive marker in a pull request title that identifies an emergency change.",
      kind: "label",
      control: "label",
      nameHint: "Title marker such as [EMERGENCY]",
      current: markerState,
      default: null,
      setBy: markerState.state === "operator" ? { id: "priya-shah", displayName: "Priya Shah", active: true } : null,
      setAt: markerState.state === "operator" ? FINISHED_AT : null,
    },
    {
      key: "retrospective_approval_window_days",
      label: "Retrospective approval window",
      description: "Whole number of days after merge within which an emergency change must receive independent retrospective approval.",
      kind: "days",
      control: "days",
      nameHint: "Whole number of days",
      current: windowState,
      default: null,
      setBy: windowState.state === "operator" ? { id: "priya-shah", displayName: "Priya Shah", active: true } : null,
      setAt: windowState.state === "operator" ? FINISHED_AT : null,
    },
  ];
}

function makeEmergencyRuleDetail(access: WorkspaceAccess, settings: TestSetting[]): RuleDetail {
  return {
    access: access as RuleDetail["access"],
    entry: {
      ruleId: EMERGENCY_RULE_ID,
      title: "Bitbucket merged pull requests approved",
      provider: "bitbucket",
      version: `${EMERGENCY_RULE_ID}@1`,
      permissions: ["read:pullrequest:bitbucket", "read:repository:bitbucket"],
      resourceScope: "Selected Bitbucket Cloud repositories.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Require independent reviewer approval.",
      versions: [
        {
          version: `${EMERGENCY_RULE_ID}@1`,
          checks: "Merged pull requests.",
          passesWhen: "Approved independently.",
          failsWhen: "Unapproved merge.",
          insufficientWhen: "Settings unset.",
        },
      ],
      connectorHealth: "verified",
      state: "run",
      scopes: [],
    },
    settings,
    runs: [],
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function mockEmergencyRule(
  page: Page,
  access: WorkspaceAccess,
  settings: TestSetting[] = makeEmergencySettings(),
) {
  await page.route(EMERGENCY_RULE_PATH, (route) =>
    route.fulfill({ json: makeEmergencyRuleDetail(access, settings) }),
  );
}

test("unconfigured server shows Not set up and offers no connection actions", async ({ page }) => {
  await mockSession(page, administrator);
  await page.route(BITBUCKET_PATH, (route) =>
    route.fulfill({
      json: makeConnectionView(administrator, {
        configured: false,
        encryptionConfigured: false,
        connection: null,
        repositories: [],
        notCovered: [],
        latestRun: null,
        health: "not_configured",
      }),
    }),
  );

  await page.goto("/bitbucket");

  const group = page.getByRole("group", { name: "Bitbucket Cloud" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /Connect workspace/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Enable schedule/i })).toHaveCount(0);
});

test("connects workspace without accepting a browser token and surfaces 409 workspace conflicts", async ({ page }) => {
  await mockSession(page, administrator);
  await mockEmergencyRule(page, administrator);

  let current = makeConnectionView(administrator, {
    connection: null,
    repositories: [],
    notCovered: [],
    latestRun: null,
    health: "not_configured",
  });
  const connectPayloads: Record<string, unknown>[] = [];

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: current }));
  await page.route(`${BITBUCKET_PATH}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPayloads.push(body);
    if (current.connection?.connected && body.bbWorkspace !== current.connection.bbWorkspace) {
      return route.fulfill({
        status: 409,
        json: {
          error: "bitbucket_workspace_already_connected",
          currentWorkspace: current.connection.bbWorkspace,
          requestedWorkspace: String(body.bbWorkspace),
          message: `Bitbucket Cloud is currently connected to workspace ${current.connection.bbWorkspace}.`,
        },
      });
    }
    current = makeConnectionView(administrator, {
      connection: makeConnectionDetails({
        bbWorkspace: String(body.bbWorkspace),
        accountEmail: typeof body.accountEmail === "string" ? body.accountEmail : null,
        scheduleEnabled: Boolean(body.scheduleEnabled),
        intervalHours: typeof body.intervalHours === "number" ? body.intervalHours : null,
      }),
      latestRun: null,
      health: "configured",
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/bitbucket");
  await page.getByRole("button", { name: "Connect workspace" }).click();

  const drawer = page.getByRole("dialog", { name: "Connect Bitbucket Cloud workspace" });
  await expect(drawer).toBeVisible();
  // Server secret file only: never offer a browser token or password field.
  await expect(drawer.locator('input[type="password"]')).toHaveCount(0);
  await expect(drawer.getByLabel(/token/i)).toHaveCount(0);

  await drawer.getByLabel(/^Bitbucket workspace/).fill("northwind-eng");
  await drawer.getByLabel(/^Atlassian account email/).fill("compliance-bot@northwind.example");
  await drawer.getByRole("checkbox", { name: /Enable scheduled collection/ }).check();
  await drawer.getByLabel(/^Interval \(hours\)/).fill("12");
  await drawer.getByRole("button", { name: "Connect workspace" }).click();

  await expect(drawer).toBeHidden();
  expect(connectPayloads).toEqual([
    {
      bbWorkspace: "northwind-eng",
      accountEmail: "compliance-bot@northwind.example",
      scheduleEnabled: true,
      intervalHours: 12,
    },
  ]);
  expect("apiToken" in connectPayloads[0]!).toBe(false);
  expect("workspaceId" in connectPayloads[0]!).toBe(false);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("northwind-eng");

  // Attempting to connect a different workspace while connected surfaces the 409 conflict without raw error codes.
  await page.getByRole("button", { name: "Bitbucket Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify or update workspace" }).click();
  const verifyDrawer = page.getByRole("dialog", { name: "Verify or update Bitbucket Cloud workspace" });
  await verifyDrawer.getByLabel(/^Bitbucket workspace/).fill("other-workspace");
  await verifyDrawer.getByRole("button", { name: "Verify workspace" }).click();

  const alert = verifyDrawer.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert).toContainText("northwind-eng");
  await expect(alert).toContainText("other-workspace");
  await expect(verifyDrawer).not.toContainText("bitbucket_workspace_already_connected");
  await expect(verifyDrawer.getByLabel(/^Bitbucket workspace/)).toHaveValue("other-workspace");
});

test("runs collection, handles 409 run conflict, updates schedule, and confirms disconnect", async ({ page }) => {
  await mockSession(page, administrator);
  await mockEmergencyRule(page, administrator);

  let current = makeConnectionView(administrator, {
    connection: makeConnectionDetails({ scheduleEnabled: false, intervalHours: null, nextDueAt: null }),
    latestRun: null,
  });
  let runCalls = 0;
  const schedulePayloads: Record<string, unknown>[] = [];
  let disconnectCalls = 0;

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: current }));
  await page.route(`${BITBUCKET_PATH}/runs`, (route) => {
    runCalls += 1;
    if (runCalls === 1) {
      current = { ...current, latestRun: makeRunSummary(), health: "verified" };
      return route.fulfill({ json: current });
    }
    return route.fulfill({ status: 409, json: { error: "bitbucket_run_in_progress" } });
  });
  await page.route(`${BITBUCKET_PATH}/schedule`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    schedulePayloads.push(body);
    current = {
      ...current,
      connection: makeConnectionDetails({
        scheduleEnabled: Boolean(body.scheduleEnabled),
        intervalHours: typeof body.intervalHours === "number" ? body.intervalHours : null,
        nextDueAt: body.scheduleEnabled ? "2026-12-08T09:00:00Z" : null,
      }),
    };
    return route.fulfill({ json: current });
  });
  await page.route(`${BITBUCKET_PATH}/disconnect`, (route) => {
    disconnectCalls += 1;
    current = {
      ...current,
      health: "not_configured",
      connection: makeConnectionDetails({
        connected: false,
        scheduleEnabled: false,
        nextDueAt: null,
        disconnectedAt: "2026-12-07T10:00:00Z",
        disconnectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      }),
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/bitbucket");

  // On-demand run updates all 9 tests from Not run.
  await page.getByRole("button", { name: "Run now" }).click();
  expect(runCalls).toBe(1);
  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion.getByRole("link", { name: "Bitbucket merged pull requests approved" }))
    .toHaveAttribute("href", `/tests?rule=${EMERGENCY_RULE_ID}`);
  await expect(testsRegion.getByRole("link", { name: "Open check" }).first()).toHaveAttribute("href", /bb-pr-approved-01/);

  // Second run triggers 409 conflict without leaking raw error code.
  await page.getByRole("button", { name: "Run again" }).click();
  expect(runCalls).toBe(2);
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(page.getByText("bitbucket_run_in_progress")).toHaveCount(0);

  // Enable and disable schedule via ScheduleDialog and header menu.
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Enable schedule" });
  await scheduleDialog.getByLabel("Interval (hours)").fill("6");
  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeHidden();

  await page.getByRole("button", { name: "Bitbucket Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();

  expect(schedulePayloads).toEqual([
    { scheduleEnabled: true, intervalHours: 6 },
    { scheduleEnabled: false, intervalHours: 6 },
  ]);

  // Disconnect via menu -> ConfirmDialog.
  await page.getByRole("button", { name: "Bitbucket Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect Bitbucket Cloud?" });
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();

  expect(disconnectCalls).toBe(1);
  await expect(page.getByRole("button", { name: "Reconnect workspace" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
});

test("records repository scope decisions with confirmed production branch and out-of-scope reason", async ({ page }) => {
  await mockSession(page, administrator);
  await mockEmergencyRule(page, administrator);

  let current = makeConnectionView(administrator);
  const requests: { url: string; body: Record<string, unknown> }[] = [];

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: current }));
  await page.route(`${BITBUCKET_PATH}/repositories/*`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    requests.push({ url: route.request().url(), body });
    const isSelect = body.decision === "selected";
    current = {
      ...current,
      notCovered: [],
      repositories: current.repositories.map((repo) =>
        repo.repositoryUuid === REPO_SANDBOX_UUID
          ? {
            ...repo,
            decision: body.decision as "selected" | "out_of_scope",
            productionBranch: isSelect ? (body.productionBranch as string | null) ?? null : null,
            outOfScopeReason: isSelect ? null : (body.outOfScopeReason as string | null) ?? null,
            decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
            decidedAt: "2026-12-07T10:15:00Z",
          }
          : repo,
      ),
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/bitbucket");

  const repoTable = page.getByRole("table", { name: "Bitbucket Cloud repositories" });
  const sandboxRow = repoTable.getByRole("row").filter({ hasText: "northwind-eng/sandbox-tools" });
  await sandboxRow.getByRole("button", { name: "Actions for northwind-eng/sandbox-tools" }).click();
  await page.getByRole("menuitem", { name: "Decide repository" }).click();

  const drawer = page.getByRole("dialog", { name: "Decide repository" });
  await drawer.getByRole("radio", { name: /Select repository \(in scope\)/ }).check();
  await drawer.getByLabel(/^Production branch/).fill("release");
  await drawer.getByRole("button", { name: "Select repository" }).click();
  await expect(drawer).toBeHidden();

  expect(requests).toHaveLength(1);
  expect(requests[0]!.url).toContain(`/api/connectors/bitbucket/repositories/${encodeURIComponent(REPO_SANDBOX_UUID)}`);
  expect(requests[0]!.body).toEqual({ decision: "selected", productionBranch: "release" });

  // Change decision to out_of_scope with required reason.
  await sandboxRow.getByRole("button", { name: "Actions for northwind-eng/sandbox-tools" }).click();
  await page.getByRole("menuitem", { name: "Change decision" }).click();
  const outDrawer = page.getByRole("dialog", { name: "Decide repository" });
  await outDrawer.getByRole("radio", { name: /Mark out of scope/ }).check();
  await outDrawer.getByLabel(/^Reason/).fill("Non-production prototype tooling");
  await outDrawer.getByRole("button", { name: "Mark out of scope" }).click();
  await expect(outDrawer).toBeHidden();

  expect(requests).toHaveLength(2);
  expect(requests[1]!.body).toEqual({
    decision: "out_of_scope",
    outOfScopeReason: "Non-production prototype tooling",
  });
});

test("shows unset emergency-change settings as 'Not set yet' and saves/clears via test settings API", async ({ page }) => {
  await mockSession(page, administrator);
  let settings = makeEmergencySettings();
  const putRequests: { key: string; body: SettingChange }[] = [];

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: makeConnectionView(administrator) }));
  await page.route(EMERGENCY_RULE_PATH, (route) =>
    route.fulfill({ json: makeEmergencyRuleDetail(administrator, settings) }),
  );
  await page.route(`${EMERGENCY_RULE_PATH}/settings/*`, (route) => {
    const key = route.request().url().split("/settings/")[1]!;
    const body = route.request().postDataJSON() as SettingChange;
    putRequests.push({ key, body });
    settings = settings.map((setting) => {
      if (setting.key !== key) return setting;
      if (body.state === "cleared") {
        return { ...setting, current: { state: "unset" }, setBy: null, setAt: null };
      }
      if (body.state === "operator") {
        return {
          ...setting,
          current: { state: "operator", value: body.value },
          setBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
          setAt: "2026-12-07T10:30:00Z",
        };
      }
      return setting;
    });
    return route.fulfill({ json: { ruleId: EMERGENCY_RULE_ID, settings } });
  });

  await page.goto("/bitbucket");

  const emergencyRegion = page.getByRole("region", { name: "Emergency-change settings" });
  const markerRow = emergencyRegion.getByRole("row").filter({ hasText: "Emergency change title marker" });
  const windowRow = emergencyRegion.getByRole("row").filter({ hasText: "Retrospective approval window" });

  await expect(markerRow).toContainText(/not set yet/i);
  await expect(windowRow).toContainText(/not set yet/i);

  // Set emergency_title_marker.
  await markerRow.getByRole("button", { name: "Actions for emergency change title marker" }).click();
  await page.getByRole("menuitem", { name: "Change emergency change title marker" }).click();
  const markerDialog = page.getByRole("dialog", { name: "Change emergency change title marker" });
  await expect(markerDialog.getByLabel("Emergency change title marker")).toHaveValue("");
  await markerDialog.getByLabel("Emergency change title marker").fill("[EMERGENCY]");
  await markerDialog.getByRole("button", { name: "Save setting" }).click();
  await expect(markerDialog).toBeHidden();
  await expect(markerRow).toContainText("[EMERGENCY]");

  // Set retrospective_approval_window_days.
  await windowRow.getByRole("button", { name: "Actions for retrospective approval window" }).click();
  await page.getByRole("menuitem", { name: "Change retrospective approval window" }).click();
  const daysDialog = page.getByRole("dialog", { name: "Change retrospective approval window" });
  await expect(daysDialog.getByLabel("Days")).toHaveValue("");
  await daysDialog.getByLabel("Days").fill("7");
  await daysDialog.getByRole("button", { name: "Save setting" }).click();
  await expect(daysDialog).toBeHidden();
  await expect(windowRow).toContainText("7 days");

  // Clear emergency_title_marker returns to "Not set yet".
  await markerRow.getByRole("button", { name: "Actions for emergency change title marker" }).click();
  await page.getByRole("menuitem", { name: "Clear setting" }).click();
  await expect(markerRow).toContainText(/not set yet/i);

  expect(putRequests).toEqual([
    { key: "emergency_title_marker", body: { state: "operator", value: { kind: "label", label: "[EMERGENCY]" } } },
    { key: "retrospective_approval_window_days", body: { state: "operator", value: { kind: "days", days: 7 } } },
    { key: "emergency_title_marker", body: { state: "cleared" } },
  ]);
});

test("surfaces failure notification when clearing an emergency setting from the row menu fails", async ({ page }) => {
  await mockSession(page, administrator);
  const settings = makeEmergencySettings({
    state: "operator",
    value: { kind: "label", label: "[EMERGENCY]" },
  });
  const clearBodies: SettingChange[] = [];

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: makeConnectionView(administrator) }));
  await page.route(EMERGENCY_RULE_PATH, (route) =>
    route.fulfill({ json: makeEmergencyRuleDetail(administrator, settings) }),
  );
  await page.route(`${EMERGENCY_RULE_PATH}/settings/*`, (route) => {
    clearBodies.push(route.request().postDataJSON() as SettingChange);
    if (clearBodies.length === 1) {
      return route.fulfill({ status: 400, json: { error: "invalid_setting" } });
    }
    if (clearBodies.length === 2) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.abort("failed");
  });

  await page.goto("/bitbucket");

  const emergencyRegion = page.getByRole("region", { name: "Emergency-change settings" });
  const markerRow = emergencyRegion.getByRole("row").filter({ hasText: "Emergency change title marker" });
  const toastRegion = notifications(page);
  await expect(markerRow).toContainText("[EMERGENCY]");

  // 400, 500, and network errors from in-place "Clear setting" each surface a failure toast
  // when no dialog is open and keep the existing setting value intact.
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    if (attempt > 1) await dismissToasts(page);
    await markerRow.getByRole("button", { name: "Actions for emergency change title marker" }).click();
    await page.getByRole("menuitem", { name: "Clear setting" }).click();

    await expect.poll(() => clearBodies.length).toBe(attempt);
    expect(clearBodies[attempt - 1]).toEqual({ state: "cleared" });
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(toastRegion.getByRole("button", { name: "Dismiss notification" })).toBeVisible();
    await expect(toastRegion).not.toContainText(/cleared/i);
    await expect(toastRegion).toContainText(/setting/i);
    await expect(markerRow).toContainText("[EMERGENCY]");
  }
});

test("records retrospective approvals without client timestamps and handles 400 approver rejection", async ({ page }) => {
  await mockSession(page, administrator);
  await mockEmergencyRule(page, administrator);

  let current = makeConnectionView(administrator);
  const retroPayloads: Record<string, unknown>[] = [];

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: current }));
  await page.route(`${BITBUCKET_PATH}/retrospective-approvals`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    retroPayloads.push(body);
    if (body.approverBitbucketUuid === AUTHOR_UUID) {
      return route.fulfill({
        status: 400,
        json: {
          error: "self_approval_not_allowed",
          approverBitbucketUuid: AUTHOR_UUID,
          message: "Author cannot approve their own pull request.",
        },
      });
    }
    const record: BitbucketRetrospectiveApprovalRecord = {
      repositoryUuid: String(body.repositoryUuid),
      pullRequestId: Number(body.pullRequestId),
      approverMemberId: administrator.memberId,
      approverBitbucketUuid: String(body.approverBitbucketUuid),
      approvedAt: "2026-12-07T11:00:00Z",
      reason: String(body.reason),
    };
    current = { ...current, retrospectiveApprovals: [record] };
    return route.fulfill({ json: record });
  });

  await page.goto("/bitbucket");
  await page.getByRole("button", { name: "Record approval" }).click();

  const drawer = page.getByRole("dialog", { name: "Record retrospective approval" });
  await drawer.getByLabel("Pull request number").fill("42");
  await drawer.getByLabel("Bitbucket user UUID").fill(AUTHOR_UUID);
  await drawer.getByLabel("Reason").fill("Post-incident emergency hotfix review");
  await drawer.getByRole("button", { name: "Record approval" }).click();

  // 400 self-approval rejection keeps drawer open and shows approver error without raw code.
  await expect(drawer).toContainText(AUTHOR_UUID);
  await expect(drawer).not.toContainText("self_approval_not_allowed");

  // Retry with independent approver UUID succeeds.
  await drawer.getByLabel("Bitbucket user UUID").fill(APPROVER_UUID);
  await drawer.getByRole("button", { name: "Record approval" }).click();
  await expect(drawer).toBeHidden();

  expect(retroPayloads).toHaveLength(2);
  expect(retroPayloads[1]).toEqual({
    repositoryUuid: REPO_PAYMENTS_UUID,
    pullRequestId: 42,
    approverBitbucketUuid: APPROVER_UUID,
    reason: "Post-incident emergency hotfix review",
  });
  expect("approvedAt" in retroPayloads[1]!).toBe(false);
  await expect(page.getByRole("region", { name: "Retrospective approvals" })).toContainText("northwind-eng/payments-api #42");
});

test("records manual evidence with pinned evidence document version and with standalone digest for workspace 2SV", async ({ page }) => {
  await mockSession(page, administrator);
  await mockEmergencyRule(page, administrator);

  let current = makeConnectionView(administrator);
  const manualPayloads: Record<string, unknown>[] = [];
  let nextId = 10;

  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: current }));
  await page.route(`${BITBUCKET_PATH}/manual-evidence`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    manualPayloads.push(body);
    nextId += 1;
    const isWorkspace = body.ruleId === "bitbucket-workspace-2fa-required";
    const record: BitbucketManualEvidenceRecord = {
      id: nextId,
      ruleId: String(body.ruleId),
      targetId: String(body.targetId),
      targetName: isWorkspace ? "northwind-eng" : "northwind-eng/payments-api",
      productionBranch: isWorkspace ? null : String(body.productionBranch),
      evidenceDocumentId: typeof body.evidenceDocumentId === "number" ? body.evidenceDocumentId : null,
      evidenceDocumentVersion: typeof body.evidenceDocumentVersion === "number" ? body.evidenceDocumentVersion : null,
      title: String(body.title),
      evidenceDate: String(body.evidenceDate),
      custodianRef: String(body.custodianRef),
      digest: typeof body.digest === "string" ? body.digest : SAMPLE_DIGEST,
      outcome: String(body.outcome),
      notes: typeof body.notes === "string" ? body.notes : null,
      recordedByMemberId: administrator.memberId,
      recordedAt: "2026-12-07T11:30:00Z",
    };
    current = { ...current, manualEvidence: [record, ...current.manualEvidence] };
    return route.fulfill({ json: record });
  });

  await page.goto("/bitbucket");

  // 1. Repository rule with pinned Evidence document + version + verified digest.
  await page.getByRole("button", { name: "Record manual evidence" }).click();
  const repoDrawer = page.getByRole("dialog", { name: "Record manual evidence" });
  await repoDrawer.getByLabel(/^Title/).fill("Branch restrictions screenshot");
  await repoDrawer.getByLabel(/^Evidence date/).fill("2026-12-07");
  await repoDrawer.getByLabel(/^Custodian reference/).fill("SEC-217");
  await repoDrawer.getByLabel(/^Evidence document ID/).fill("19");
  await repoDrawer.getByLabel(/^Document version/).fill("2");
  await repoDrawer.getByLabel(/^Expected SHA-256 digest/).fill(SAMPLE_DIGEST);
  await repoDrawer.getByLabel(/^Notes/).fill("Verified direct pushes blocked");
  await repoDrawer.getByRole("button", { name: "Record manual evidence" }).click();
  await expect(repoDrawer).toBeHidden();

  expect(manualPayloads).toHaveLength(1);
  expect(manualPayloads[0]).toEqual({
    ruleId: "bitbucket-production-branch-restricted",
    targetId: REPO_PAYMENTS_UUID,
    productionBranch: "main",
    title: "Branch restrictions screenshot",
    evidenceDate: "2026-12-07",
    custodianRef: "SEC-217",
    outcome: "passed",
    evidenceDocumentId: 19,
    evidenceDocumentVersion: 2,
    digest: SAMPLE_DIGEST,
    notes: "Verified direct pushes blocked",
  });

  // 2. Workspace 2SV rule with standalone SHA-256 digest and NO productionBranch.
  await page.getByRole("button", { name: "Record manual evidence" }).click();
  const wsDrawer = page.getByRole("dialog", { name: "Record manual evidence" });
  await wsDrawer.getByRole("combobox", { name: /^Check/ }).click();
  await page.getByRole("option", { name: /Bitbucket workspace two-step verification required/i }).click();
  await expect(wsDrawer.getByLabel(/^Production branch/)).toHaveCount(0);
  await wsDrawer.getByLabel(/^Title/).fill("Workspace access controls export");
  await wsDrawer.getByLabel(/^Evidence date/).fill("2026-12-07");
  await wsDrawer.getByLabel(/^Custodian reference/).fill("SEC-218");
  await wsDrawer.getByRole("radio", { name: /External reference with SHA-256 digest/ }).check();
  await wsDrawer.getByLabel(/^SHA-256 digest/).fill(SAMPLE_DIGEST);
  await wsDrawer.getByRole("button", { name: "Record manual evidence" }).click();
  await expect(wsDrawer).toBeHidden();

  expect(manualPayloads).toHaveLength(2);
  expect(manualPayloads[1]).toEqual({
    ruleId: "bitbucket-workspace-2fa-required",
    targetId: "northwind-eng",
    title: "Workspace access controls export",
    evidenceDate: "2026-12-07",
    custodianRef: "SEC-218",
    outcome: "passed",
    digest: SAMPLE_DIGEST,
  });
  expect("productionBranch" in manualPayloads[1]!).toBe(false);
  expect("evidenceDocumentId" in manualPayloads[1]!).toBe(false);
});

test("handles 401 session expiry by returning to sign-in", async ({ page }) => {
  await mockSession(page, administrator);
  await page.route(BITBUCKET_PATH, (route) =>
    route.fulfill({ status: 401, json: { error: "sign_in_required" } }),
  );
  await page.goto("/bitbucket");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
});

test("handles 403 refusal by showing View unavailable", async ({ page }) => {
  await mockSession(page, administrator);
  await page.route(BITBUCKET_PATH, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }),
  );
  await page.goto("/bitbucket");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
});

test("handles 404 demo unavailability without offering connection actions", async ({ page }) => {
  await mockSession(page, administrator);
  await page.route(BITBUCKET_PATH, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.goto("/bitbucket");
  await expect(page.getByRole("status").filter({ hasText: /not available/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Connect workspace/i })).toHaveCount(0);
});

test("hides emergency setting controls when administrator lacks test_settings capability", async ({ page }) => {
  // Has contribution:own_controls (can read tests) but lacks test_settings:workspace (cannot edit).
  await mockSession(page, adminWithoutTestSettings);
  await page.route(BITBUCKET_PATH, (route) =>
    route.fulfill({ json: makeConnectionView(adminWithoutTestSettings) }),
  );
  await mockEmergencyRule(page, adminWithoutTestSettings);

  await page.goto("/bitbucket");

  const emergencyRegion = page.getByRole("region", { name: "Emergency-change settings" });
  await expect(emergencyRegion).toContainText(/not set yet/i);
  await expect(emergencyRegion.getByRole("button", { name: /Actions for/i })).toHaveCount(0);
  // Still holds workspace_administration:workspace so Bitbucket run/action controls are offered.
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
});

test("does not query test-catalog when administrator lacks both contribution and test_settings", async ({ page }) => {
  await mockSession(page, adminOnly);
  let testCatalogReads = 0;
  await page.route(BITBUCKET_PATH, (route) =>
    route.fulfill({ json: makeConnectionView(adminOnly) }),
  );
  await page.route(`${EMERGENCY_RULE_PATH}**`, (route) => {
    testCatalogReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/bitbucket");
  await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Emergency-change settings" })).toHaveCount(0);
  expect(testCatalogReads).toBe(0);
});

for (const member of [reviewer, participant, controlOwner, complianceManager]) {
  const label = member.role === "operator" ? (member.presets ?? []).join(",") : member.role;
  test(`member without workspace administration (${label}) sees View unavailable and reads nothing`, async ({ page }) => {
    await mockSession(page, member);
    let bitbucketCalls = 0;
    await page.route(`${BITBUCKET_PATH}**`, (route) => {
      bitbucketCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/bitbucket");

    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Connect workspace/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Record approval/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Record manual evidence/i })).toHaveCount(0);
    expect(bitbucketCalls).toBe(0);
  });
}

test("omits server environment variable names across connected mode and connect or verify workspace drawers", async ({ page }) => {
  await mockSession(page, administrator);
  await mockEmergencyRule(page, administrator);

  let current = makeConnectionView(administrator, {
    connection: null,
    repositories: [],
    notCovered: [],
    latestRun: null,
    health: "not_configured",
  });
  await page.route(BITBUCKET_PATH, (route) => route.fulfill({ json: current }));

  await page.goto("/bitbucket");
  const main = page.getByRole("main");
  await expect(page.getByRole("button", { name: "Connect workspace" })).toBeVisible();
  await expect(main).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);

  await page.getByRole("button", { name: "Connect workspace" }).click();
  const connectDrawer = page.getByRole("dialog", { name: "Connect Bitbucket Cloud workspace" });
  await expect(connectDrawer).toBeVisible();
  await expect(connectDrawer).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);
  await connectDrawer.getByRole("button", { name: "Cancel" }).click();
  await expect(connectDrawer).toBeHidden();

  current = makeConnectionView(administrator);
  await page.reload();
  await expect(main.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(main).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);

  await page.getByRole("button", { name: "Bitbucket Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify or update workspace" }).click();
  const verifyDrawer = page.getByRole("dialog", { name: "Verify or update Bitbucket Cloud workspace" });
  await expect(verifyDrawer).toBeVisible();
  await expect(verifyDrawer).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);
});

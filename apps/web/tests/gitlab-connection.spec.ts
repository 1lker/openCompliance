import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  GitlabConnectionDetails,
  GitlabConnectionStatus,
  GitlabProjectRecord,
  GitlabRetrospectiveApprovalReceipt,
  GitlabRunSummary,
} from "../src/gitlab-connection/transport";
import type { ParameterValue, TestSetting } from "../src/test-catalog/settings";
import { expectNotSetUp } from "./support/notSetUp";
import { refusedSave } from "./support/refusedSave";
import { notifications } from "./support/toast";

const MERGED_MR_RULE_ID = "gitlab-merged-mr-approved";
const APPROVAL_RULE_ID = "gitlab-approval-rule-on-production-branch";
const AUTHOR_COMMITTER_RULE_ID = "gitlab-author-and-committers-cannot-approve";
const RESET_ON_PUSH_RULE_ID = "gitlab-approvals-reset-on-push";
const EMERGENCY_LABEL_KEY = "emergency_label";
const RETROSPECTIVE_APPROVAL_DAYS_KEY = "retrospective_approval_days";
const REQUIRED_APPROVALS_KEY = "required_approvals";

type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

const adminWithSettings: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const adminOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "samir-patel",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
  ],
};

const adminReadOnlySettings: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "elena-rossi",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
  ],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "mia-chen",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" };
const participant: WorkspaceAccess = { workspaceId: "northwind", memberId: "noah-kim", role: "participant" };
const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "tara-lin", role: "tester" };

const gitlabPath = "**/api/connectors/gitlab";
const catalogPath = "**/api/test-catalog";
const finishedAt = "2026-12-07T14:30:00Z";

function project(overrides: Partial<GitlabProjectRecord> = {}): GitlabProjectRecord {
  return {
    projectId: 101,
    pathWithNamespace: "northwind/platform/billing-api",
    defaultBranch: "main",
    productionBranch: "main",
    accessible: true,
    decision: "selected",
    outOfScopeReason: null,
    decidedByMemberId: "priya-shah",
    decidedAt: "2026-12-06T09:00:00Z",
    lastSeenAt: "2026-12-07T14:00:00Z",
    ...overrides,
  };
}

function connectionDetails(overrides: Partial<GitlabConnectionDetails> = {}): GitlabConnectionDetails {
  return {
    baseUrl: "https://gitlab.northwind.example",
    hasPrivateCa: true,
    tokenName: "oc-read-api-prod",
    tokenScopes: ["read_api"],
    tokenExpiresAt: "2027-03-01T00:00:00Z",
    tokenExpiryWarningDays: 30,
    tokenExpiryWarning: null,
    intervalHours: 24,
    scheduleEnabled: true,
    nextRunAt: "2026-12-08T14:30:00Z",
    connectedAt: "2026-12-06T08:00:00Z",
    disconnectedAt: null,
    connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    ...overrides,
  };
}

function runSummary(overrides: Partial<GitlabRunSummary> = {}): GitlabRunSummary {
  return {
    id: 17,
    baseUrl: "https://gitlab.northwind.example",
    trigger: "manual",
    requestedByMemberId: "priya-shah",
    startedAt: "2026-12-07T14:29:00Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: [
      {
        checkId: "chk-gl-mr-101",
        ruleId: MERGED_MR_RULE_ID,
        projectId: 101,
        projectPath: "northwind/platform/billing-api",
        outcome: "passed",
        coverage: "complete",
        reusedWindow: false,
      },
      {
        checkId: "chk-gl-rule-101",
        ruleId: APPROVAL_RULE_ID,
        projectId: 101,
        projectPath: "northwind/platform/billing-api",
        outcome: "failed",
        coverage: "complete",
        reusedWindow: false,
      },
      {
        checkId: "chk-gl-author-101",
        ruleId: AUTHOR_COMMITTER_RULE_ID,
        projectId: 101,
        projectPath: "northwind/platform/billing-api",
        outcome: "passed",
        coverage: "complete",
        reusedWindow: false,
      },
      {
        checkId: "chk-gl-reset-101",
        ruleId: RESET_ON_PUSH_RULE_ID,
        projectId: 101,
        projectPath: "northwind/platform/billing-api",
        outcome: "passed",
        coverage: "complete",
        reusedWindow: false,
      },
    ],
    tokenExpiryWarning: null,
    ...overrides,
  };
}

function statusPayload(
  access: WorkspaceAccess = adminWithSettings,
  overrides: Partial<GitlabConnectionStatus> = {},
): GitlabConnectionStatus {
  return {
    access,
    configured: true,
    connected: true,
    requiredScopes: ["read_api"],
    connection: connectionDetails(),
    projects: [
      project(),
      project({
        projectId: 102,
        pathWithNamespace: "northwind/security/audit-scripts",
        defaultBranch: "main",
        productionBranch: null,
        decision: "undecided",
        decidedByMemberId: null,
        decidedAt: null,
      }),
    ],
    latestRun: runSummary(),
    health: "verified",
    healthReason: null,
    ...overrides,
  };
}

function unsetMergedMrSettings(): TestSetting[] {
  return [
    {
      key: EMERGENCY_LABEL_KEY,
      label: "Emergency change label",
      description: "GitLab merge request label marking an emergency change eligible for retrospective approval.",
      kind: "label",
      control: "label",
      nameHint: "emergency",
      current: { state: "unset" },
      default: null,
      setBy: null,
      setAt: null,
    },
    {
      key: RETROSPECTIVE_APPROVAL_DAYS_KEY,
      label: "Retrospective approval window",
      description: "Whole days after merge in which an emergency merge request must receive independent retrospective approval.",
      kind: "days",
      control: "days",
      nameHint: "",
      current: { state: "unset" },
      default: null,
      setBy: null,
      setAt: null,
    },
  ];
}

function unsetApprovalRuleSettings(): TestSetting[] {
  return [
    {
      key: REQUIRED_APPROVALS_KEY,
      label: "Required approvals",
      description: "Minimum and maximum required approvals on the production branch (1 to 100).",
      kind: "range",
      control: "range",
      nameHint: "",
      current: { state: "unset" },
      default: null,
      setBy: null,
      setAt: null,
    },
  ];
}

function catalogEntry(ruleId: string, title: string): TestCatalogEntry {
  return {
    ruleId,
    title,
    provider: "gitlab",
    version: `${ruleId}@1`,
    permissions: ["read_api"],
    resourceScope: "Every selected GitLab project.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Update GitLab project approval settings.",
    versions: [{
      version: `${ruleId}@1`,
      checks: title,
      passesWhen: "Checks pass.",
      failsWhen: "Checks fail.",
      insufficientWhen: "Data is incomplete.",
    }],
    connectorHealth: "verified",
    state: "never_run",
    scopes: [],
  };
}

function defaultCatalog(access: WorkspaceAccess): TestCatalog {
  return {
    access,
    entries: [
      catalogEntry(MERGED_MR_RULE_ID, "GitLab merged merge requests approved"),
      catalogEntry(APPROVAL_RULE_ID, "GitLab approval rule on production branch"),
      catalogEntry(AUTHOR_COMMITTER_RULE_ID, "GitLab authors and committers cannot approve"),
      catalogEntry(RESET_ON_PUSH_RULE_ID, "GitLab approvals reset on new push"),
    ],
    unknown: [],
  };
}

function ruleDetail(access: WorkspaceAccess, ruleId: string, title: string, settings: TestSetting[]) {
  return {
    access,
    entry: catalogEntry(ruleId, title),
    runs: [],
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
    settings,
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function mockCatalogAndRules(
  page: Page,
  access: WorkspaceAccess,
  options: {
    getMergedSettings?: () => TestSetting[];
    getApprovalSettings?: () => TestSetting[];
  } = {},
) {
  const defaultMerged = unsetMergedMrSettings();
  const defaultApproval = unsetApprovalRuleSettings();
  await page.route(catalogPath, (route) => route.fulfill({ json: defaultCatalog(access) }));
  await page.route(`${catalogPath}/${MERGED_MR_RULE_ID}`, (route) =>
    route.fulfill({
      json: ruleDetail(
        access,
        MERGED_MR_RULE_ID,
        "GitLab merged merge requests approved",
        options.getMergedSettings ? options.getMergedSettings() : defaultMerged,
      ),
    }));
  await page.route(`${catalogPath}/${APPROVAL_RULE_ID}`, (route) =>
    route.fulfill({
      json: ruleDetail(
        access,
        APPROVAL_RULE_ID,
        "GitLab approval rule on production branch",
        options.getApprovalSettings ? options.getApprovalSettings() : defaultApproval,
      ),
    }));
}

test("unconfigured GitLab workspace shows Not set up, hides actions, and makes no test-catalog calls", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  let catalogReads = 0;
  await page.route(`${catalogPath}**`, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: defaultCatalog(adminWithSettings) });
  });
  await page.route(gitlabPath, (route) => route.fulfill({
    json: statusPayload(adminWithSettings, {
      configured: false,
      connected: false,
      connection: null,
      projects: [],
      latestRun: null,
      health: "not_configured",
    }),
  }));

  await page.goto("/gitlab");
  const group = page.getByRole("group", { name: "GitLab" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /Connect GitLab|Run now|Run again|Enable schedule/ })).toHaveCount(0);
  expect(catalogReads).toBe(0);
});

test("connects GitLab without any browser token field and handles 409 target conflict cleanly", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);

  let currentStatus = statusPayload(adminWithSettings, {
    connected: false,
    connection: null,
    projects: [],
    latestRun: null,
    health: "not_configured",
  });
  const connectPayloads: Record<string, unknown>[] = [];

  await page.route(gitlabPath, (route) => route.fulfill({ json: currentStatus }));
  await page.route(`${gitlabPath}/connect`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPayloads.push(body);
    if (currentStatus.connected && body.baseUrl !== currentStatus.connection?.baseUrl) {
      return route.fulfill({
        status: 409,
        json: {
          error: "gitlab_target_conflict",
          currentBaseUrl: currentStatus.connection!.baseUrl,
          requestedBaseUrl: String(body.baseUrl),
          message: `Workspace is already connected to ${currentStatus.connection!.baseUrl}; disconnect before connecting to ${String(body.baseUrl)}`,
        },
      });
    }
    currentStatus = statusPayload(adminWithSettings, {
      connected: true,
      connection: connectionDetails({
        baseUrl: String(body.baseUrl ?? "https://gitlab.com"),
        hasPrivateCa: Boolean(body.caCertPem),
        tokenExpiryWarningDays: typeof body.tokenExpiryWarningDays === "number" ? body.tokenExpiryWarningDays : null,
        scheduleEnabled: Boolean(body.scheduleEnabled),
        intervalHours: typeof body.intervalHours === "number" ? body.intervalHours : null,
      }),
    });
    return route.fulfill({ json: currentStatus });
  });

  await page.goto("/gitlab");
  await expect(page.getByRole("region", { name: "Instance" })).toBeVisible();
  await page.getByRole("button", { name: "Connect GitLab" }).click();

  const drawer = page.getByRole("dialog", { name: "Connect GitLab" });
  await expect(drawer).toBeVisible();
  // Token comes exclusively from OPEN_COMPLIANCE_GITLAB_TOKEN_FILE on the server.
  await expect(drawer.locator('input[type="password"]')).toHaveCount(0);
  await expect(drawer.getByLabel(/^access token$/i)).toHaveCount(0);

  await drawer.getByLabel("GitLab base URL").fill("https://gitlab.northwind.example");
  await drawer.getByLabel("Private CA certificate (PEM)").fill("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----");
  await drawer.getByLabel("Token expiry warning (days)").fill("14");
  await drawer.getByRole("checkbox", { name: /Enable scheduled collection/ }).check();
  await drawer.getByLabel("Interval (hours)").fill("12");
  await drawer.getByRole("button", { name: "Connect GitLab" }).click();

  await expect(drawer).toBeHidden();
  expect(connectPayloads).toHaveLength(1);
  expect(connectPayloads[0]).toEqual({
    baseUrl: "https://gitlab.northwind.example",
    caCertPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
    tokenExpiryWarningDays: 14,
    scheduleEnabled: true,
    intervalHours: 12,
  });
  expect(connectPayloads[0]).not.toHaveProperty("token");
  expect(connectPayloads[0]).not.toHaveProperty("workspaceId");
  expect(connectPayloads[0]).not.toHaveProperty("memberId");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("Priya Shah");
  await expect(accessRegion).not.toContainText("priya-shah");
  await expect(accessRegion).toContainText("read_api");

  // Attempting to switch baseUrl while connected returns 409 naming both URLs and keeps the drawer open.
  await page.getByRole("button", { name: "GitLab connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify connection" }).click();
  const verifyDrawer = page.getByRole("dialog", { name: "Verify GitLab connection" });
  await verifyDrawer.getByLabel("GitLab base URL").fill("https://other.gitlab.example");
  await verifyDrawer.getByRole("button", { name: "Verify connection" }).click();

  const alert = verifyDrawer.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert).toContainText("https://gitlab.northwind.example");
  await expect(alert).toContainText("https://other.gitlab.example");
});

test("decides GitLab project scope and production branch, and surfaces unreachable probe warnings", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);

  let currentStatus = statusPayload(adminWithSettings);
  const decisionCalls: { url: string; body: Record<string, unknown> }[] = [];

  await page.route(gitlabPath, (route) => route.fulfill({ json: currentStatus }));
  await page.route(`${gitlabPath}/projects/*`, async (route) => {
    const url = route.request().url();
    const projectId = Number(url.split("/").pop());
    const body = route.request().postDataJSON() as Record<string, unknown>;
    decisionCalls.push({ url, body });

    const existing = currentStatus.projects.find((item) => item.projectId === projectId)!;
    const updated: GitlabProjectRecord = {
      ...existing,
      decision: String(body.decision),
      productionBranch: body.decision === "selected"
        ? (typeof body.productionBranch === "string" ? body.productionBranch : existing.defaultBranch)
        : existing.productionBranch,
      outOfScopeReason: body.decision === "out_of_scope" ? String(body.outOfScopeReason ?? "") : null,
      accessible: projectId !== 101,
      decidedAt: "2026-12-07T15:00:00Z",
    };
    currentStatus = {
      ...currentStatus,
      projects: currentStatus.projects.map((item) => (item.projectId === projectId ? updated : item)),
    };
    return route.fulfill({
      json: {
        project: updated,
        reachable: projectId !== 101,
        unreachableReason: projectId === 101 ? "project is not reachable with current read_api token" : null,
      },
    });
  });

  await page.goto("/gitlab");
  const projectsTable = page.getByRole("table", { name: "GitLab projects" });
  const undecidedRow = projectsTable.getByRole("row").filter({ hasText: "northwind/security/audit-scripts" });
  await undecidedRow.getByRole("button", { name: "Actions for northwind/security/audit-scripts" }).click();
  await page.getByRole("menuitem", { name: "Decide project" }).click();

  const drawer = page.getByRole("dialog", { name: "Decide GitLab project" });
  await drawer.getByRole("radio", { name: /Select this project/ }).check();
  await drawer.getByLabel("Production branch").fill("release");
  await drawer.getByRole("button", { name: "Select project" }).click();

  await expect(drawer).toBeHidden();
  expect(decisionCalls[0]?.url).toMatch(/\/api\/connectors\/gitlab\/projects\/102$/);
  expect(decisionCalls[0]?.body).toEqual({
    decision: "selected",
    productionBranch: "release",
  });
  await expect(undecidedRow).toContainText("release");
  await expect(undecidedRow).toContainText("Selected");

  // Mark project 101 out of scope and verify unreachable probe response surfaces in notifications.
  const billingRow = projectsTable.getByRole("row").filter({ hasText: "northwind/platform/billing-api" });
  await billingRow.getByRole("button", { name: "Actions for northwind/platform/billing-api" }).click();
  await page.getByRole("menuitem", { name: "Change decision" }).click();
  const billingDrawer = page.getByRole("dialog", { name: "Decide GitLab project" });
  await billingDrawer.getByRole("radio", { name: /Mark out of scope/ }).check();
  await billingDrawer.getByLabel("Out-of-scope reason").fill("Sandbox mirror only");
  await billingDrawer.getByRole("button", { name: "Mark out of scope" }).click();

  await expect(billingDrawer).toBeHidden();
  expect(decisionCalls[1]?.url).toMatch(/\/api\/connectors\/gitlab\/projects\/101$/);
  expect(decisionCalls[1]?.body).toEqual({
    decision: "out_of_scope",
    outOfScopeReason: "Sandbox mirror only",
  });
  await expect(notifications(page)).toContainText("project is not reachable");
});

test("shows unset emergency-change settings as 'Not set yet' (never a default) and saves/clears via test-catalog API", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  let mergedSettings = unsetMergedMrSettings();
  await mockCatalogAndRules(page, adminWithSettings, { getMergedSettings: () => mergedSettings });
  await page.route(gitlabPath, (route) => route.fulfill({ json: statusPayload(adminWithSettings) }));

  const putRequests: { url: string; body: Record<string, unknown> }[] = [];
  await page.route(`${catalogPath}/${MERGED_MR_RULE_ID}/settings/*`, async (route) => {
    const url = route.request().url();
    const key = url.split("/").pop()!;
    const body = route.request().postDataJSON() as Record<string, unknown>;
    putRequests.push({ url, body });

    mergedSettings = mergedSettings.map((setting) => {
      if (setting.key !== key) return setting;
      if (body.state === "cleared") {
        return { ...setting, current: { state: "unset" }, setBy: null, setAt: null };
      }
      return {
        ...setting,
        current: { state: "operator", value: body.value as ParameterValue },
        setBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
        setAt: "2026-12-07T16:00:00Z",
      };
    });
    return route.fulfill({ json: { ruleId: MERGED_MR_RULE_ID, settings: mergedSettings } });
  });

  await page.goto("/gitlab");
  const settingsRegion = page.getByRole("region", { name: "Emergency-change settings" });
  const labelRow = settingsRegion.getByRole("row").filter({ hasText: "Emergency change label" });
  const windowRow = settingsRegion.getByRole("row").filter({ hasText: "Retrospective approval window" });

  await expect(labelRow).toContainText(/not set yet/i);
  await expect(windowRow).toContainText(/not set yet/i);
  // Never invent or display a default value when unset.
  await expect(labelRow).not.toContainText("emergency-default");
  await expect(windowRow).not.toContainText("7 days");

  // Set emergency_label
  await labelRow.getByRole("button", { name: "Actions for emergency change label" }).click();
  await page.getByRole("menuitem", { name: "Change emergency change label" }).click();
  const labelDialog = page.getByRole("dialog", { name: "Change emergency change label" });
  await labelDialog.getByLabel("Label").fill("hotfix-emergency");
  await labelDialog.getByRole("button", { name: "Save setting" }).click();

  await expect(labelDialog).toBeHidden();
  expect(putRequests[0]?.url).toMatch(/\/api\/test-catalog\/gitlab-merged-mr-approved\/settings\/emergency_label$/);
  expect(putRequests[0]?.body).toEqual({
    state: "operator",
    value: { kind: "label", label: "hotfix-emergency" },
  });
  await expect(labelRow).toContainText("hotfix-emergency");

  // Set retrospective_approval_days
  await windowRow.getByRole("button", { name: "Actions for retrospective approval window" }).click();
  await page.getByRole("menuitem", { name: "Change retrospective approval window" }).click();
  const daysDialog = page.getByRole("dialog", { name: "Change retrospective approval window" });
  await daysDialog.getByLabel("Days").fill("3");
  await daysDialog.getByRole("button", { name: "Save setting" }).click();

  await expect(daysDialog).toBeHidden();
  expect(putRequests[1]?.url).toMatch(/\/api\/test-catalog\/gitlab-merged-mr-approved\/settings\/retrospective_approval_days$/);
  expect(putRequests[1]?.body).toEqual({
    state: "operator",
    value: { kind: "days", days: 3 },
  });
  await expect(windowRow).toContainText("3 days");

  // Clear emergency_label back to Not set yet
  await labelRow.getByRole("button", { name: "Actions for emergency change label" }).click();
  await page.getByRole("menuitem", { name: "Clear setting" }).click();
  await expect(labelRow).toContainText(/not set yet/i);
  expect(putRequests[2]?.body).toEqual({ state: "cleared" });
});

test("records retrospective approval without client approvedAt and shows 400 self-approval refusal", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);
  // A realistic GitLab project path, 50 characters: a group, three subgroups and a repository.
  const groupedProjectPath = "northwind/platform/payments/ledger/billing-service";
  const status = statusPayload(adminWithSettings);
  await page.route(gitlabPath, (route) => route.fulfill({
    json: { ...status, projects: [project({ pathWithNamespace: groupedProjectPath }), ...status.projects.slice(1)] },
  }));

  const retroPayloads: Record<string, unknown>[] = [];
  await page.route(`${gitlabPath}/retrospective-approvals`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    retroPayloads.push(body);
    if (body.approverGitlabUsername === "alice-author") {
      return route.fulfill({
        status: 400,
        json: {
          error: "self_approval_not_allowed",
          approverGitlabUsername: "alice-author",
          message: "GitLab approver username 'alice-author' is the author of merge request !42 and cannot retrospectively approve it",
        },
      });
    }
    const receipt: GitlabRetrospectiveApprovalReceipt = {
      approvedAt: "2026-12-07T16:45:00Z",
      approverEmail: "alexandra.konstantinopoulou@northwindindustries.example",
      approverGitlabUsername: String(body.approverGitlabUsername),
      approverMemberId: "priya-shah",
      reason: String(body.reason),
    };
    return route.fulfill({ json: receipt });
  });

  await page.goto("/gitlab");
  await page.getByRole("button", { name: "Record retrospective approval" }).click();
  const drawer = page.getByRole("dialog", { name: "Record retrospective approval" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByLabel(/approved at/i)).toHaveCount(0);

  await drawer.getByLabel("Merge request IID").fill("42");
  await drawer.getByLabel("GitLab username").fill("alice-author");
  await drawer.getByLabel("Reason").fill("Incident SEV-1 rollback reviewed in postmortem.");
  await drawer.getByRole("button", { name: "Record approval" }).click();

  // Self-approval refused with 400 keeps drawer open and shows the rejected approver message.
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("alice-author");
  expect(retroPayloads[0]).not.toHaveProperty("approvedAt");

  // Retry with an independent project member succeeds.
  await drawer.getByLabel("GitLab username").fill("bob-reviewer");
  await drawer.getByRole("button", { name: "Record approval" }).click();

  await expect(drawer).toBeHidden();
  expect(retroPayloads[1]).toEqual({
    projectId: 101,
    mergeRequestIid: 42,
    approverGitlabUsername: "bob-reviewer",
    reason: "Incident SEV-1 rollback reviewed in postmortem.",
  });
  expect(retroPayloads[1]).not.toHaveProperty("approvedAt");

  const receiptsTable = page.getByRole("table", { name: "Recorded retrospective approvals" });
  await expect(receiptsTable).toContainText("!42");
  await expect(receiptsTable).toContainText("@bob-reviewer");
  await expect(receiptsTable.locator("time[datetime='2026-12-07T16:45:00Z']")).toBeVisible();
  // A long project path and approver address break at their separators, so the table keeps its columns at desktop width.
  await expect(receiptsTable).toContainText(`${groupedProjectPath} !42`);
  await expect(receiptsTable).toContainText("alexandra.konstantinopoulou@northwindindustries.example");
  await expect(receiptsTable.getByRole("columnheader", { name: "Merge request", exact: true })).toBeVisible();
  await expect(receiptsTable.getByRole("columnheader", { name: "Approver", exact: true })).toBeVisible();
});

test("runs collection, updates schedule and token expiry warning, shows expiry warning banner, and disconnects via confirm dialog", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);

  let currentStatus = statusPayload(adminWithSettings, {
    connection: connectionDetails({
      scheduleEnabled: false,
      intervalHours: null,
      nextRunAt: null,
      tokenExpiryWarning: {
        daysRemaining: 4,
        expiresAt: "2026-12-11T00:00:00Z",
        expiresBeforeNextRun: false,
        message: "GitLab token expires in 4 days.",
        warningThresholdDays: 30,
      },
    }),
    latestRun: null,
  });

  const runBodies: Record<string, unknown>[] = [];
  const scheduleBodies: Record<string, unknown>[] = [];
  let disconnects = 0;

  await page.route(gitlabPath, (route) => route.fulfill({ json: currentStatus }));
  await page.route(`${gitlabPath}/runs`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    runBodies.push(body);
    const summary = runSummary();
    currentStatus = { ...currentStatus, latestRun: summary };
    return route.fulfill({ json: summary });
  });
  await page.route(`${gitlabPath}/schedule`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    scheduleBodies.push(body);
    currentStatus = {
      ...currentStatus,
      connection: connectionDetails({
        ...currentStatus.connection!,
        scheduleEnabled: Boolean(body.enabled),
        intervalHours: typeof body.intervalHours === "number" ? body.intervalHours : null,
        nextRunAt: body.enabled ? "2026-12-08T14:30:00Z" : null,
        tokenExpiryWarningDays: "tokenExpiryWarningDays" in body
          ? (body.tokenExpiryWarningDays as number | null)
          : currentStatus.connection!.tokenExpiryWarningDays,
      }),
    };
    return route.fulfill({ json: currentStatus });
  });
  await page.route(`${gitlabPath}/disconnect`, (route) => {
    disconnects += 1;
    currentStatus = {
      ...currentStatus,
      connected: false,
      health: "not_configured",
      connection: connectionDetails({
        ...currentStatus.connection!,
        scheduleEnabled: false,
        nextRunAt: null,
        disconnectedAt: "2026-12-07T17:00:00Z",
      }),
    };
    return route.fulfill({ json: currentStatus });
  });

  await page.goto("/gitlab");
  await expect(page.getByRole("status").filter({ hasText: "GitLab token expires in 4 days." })).toBeVisible();

  // Run now sends {} and displays check results & links.
  await page.getByRole("button", { name: "Run now" }).click();
  const testsTable = page.getByRole("table", { name: "GitLab tests" });
  const approvalRow = testsTable.getByRole("row").filter({ hasText: "GitLab approval rule on production branch" });
  await expect(approvalRow).toContainText("Failed");
  expect(runBodies).toEqual([{}]);
  await expect(approvalRow.getByRole("link", { name: "GitLab approval rule on production branch" }))
    .toHaveAttribute("href", `/tests?rule=${APPROVAL_RULE_ID}`);
  await expect(approvalRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-gl-rule-101/);

  // Enable schedule preserves existing tokenExpiryWarningDays by omitting it from payload.
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Enable schedule" });
  await scheduleDialog.getByLabel("Interval (hours)").fill("6");
  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeHidden();
  expect(scheduleBodies[0]).toEqual({ intervalHours: 6, enabled: true });
  expect(scheduleBodies[0]).not.toHaveProperty("tokenExpiryWarningDays");

  // Update token expiry warning threshold via the page header menu (no duplicate Schedule region).
  await expect(page.getByRole("region", { name: "Schedule" })).toHaveCount(0);
  await page.getByRole("button", { name: "GitLab connection actions" }).click();
  await page.getByRole("menuitem", { name: "Token expiry warning" }).click();
  const warningDialog = page.getByRole("dialog", { name: "Token expiry warning" });
  await warningDialog.getByLabel("Warning threshold (days)").fill("10");
  await warningDialog.getByRole("button", { name: "Save threshold" }).click();
  await expect(warningDialog).toBeHidden();
  expect(scheduleBodies[1]).toEqual({ intervalHours: 6, enabled: true, tokenExpiryWarningDays: 10 });
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("10 days before expiry");

  // Disconnect is only in the header overflow menu and requires confirmation.
  await expect(page.getByRole("button", { name: "Disconnect", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "GitLab connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirmDialog = page.getByRole("alertdialog", { name: "Disconnect GitLab?" });
  await expect(confirmDialog).toBeVisible();
  await expect(confirmDialog).toContainText(/deleted|wiped|removed/i);
  await confirmDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirmDialog).toBeHidden();
  expect(disconnects).toBe(1);
  await expect(page.getByRole("button", { name: "Reconnect GitLab" })).toBeVisible();
});

test("a refused retrospective approval keeps the drawer with what was typed, and the retry after signing in again records it", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);
  await page.route(gitlabPath, (route) => route.fulfill({ json: statusPayload(adminWithSettings) }));
  const refusal = await refusedSave(page, adminWithSettings);
  await page.route(`${gitlabPath}/retrospective-approvals`, (route) => refusal.answer(route, () => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const receipt: GitlabRetrospectiveApprovalReceipt = {
      approvedAt: "2026-12-07T16:45:00Z",
      approverEmail: "bob@northwind.example",
      approverGitlabUsername: String(body.approverGitlabUsername),
      approverMemberId: "priya-shah",
      reason: String(body.reason),
    };
    return route.fulfill({ json: receipt });
  }));

  await page.goto("/gitlab");
  await page.getByRole("button", { name: "Record retrospective approval" }).click();
  const drawer = page.getByRole("dialog", { name: "Record retrospective approval" });
  await drawer.getByLabel("Merge request IID").fill("42");
  await drawer.getByLabel("GitLab username").fill("bob-reviewer");
  const reason = drawer.getByLabel("Reason");
  await reason.fill("Incident SEV-1 rollback reviewed in postmortem.");

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Record approval" }).click(),
    expectKept: () => expect(reason).toHaveValue("Incident SEV-1 rollback reviewed in postmortem."),
  });
  expect(refusal.bodies.at(-1)).toEqual({
    projectId: 101,
    mergeRequestIid: 42,
    approverGitlabUsername: "bob-reviewer",
    reason: "Incident SEV-1 rollback reviewed in postmortem.",
  });
  await expect(page.getByRole("table", { name: "Recorded retrospective approvals" })).toContainText("@bob-reviewer");
});

test("handles 401 session expiry, 403 refusal, 404 load failure with Retry, and 409 run conflict", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);

  // 404 on initial GET shows error banner and recovers on Retry.
  let getStatus = 404;
  await page.route(gitlabPath, (route) => (
    getStatus === 200
      ? route.fulfill({ json: statusPayload(adminWithSettings) })
      : route.fulfill({ status: getStatus, json: { error: getStatus === 404 ? "not_found" : "role_not_allowed" } })
  ));
  await page.goto("/gitlab");
  await expect(page.getByRole("alert").filter({ has: page.getByRole("heading", { name: /Could not load/i }) })).toBeVisible();

  getStatus = 200;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  // 409 run_in_progress notifies cleanly without breaking the screen.
  await page.route(`${gitlabPath}/runs`, (route) =>
    route.fulfill({ status: 409, json: { error: "gitlab_run_in_progress" } }));
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/already in progress/i);

  // 401 on mutation routes to sign-in.
  await page.unroute(`${gitlabPath}/runs`);
  await page.route(`${gitlabPath}/runs`, (route) =>
    route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();

  // 403 on GET routes to access refused state.
  getStatus = 403;
  await page.goto("/gitlab");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

// Folded all 5 roles lacking workspace administration (reviewer, participant, tester, control_owner, compliance_manager).
test("member without workspace administration (reviewer) sees View unavailable and fires zero GitLab requests", async ({ page }) => {
  for (const denied of [reviewer, participant, tester, controlOwner, complianceManager]) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page, denied);
    let requests = 0;
    await page.route(`${gitlabPath}**`, (route) => {
      requests += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/gitlab");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /Connect GitLab|Run now|Run again|Record retrospective approval/ })).toHaveCount(0);
    expect(requests).toBe(0);
  }
});

test("administrator without test-catalog capability administers GitLab without calling /api/test-catalog and sees no settings edit controls", async ({ page }) => {
  await mockSession(page, adminOnly);
  let catalogRequests = 0;
  await page.route(`${catalogPath}**`, (route) => {
    catalogRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(gitlabPath, (route) => route.fulfill({ json: statusPayload(adminOnly) }));

  await page.goto("/gitlab");
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record retrospective approval" })).toBeVisible();
  const settingsRegion = page.getByRole("region", { name: "Emergency-change settings" });
  await expect(settingsRegion).toBeVisible();
  await expect(settingsRegion.getByRole("button")).toHaveCount(0);
  expect(catalogRequests).toBe(0);
});

test("administrator with read-only test access reads unset emergency settings as 'Not set yet' with no settings edit controls", async ({ page }) => {
  await mockSession(page, adminReadOnlySettings);
  await mockCatalogAndRules(page, adminReadOnlySettings);
  await page.route(gitlabPath, (route) => route.fulfill({ json: statusPayload(adminReadOnlySettings) }));

  await page.goto("/gitlab");
  const settingsRegion = page.getByRole("region", { name: "Emergency-change settings" });
  await expect(settingsRegion.getByRole("row").filter({ hasText: "Emergency change label" })).toContainText(/not set yet/i);
  await expect(settingsRegion.getByRole("row").filter({ hasText: "Retrospective approval window" })).toContainText(/not set yet/i);
  // Lacks test_settings:workspace, so no Change / Clear action menu is offered.
  await expect(settingsRegion.getByRole("button")).toHaveCount(0);
});

test("narrows GitLab administration, test-read, and test-setting actions when status.access.capabilities is narrower than the session", async ({ page }) => {
  await mockSession(page, adminWithSettings);

  // Server status omits test-read and test-setting grants still present in the cached session.
  const serverAdminOnly: WorkspaceAccess = {
    ...adminWithSettings,
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  let catalogRequests = 0;
  await page.route(`${catalogPath}**`, (route) => {
    catalogRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  let currentPayload = statusPayload(serverAdminOnly);
  await page.route(gitlabPath, (route) => route.fulfill({ json: currentPayload }));

  await page.goto("/gitlab");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const settingsRegion = page.getByRole("region", { name: "Emergency-change settings" });
  await expect(settingsRegion).toBeVisible();
  await expect(settingsRegion.getByRole("button")).toHaveCount(0);
  expect(catalogRequests).toBe(0);

  // Server status keeps only read-only test access (revoking workspace_administration and test_settings).
  await page.unroute(`${catalogPath}**`);
  await mockCatalogAndRules(page, adminWithSettings);
  const serverReadOnlyTests: WorkspaceAccess = {
    ...adminWithSettings,
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  currentPayload = statusPayload(serverReadOnlyTests);

  await page.reload();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(settingsRegion.getByRole("row").filter({ hasText: "Emergency change label" })).toContainText(/not set yet/i);
  await expect(settingsRegion.getByRole("button")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run again|Run now|Enable schedule|GitLab connection actions|Record retrospective approval/ })).toHaveCount(0);
  const projectsTable = page.getByRole("table", { name: "GitLab projects" });
  await expect(projectsTable.getByRole("button")).toHaveCount(0);
});

test("renders plain-English failure messages instead of raw machine tokens such as run_budget_reached", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);

  const budgetFailureRun = runSummary({
    complete: false,
    failure: "run_budget_reached",
  });

  await page.route(gitlabPath, (route) => route.fulfill({
    json: statusPayload(adminWithSettings, {
      latestRun: budgetFailureRun,
    }),
  }));
  await page.route(`${gitlabPath}/runs`, (route) => route.fulfill({
    json: budgetFailureRun,
  }));

  await page.goto("/gitlab");

  // Alert banner translates `run_budget_reached` into human-readable text.
  const failureBanner = page.getByRole("main").getByRole("alert");
  await expect(failureBanner).toBeVisible();
  await expect(failureBanner).toContainText(/time limit|next run/i);
  await expect(failureBanner).not.toContainText("run_budget_reached");

  // Manual run returning `failure: "run_budget_reached"` also translates the failure toast.
  await page.getByRole("button", { name: "Run again" }).click();
  const toastRegion = notifications(page);
  await expect(toastRegion).toContainText(/time limit|next run/i);
  await expect(toastRegion).not.toContainText("run_budget_reached");
});

test("omits server environment variable names across connected mode, verify drawer, and token error states", async ({ page }) => {
  await mockSession(page, adminWithSettings);
  await mockCatalogAndRules(page, adminWithSettings);

  let current = statusPayload(adminWithSettings, {
    health: "revoked",
    healthReason: null,
    latestRun: null,
  });
  const connectErrorCodes = [
    "gitlab_token_scope_must_be_read_api_only",
    "gitlab_token_file_unreadable",
    "gitlab_token_refused",
  ] as const;
  let connectAttempt = 0;

  await page.route(gitlabPath, (route) => route.fulfill({ json: current }));
  await page.route(`${gitlabPath}/connect`, (route) => {
    const code = connectErrorCodes[Math.min(connectAttempt, connectErrorCodes.length - 1)]!;
    connectAttempt += 1;
    return route.fulfill({ status: 409, json: { error: code } });
  });

  await page.goto("/gitlab");
  const main = page.getByRole("main");
  await expect(main.getByRole("region", { name: "Access" })).toBeVisible();
  await expect(main.getByRole("status").filter({ hasText: /token/i })).toBeVisible();
  await expect(main).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);

  // Token-refused run failure banner also avoids naming server environment variables.
  current = statusPayload(adminWithSettings, {
    health: "revoked",
    latestRun: runSummary({ complete: false, failure: "gitlab_token_refused" }),
  });
  await page.reload();
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(main).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);

  // Verify connection drawer and every token error response keep plain operator language.
  await page.getByRole("button", { name: "GitLab connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Verify GitLab connection" });
  await expect(drawer).toBeVisible();
  await expect(drawer).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);

  const drawerAlert = drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  for (let index = 0; index < connectErrorCodes.length; index += 1) {
    await drawer.getByRole("button", { name: "Verify connection" }).click();
    await expect(drawerAlert).toBeVisible();
    await expect(drawer).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);
    await expect(drawer).not.toContainText(connectErrorCodes[index]!);
  }
  expect(connectAttempt).toBe(connectErrorCodes.length);
});

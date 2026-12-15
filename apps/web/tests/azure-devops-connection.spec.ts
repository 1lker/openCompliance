import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  AzureDevopsConnectionView,
  AzureDevopsPrReceipt,
  AzureDevopsRepository,
  AzureDevopsRun,
} from "../src/azure-devops-connection/transport";
import type { TestRuleDetail } from "../src/test-catalog/transport";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

const API_PATH = "**/api/connectors/azure-devops";
const RULE_PATH = "**/api/test-catalog/ado-merged-pr-approved";
const FINISHED_AT = "2026-12-07T09:00:00Z";
const NEXT_RUN_AT = "2026-12-08T09:00:00Z";

const REPO_PAYMENTS = "11111111-1111-4111-8111-111111111111";
const REPO_SANDBOX = "22222222-2222-4222-8222-222222222222";
const APPROVER_GUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TENANT_GUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const CLIENT_GUID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

const administrator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const adminWithoutTestSettings: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "devon-patel",
  role: "operator",
  presets: ["administrator", "control_owner"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
  ],
};

const adminOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "nina-kim",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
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
    { capability: "test_settings", reach: "workspace" },
  ],
};

const contributor: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "sam-carter",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};

const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" };
const participant: WorkspaceAccess = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" };
const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "tessa-cole", role: "tester" };

const SCOPES = [
  { scope: "vso.code", purpose: "Read repositories, completed pull requests and branch policy configurations." },
  { scope: "vso.project", purpose: "List organisation projects and read project visibility." },
  { scope: "vso.graph", purpose: "List groups and memberships for Project Collection Administrators." },
  { scope: "vso.auditlog", purpose: "Query the organisation audit log." },
  { scope: "vso.advsec", purpose: "Read GitHub Advanced Security enablement and alerts." },
];

const AUDIT_STREAM_RULE_ID = "azure-devops-auditing-and-stream-protection";

/** The checks the API lists on the connection, in the order the collector runs them. */
const TESTS = [
  { ruleId: "ado-merged-pr-approved", title: "Completed pull requests approved" },
  { ruleId: "ado-min-reviewers-policy", title: "Minimum reviewers policy enforced" },
  { ruleId: "ado-creator-vote-not-counted", title: "Pull request creators cannot approve own changes" },
  { ruleId: "ado-auditing-on", title: "Organisation auditing enabled" },
  { ruleId: "ado-collection-admins-approved", title: "Project Collection Administrators approved" },
  { ruleId: "ado-users-linked-to-current-people", title: "Users linked to current people" },
  { ruleId: "ado-public-projects-approved", title: "Public projects approved" },
  { ruleId: "ado-in-scope-repositories-covered", title: "In-scope repositories covered" },
  { ruleId: "ado-advsec-scanning-enabled", title: "Advanced Security scanning enabled" },
  { ruleId: "ado-advsec-critical-high-within-sla", title: "Critical and high Advanced Security alerts within SLA" },
  { ruleId: "ado-advsec-secret-alerts-resolved", title: "Advanced Security secret alerts resolved in time" },
  { ruleId: AUDIT_STREAM_RULE_ID, title: "Organisation auditing and audit stream protection" },
];

function makeRepo(overrides: Partial<AzureDevopsRepository> & Pick<AzureDevopsRepository, "repositoryId" | "name">): AzureDevopsRepository {
  return {
    projectId: "proj-core",
    projectName: "Core",
    webUrl: "https://dev.azure.com/northwind/Core/_git/payments-api",
    defaultBranch: "refs/heads/main",
    productionBranch: null,
    decision: null,
    outOfScopeReason: null,
    decidedName: null,
    decidedAt: null,
    accessible: true,
    isDisabled: false,
    isInMaintenance: false,
    isFork: false,
    lastSeenAt: FINISHED_AT,
    ...overrides,
  };
}

function makeEmergencyPr(overrides: Partial<AzureDevopsPrReceipt> = {}): AzureDevopsPrReceipt {
  return {
    pullRequestId: 42,
    repositoryId: REPO_PAYMENTS,
    repositoryName: "Core/payments-api",
    status: "completed",
    targetRefName: "refs/heads/main",
    closedDate: "2026-12-07T08:00:00Z",
    createdById: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    createdByUniqueName: "author@northwind.example",
    labelsRead: true,
    labels: ["emergency"],
    emergencyLabelMatched: "emergency",
    retrospectiveApprovalDays: 3,
    retrospectiveDeadline: "2026-12-10T08:00:00Z",
    retrospectiveApproval: null,
    reviewersPresent: true,
    reviewers: [],
    verdict: "emergency_inside_window",
    outcome: "insufficient_evidence",
    ...overrides,
  };
}

function makeRun(overrides: Partial<AzureDevopsRun> = {}): AzureDevopsRun {
  return {
    id: 12,
    organization: "northwind",
    trigger: "manual",
    startedAt: "2026-12-07T08:59:00Z",
    finishedAt: FINISHED_AT,
    complete: true,
    failure: null,
    checks: [
      {
        checkId: "chk-ado-pr-1",
        ruleId: "ado-merged-pr-approved",
        targetId: REPO_PAYMENTS,
        targetName: "Core/payments-api",
        outcome: "insufficient_evidence",
        coverage: "complete",
      },
      {
        checkId: "chk-ado-audit-1",
        ruleId: "ado-auditing-on",
        targetId: "northwind",
        targetName: "northwind",
        outcome: "passed",
        coverage: "complete",
      },
    ],
    receipt: {
      organization: "northwind",
      startedAt: "2026-12-07T08:59:00Z",
      finishedAt: FINISHED_AT,
      prReceipts: [makeEmergencyPr()],
      entries: [],
    },
    ...overrides,
  };
}

function makeView(
  access: WorkspaceAccess = administrator,
  overrides: Partial<AzureDevopsConnectionView> = {},
): AzureDevopsConnectionView {
  const repositories: AzureDevopsRepository[] = overrides.repositories ?? [
    makeRepo({
      repositoryId: REPO_PAYMENTS,
      name: "payments-api",
      decision: "selected",
      productionBranch: "refs/heads/main",
      decidedAt: "2026-12-06T12:00:00Z",
    }),
    makeRepo({
      repositoryId: REPO_SANDBOX,
      projectId: "proj-labs",
      projectName: "Labs",
      name: "scratchpad",
      decision: null,
      productionBranch: null,
    }),
  ];
  return {
    access,
    configured: true,
    configuredAuthKind: "entra_client_secret",
    connection: {
      organization: "northwind",
      authKind: "entra_client_secret",
      tenantId: TENANT_GUID,
      clientId: CLIENT_GUID,
      auditingPolicyConfirmed: null,
      schedule: { enabled: true, intervalHours: 24 },
      nextRunAt: NEXT_RUN_AT,
      running: false,
      disconnected: false,
      disconnectedAt: null,
      connectedAt: "2026-12-06T10:00:00Z",
      connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    },
    health: "verified",
    scopes: SCOPES,
    tests: TESTS,
    repositories,
    notCovered: [
      {
        repositoryId: REPO_SANDBOX,
        fullName: "Labs/scratchpad",
        reasons: ["undecided"],
      },
    ],
    latestRun: makeRun(),
    ...overrides,
  };
}

function makeEmergencyRuleDetail(
  access: WorkspaceAccess = administrator,
  overrides: {
    emergencyLabel?: TestRuleDetail["settings"][number]["current"];
    retroDays?: TestRuleDetail["settings"][number]["current"];
  } = {},
): TestRuleDetail {
  return {
    access,
    entry: {
      ruleId: "ado-merged-pr-approved",
      provider: "azure_devops",
      title: "Completed pull requests approved",
      state: "run",
      connectorHealth: "verified",
      cadence: { kind: "scheduled", intervalHours: 24 },
      scopes: [],
      permissions: ["vso.code"],
      requirements: [],
      resourceScope: "Completed pull requests into the production branch.",
      howToFix: "Configure branch policies and emergency-change settings.",
      version: "ado-merged-pr-approved@1",
      versions: [],
    },
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
    runs: [],
    nextAfter: null,
    settings: [
      {
        key: "emergency_label",
        label: "Emergency change label",
        description: "Pull request label marking an emergency change requiring retrospective approval.",
        kind: "label",
        control: "label",
        nameHint: "Azure DevOps pull request label name",
        current: overrides.emergencyLabel ?? { state: "unset" },
        default: null,
        setBy: null,
        setAt: null,
      },
      {
        key: "retrospective_approval_days",
        label: "Days for retrospective approval",
        description: "Days after an emergency pull request is completed to record retrospective approval.",
        kind: "days",
        control: "days",
        nameHint: "",
        current: overrides.retroDays ?? { state: "unset" },
        default: null,
        setBy: null,
        setAt: null,
      },
    ],
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

test("unconfigured server shows NotSetUp with no connect, run, schedule or disconnect actions", async ({ page }) => {
  await mockSession(page, administrator);
  let ruleReads = 0;
  await page.route(RULE_PATH, (route) => {
    ruleReads += 1;
    return route.fulfill({ json: makeEmergencyRuleDetail() });
  });
  await page.route(API_PATH, (route) =>
    route.fulfill({
      json: makeView(administrator, {
        configured: false,
        configuredAuthKind: null,
        connection: null,
        health: "not_configured",
        repositories: [],
        notCovered: [],
        latestRun: null,
      }),
    }),
  );

  await page.goto("/azure-devops");
  const group = page.getByRole("group", { name: "Azure DevOps" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /Connect Azure DevOps|Run (now|again)|Enable schedule|Disconnect/i })).toHaveCount(0);
  expect(ruleReads).toBe(0);
});

test("connects via server-configured Entra credentials with no secret fields in the browser form and sends exact payload", async ({ page }) => {
  await mockSession(page, administrator);
  let current = makeView(administrator, {
    connection: null,
    health: "not_configured",
    repositories: [],
    notCovered: [],
    latestRun: null,
  });
  const connectPayloads: Record<string, unknown>[] = [];

  await page.route(API_PATH, (route) => route.fulfill({ json: current }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPayloads.push(body);
    current = makeView(administrator, {
      connection: {
        organization: String(body.organization),
        authKind: "entra_client_secret",
        tenantId: String(body.tenantId),
        clientId: String(body.clientId),
        auditingPolicyConfirmed: (body.auditingPolicyConfirmed as string | null) ?? null,
        schedule: body.scheduleEnabled ? { enabled: true, intervalHours: Number(body.intervalHours) } : null,
        nextRunAt: body.scheduleEnabled ? NEXT_RUN_AT : null,
        running: false,
        disconnected: false,
        disconnectedAt: null,
        connectedAt: FINISHED_AT,
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      latestRun: null,
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Connect Azure DevOps" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect Azure DevOps" });
  await expect(drawer).toBeVisible();

  // Credentials come from server secret files or managed identity; zero password/secret inputs exist.
  await expect(drawer.locator('input[type="password"]')).toHaveCount(0);
  await expect(drawer.getByLabel(/secret|token|pat|password/i)).toHaveCount(0);

  await drawer.getByLabel("Organisation", { exact: true }).fill("northwind");
  await drawer.getByLabel("Microsoft Entra tenant ID").fill(TENANT_GUID);
  await drawer.getByLabel("Microsoft Entra application (client) ID").fill(CLIENT_GUID);
  await drawer.getByRole("checkbox", { name: /Enable scheduled collection/i }).check();
  await drawer.getByLabel("Interval (hours)").fill("12");
  await drawer.getByRole("button", { name: "Connect and verify" }).click();

  await expect(drawer).toBeHidden();
  expect(connectPayloads).toEqual([{
    organization: "northwind",
    tenantId: TENANT_GUID,
    clientId: CLIENT_GUID,
    scheduleEnabled: true,
    intervalHours: 12,
  }]);
  // No unknown fields like workspaceId or memberId (API enforces deny_unknown_fields).
  expect(connectPayloads[0]).not.toHaveProperty("workspaceId");
  expect(connectPayloads[0]).not.toHaveProperty("memberId");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("northwind");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 12 hours");
});

test("managed identity connect form hides tenant and client ID fields and omits them from payload", async ({ page }) => {
  await mockSession(page, administrator);
  let current = makeView(administrator, {
    configuredAuthKind: "entra_managed_identity",
    connection: null,
    health: "not_configured",
    repositories: [],
    notCovered: [],
    latestRun: null,
  });
  const connectPayloads: Record<string, unknown>[] = [];

  await page.route(API_PATH, (route) => route.fulfill({ json: current }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPayloads.push(body);
    current = makeView(administrator, {
      configuredAuthKind: "entra_managed_identity",
      connection: {
        organization: String(body.organization),
        authKind: "entra_managed_identity",
        tenantId: null,
        clientId: null,
        auditingPolicyConfirmed: null,
        schedule: null,
        nextRunAt: null,
        running: false,
        disconnected: false,
        disconnectedAt: null,
        connectedAt: FINISHED_AT,
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      latestRun: null,
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Connect Azure DevOps" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect Azure DevOps" });
  await expect(drawer.getByLabel("Microsoft Entra tenant ID")).toHaveCount(0);
  await expect(drawer.getByLabel("Microsoft Entra application (client) ID")).toHaveCount(0);

  await drawer.getByLabel("Organisation", { exact: true }).fill("northwind");
  await drawer.getByRole("button", { name: "Connect and verify" }).click();
  await expect(drawer).toBeHidden();

  expect(connectPayloads).toEqual([{
    organization: "northwind",
    scheduleEnabled: false,
  }]);
  expect(connectPayloads[0]).not.toHaveProperty("tenantId");
  expect(connectPayloads[0]).not.toHaveProperty("clientId");
});

test("409 different_organization_connected conflict names both organisations without exposing raw API code", async ({ page }) => {
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView() }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/connect`, (route) =>
    route.fulfill({
      status: 409,
      json: {
        error: "different_organization_connected",
        message: "Workspace is already connected to Azure DevOps organisation 'northwind'; disconnect it before connecting 'fabrikam'.",
        connectedOrganization: "northwind",
        requestedOrganization: "fabrikam",
      },
    }),
  );

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Azure DevOps connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify or change connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Verify or change connection" });
  await drawer.getByLabel("Organisation", { exact: true }).fill("fabrikam");
  await drawer.getByRole("button", { name: "Verify and save" }).click();

  await expect(drawer).toBeVisible();
  const alert = drawer.getByRole("alert");
  await expect(alert).toContainText("northwind");
  await expect(alert).toContainText("fabrikam");
  await expect(drawer.getByText("different_organization_connected")).toHaveCount(0);
});

test("Run now starts a run with empty POST body and handles 409 run-in-progress and collection_paused", async ({ page }) => {
  await mockSession(page, administrator);
  let current = makeView(administrator, { latestRun: null });
  const runRequests: { method: string; postData: string | null }[] = [];
  let mode: "ok" | "in_progress" | "paused" = "ok";

  await page.route(API_PATH, (route) => route.fulfill({ json: current }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/runs`, (route) => {
    runRequests.push({ method: route.request().method(), postData: route.request().postData() });
    if (mode === "in_progress") {
      return route.fulfill({ status: 409, json: { error: "azure_devops_run_in_progress" } });
    }
    if (mode === "paused") {
      return route.fulfill({ status: 409, json: { error: "collection_paused" } });
    }
    current = makeView(administrator, {
      latestRun: null,
      connection: { ...current.connection!, running: true },
    });
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText("Run started")).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(runRequests).toEqual([{ method: "POST", postData: null }]);

  // 409 run already in progress
  current = makeView(administrator, { latestRun: makeRun() });
  mode = "in_progress";
  await page.reload();
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(page.getByText("azure_devops_run_in_progress")).toHaveCount(0);

  // 409 collection paused
  mode = "paused";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/paused/i);
  await expect(page.getByText("collection_paused")).toHaveCount(0);
});

test("edits schedule, updates auditing policy confirmation, and disconnects via confirmation dialog", async ({ page }) => {
  await mockSession(page, administrator);
  let current = makeView();
  const scheduleBodies: Record<string, unknown>[] = [];
  let disconnectCalls = 0;

  await page.route(API_PATH, (route) => route.fulfill({ json: current }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/schedule`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    scheduleBodies.push(body);
    current = makeView(administrator, {
      connection: {
        ...current.connection!,
        schedule: { enabled: Boolean(body.enabled), intervalHours: Number(body.intervalHours) },
        nextRunAt: body.enabled ? NEXT_RUN_AT : null,
        auditingPolicyConfirmed: "auditingPolicyConfirmed" in body
          ? (body.auditingPolicyConfirmed as string | null)
          : current.connection!.auditingPolicyConfirmed,
      },
    });
    return route.fulfill({ json: current });
  });
  await page.route(`${API_PATH}/disconnect`, (route) => {
    disconnectCalls += 1;
    expect(route.request().postData()).toBeNull();
    current = makeView(administrator, {
      health: "not_configured",
      connection: {
        ...current.connection!,
        disconnected: true,
        disconnectedAt: FINISHED_AT,
        nextRunAt: null,
        schedule: { enabled: false, intervalHours: 24 },
      },
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/azure-devops");

  // Edit schedule
  await page.getByRole("button", { name: "Azure DevOps connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await scheduleDialog.getByLabel("Interval (hours)").fill("6");
  await scheduleDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(scheduleDialog).toBeHidden();
  expect(scheduleBodies[0]).toEqual({ intervalHours: 6, enabled: true });

  // Auditing policy confirmation
  await page.getByRole("button", { name: "Azure DevOps connection actions" }).click();
  await page.getByRole("menuitem", { name: "Auditing policy confirmation" }).click();
  const auditDialog = page.getByRole("dialog", { name: "Organisation auditing confirmation" });
  await auditDialog.getByRole("checkbox").check();
  await auditDialog.getByRole("button", { name: "Save confirmation" }).click();
  await expect(auditDialog).toBeHidden();
  expect(scheduleBodies[1]).toEqual({ enabled: true, intervalHours: 6, auditingPolicyConfirmed: "off" });

  // Disconnect via MoreMenu -> AlertDialog
  await page.getByRole("button", { name: "Azure DevOps connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect Azure DevOps?" });
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();
  expect(disconnectCalls).toBe(1);
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Record retrospective approval" })).toHaveCount(0);
});

test("records repository scope decisions (selected with production branch and out_of_scope with reason) and handles 409 disconnected", async ({ page }) => {
  await mockSession(page, administrator);
  let current = makeView();
  const decisionPosts: { url: string; body: Record<string, unknown> }[] = [];
  let failDisconnected = false;

  await page.route(API_PATH, (route) => route.fulfill({ json: current }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/repositories/*`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    decisionPosts.push({ url: route.request().url(), body });
    if (failDisconnected) {
      return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
    }
    const repoId = route.request().url().split("/").pop() ?? "";
    const existing = current.repositories.find((repo) => repo.repositoryId === repoId)!;
    const updated: AzureDevopsRepository = {
      ...existing,
      decision: body.decision as string,
      productionBranch: body.decision === "selected" ? `refs/heads/${String(body.productionBranch)}` : null,
      outOfScopeReason: body.decision === "out_of_scope" ? String(body.reason) : null,
      decidedAt: FINISHED_AT,
    };
    current = makeView(administrator, {
      repositories: current.repositories.map((repo) => (repo.repositoryId === repoId ? updated : repo)),
      notCovered: current.notCovered.filter((item) => item.repositoryId !== repoId),
    });
    return route.fulfill({ json: updated });
  });

  await page.goto("/azure-devops");
  const repoTable = page.getByRole("table", { name: "Azure DevOps repositories" });
  await expect(repoTable).toContainText("Core/payments-api");
  await expect(repoTable).toContainText("Labs/scratchpad");

  // Select Labs/scratchpad with production branch "release"
  await page.getByRole("button", { name: "Repository actions for Labs/scratchpad" }).click();
  await page.getByRole("menuitem", { name: "Decide repository" }).click();
  const drawer = page.getByRole("dialog", { name: "Decide repository" });
  await drawer.getByRole("radio", { name: /Select this repository/i }).check();
  await drawer.getByLabel("Production branch").fill("release");
  await drawer.getByRole("button", { name: "Select repository" }).click();
  await expect(drawer).toBeHidden();
  expect(decisionPosts[0]?.url).toMatch(new RegExp(`/api/connectors/azure-devops/repositories/${REPO_SANDBOX}$`));
  expect(decisionPosts[0]?.body).toEqual({ decision: "selected", productionBranch: "release" });

  // Mark Labs/scratchpad out of scope with reason
  await page.getByRole("button", { name: "Repository actions for Labs/scratchpad" }).click();
  await page.getByRole("menuitem", { name: "Change decision" }).click();
  await drawer.getByRole("radio", { name: /Mark out of scope/i }).check();
  await drawer.getByLabel("Reason").fill("Experimental sandbox with no production deployment");
  await drawer.getByRole("button", { name: "Mark out of scope" }).click();
  await expect(drawer).toBeHidden();
  expect(decisionPosts[1]?.body).toEqual({
    decision: "out_of_scope",
    reason: "Experimental sandbox with no production deployment",
  });

  // 409 connector_disconnected keeps drawer open with error banner
  failDisconnected = true;
  await page.getByRole("button", { name: "Repository actions for Core/payments-api" }).click();
  await page.getByRole("menuitem", { name: "Change decision" }).click();
  await drawer.getByLabel("Production branch").fill("production");
  await drawer.getByRole("button", { name: "Select repository" }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("alert")).toContainText(/disconnected/i);
  await expect(drawer.getByText("connector_disconnected")).toHaveCount(0);
});

test("shows unset emergency-change settings as 'Not set yet' (never a default) and updates/clears them via test-catalog API", async ({ page }) => {
  await mockSession(page, administrator);
  let ruleDetail = makeEmergencyRuleDetail();
  const settingPuts: { url: string; body: Record<string, unknown> }[] = [];

  await page.route(API_PATH, (route) => route.fulfill({ json: makeView() }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: ruleDetail }));
  await page.route(`${RULE_PATH}/settings/*`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const key = route.request().url().split("/").pop() ?? "";
    settingPuts.push({ url: route.request().url(), body });
    const nextSettings = ruleDetail.settings.map((setting) => {
      if (setting.key !== key) return setting;
      if (body.state === "cleared") {
        return { ...setting, current: { state: "unset" as const }, setBy: null, setAt: null };
      }
      return {
        ...setting,
        current: { state: "operator" as const, value: body.value as never },
        setBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
        setAt: FINISHED_AT,
      };
    });
    ruleDetail = { ...ruleDetail, settings: nextSettings };
    return route.fulfill({ json: { ruleId: "ado-merged-pr-approved", settings: nextSettings } });
  });

  await page.goto("/azure-devops");
  const settingsTable = page.getByRole("table", { name: "Emergency change settings" });
  const labelRow = settingsTable.getByRole("row").filter({ hasText: "Emergency change label" });
  const daysRow = settingsTable.getByRole("row").filter({ hasText: "Days for retrospective approval" });

  // Unset state is explicitly "Not set yet", never a fabricated default.
  await expect(labelRow).toContainText(/not set yet/i);
  await expect(daysRow).toContainText(/not set yet/i);

  // Set emergency_label
  await labelRow.getByRole("button", { name: "More actions for emergency change label" }).click();
  await page.getByRole("menuitem", { name: "Change emergency change label" }).click();
  const labelDialog = page.getByRole("dialog", { name: "Change emergency change label" });
  await labelDialog.getByLabel("Label").fill("emergency-hotfix");
  await labelDialog.getByRole("button", { name: "Save setting" }).click();
  await expect(labelDialog).toBeHidden();
  await expect(labelRow).toContainText("emergency-hotfix");
  expect(settingPuts[0]?.url).toMatch(/\/api\/test-catalog\/ado-merged-pr-approved\/settings\/emergency_label$/);
  expect(settingPuts[0]?.body).toEqual({
    state: "operator",
    value: { kind: "label", label: "emergency-hotfix" },
  });

  // Set retrospective_approval_days
  await daysRow.getByRole("button", { name: "More actions for days for retrospective approval" }).click();
  await page.getByRole("menuitem", { name: "Change days for retrospective approval" }).click();
  const daysDialog = page.getByRole("dialog", { name: "Change days for retrospective approval" });
  await daysDialog.getByLabel("Days").fill("5");
  await daysDialog.getByRole("button", { name: "Save setting" }).click();
  await expect(daysDialog).toBeHidden();
  await expect(daysRow).toContainText("5 days");
  expect(settingPuts[1]?.url).toMatch(/\/api\/test-catalog\/ado-merged-pr-approved\/settings\/retrospective_approval_days$/);
  expect(settingPuts[1]?.body).toEqual({
    state: "operator",
    value: { kind: "days", days: 5 },
  });

  // Clear emergency_label back to "Not set yet"
  await labelRow.getByRole("button", { name: "More actions for emergency change label" }).click();
  await page.getByRole("menuitem", { name: "Clear setting" }).click();
  await expect(labelRow).toContainText(/not set yet/i);
  expect(settingPuts[2]?.body).toEqual({ state: "cleared" });
});

test("records retrospective approval from emergency PR row and surfaces 400 approver rejection naming the rejected ID", async ({ page }) => {
  await mockSession(page, administrator);
  const current = makeView();
  const approvalBodies: Record<string, unknown>[] = [];
  let rejectApprover = true;

  await page.route(API_PATH, (route) => route.fulfill({ json: current }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/retrospective-approvals`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    approvalBodies.push(body);
    if (rejectApprover) {
      return route.fulfill({
        status: 400,
        json: {
          error: "self_approval_not_allowed",
          approverId: String(body.approverAdoId),
          message: `Retrospective approver ID '${String(body.approverAdoId)}' cannot approve pull request #42 because it matches the pull request author.`,
        },
      });
    }
    return route.fulfill({
      status: 201,
      json: {
        approverMemberId: administrator.memberId,
        approverAdoId: String(body.approverAdoId),
        approvedAt: FINISHED_AT,
        reason: String(body.reason),
      },
    });
  });

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Retrospective approval actions for pull request #42" }).click();
  await page.getByRole("menuitem", { name: "Record retrospective approval" }).click();
  const drawer = page.getByRole("dialog", { name: "Record retrospective approval" });
  await expect(drawer.getByLabel("Pull request number")).toHaveValue("42");

  // First attempt rejected with 400 self_approval_not_allowed
  await drawer.getByLabel("Azure DevOps identity (GUID or email)").fill("author@northwind.example");
  await drawer.getByLabel("Reason").fill("Incident mitigation hotfix reviewed post-deploy");
  await drawer.getByRole("button", { name: "Record approval" }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("author@northwind.example");

  // Second attempt with independent approver succeeds with 201
  rejectApprover = false;
  await drawer.getByLabel("Azure DevOps identity (GUID or email)").fill(APPROVER_GUID);
  await drawer.getByRole("button", { name: "Record approval" }).click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page).getByText("Retrospective approval recorded")).toBeVisible();
  expect(approvalBodies[1]).toEqual({
    repositoryId: REPO_PAYMENTS,
    pullRequestId: 42,
    approverAdoId: APPROVER_GUID,
    reason: "Incident mitigation hotfix reviewed post-deploy",
  });
});

test("handles 401 session expiry, 403 refusal, and 404 unavailable cleanly", async ({ page }) => {
  // 404 on initial connection read (e.g. public demo)
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/azure-devops");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: /Connect Azure DevOps|Run (now|again)|Enable schedule/i })).toHaveCount(0);

  // 401 on mutation routes back to sign-in and clears connection content
  await page.unrouteAll();
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView() }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);

  // 403 on mutation triggers session revalidation and removes disallowed view
  await page.unrouteAll();
  let sessionRole: WorkspaceAccess = administrator;
  await page.route("**/api/session", (route) => route.fulfill({ json: sessionRole }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView() }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/runs`, (route) => {
    sessionRole = controlOwner;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
});

// Folded all 6 roles lacking workspace_administration (reviewer, participant, tester, control_owner, compliance_manager, contributor).
test("role without workspace_administration (reviewer) sees View unavailable, makes zero API reads, and sees no controls", async ({ page }) => {
  for (const denied of [reviewer, participant, tester, controlOwner, complianceManager, contributor]) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page, denied);
    let adoReads = 0;
    let ruleReads = 0;
    await page.route(`${API_PATH}**`, (route) => {
      adoReads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.route(`${RULE_PATH}**`, (route) => {
      ruleReads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/azure-devops");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /Connect Azure DevOps|Run (now|again)|Enable schedule|Disconnect|Record retrospective approval/i })).toHaveCount(0);
    expect(adoReads).toBe(0);
    expect(ruleReads).toBe(0);
  }
});

test("member with workspace_administration but without test_settings sees emergency settings read-only with no edit controls", async ({ page }) => {
  await mockSession(page, adminWithoutTestSettings);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView(adminWithoutTestSettings) }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail(adminWithoutTestSettings) }));

  await page.goto("/azure-devops");
  const settingsTable = page.getByRole("table", { name: "Emergency change settings" });
  await expect(settingsTable).toContainText(/not set yet/i);
  await expect(settingsTable.getByRole("button", { name: /More actions for/i })).toHaveCount(0);
});

test("member with workspace_administration only (no test_settings or contribution) makes zero test-catalog reads and sees no emergency-setting edit controls", async ({ page }) => {
  await mockSession(page, adminOnly);
  let ruleReads = 0;
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView(adminOnly) }));
  await page.route(`${RULE_PATH}**`, (route) => {
    ruleReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/azure-devops");
  await expect(page.getByRole("region", { name: "Emergency changes" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Emergency change settings" })).toHaveCount(0);
  expect(ruleReads).toBe(0);
});

test("narrows capabilities when the connection payload is narrower than the session", async ({ page }) => {
  // Server removes test_settings:workspace while keeping test-read capability: settings render read-only.
  const narrowedReadOnly: WorkspaceAccess = {
    ...administrator,
    presets: ["administrator", "control_owner"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "own_controls" },
    ],
  };
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView(narrowedReadOnly) }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail(narrowedReadOnly) }));

  await page.goto("/azure-devops");
  const settingsTable = page.getByRole("table", { name: "Emergency change settings" });
  await expect(settingsTable).toContainText(/not set yet/i);
  await expect(settingsTable.getByRole("button", { name: /More actions for/i })).toHaveCount(0);

  // Server removes test-read capabilities completely: no test-catalog read and no settings table.
  await page.unrouteAll();
  const narrowedNoTests: WorkspaceAccess = {
    ...administrator,
    presets: ["administrator"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  let ruleReads = 0;
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView(narrowedNoTests) }));
  await page.route(`${RULE_PATH}**`, (route) => {
    ruleReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/azure-devops");
  await expect(page.getByRole("region", { name: "Emergency changes" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Emergency change settings" })).toHaveCount(0);
  expect(ruleReads).toBe(0);

  // Server removes workspace_administration:workspace: admin controls are hidden behind the refusal banner.
  await page.unrouteAll();
  const narrowedNoAdmin: WorkspaceAccess = {
    ...administrator,
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView(narrowedNoAdmin) }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail(narrowedNoAdmin) }));

  await page.goto("/azure-devops");
  await expect(page.getByRole("heading", { level: 2, name: /View unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Run (now|again)|Disconnect|Record retrospective approval/i })).toHaveCount(0);
});

test("retrospective approval row omits raw member ID when Azure DevOps approver ID is absent", async ({ page }) => {
  await mockSession(page, administrator);
  const approvalWithoutAdoId = makeEmergencyPr({
    verdict: "emergency_retro_approved",
    outcome: "passed",
    retrospectiveApproval: {
      approverMemberId: "internal-member-id-8842",
      approverAdoId: null,
      approvedAt: FINISHED_AT,
      reason: "Post-incident review completed by on-call lead",
    },
  });
  await page.route(API_PATH, (route) =>
    route.fulfill({
      json: makeView(administrator, {
        latestRun: makeRun({
          receipt: {
            organization: "northwind",
            startedAt: "2026-12-07T08:59:00Z",
            finishedAt: FINISHED_AT,
            prReceipts: [approvalWithoutAdoId],
            entries: [],
          },
        }),
      }),
    }),
  );
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));

  await page.goto("/azure-devops");
  const prTable = page.getByRole("table", { name: "Emergency pull requests" });
  await expect(prTable).toBeVisible();
  await expect(prTable).toContainText("Post-incident review completed by on-call lead");
  await expect(prTable).not.toContainText(/none recorded/i);
  await expect(prTable).not.toContainText("internal-member-id-8842");
});

test("the connect, decision, approval and setting forms open without a complaint and name what is missing once submitted", async ({ page }) => {
  await mockSession(page, administrator);
  const writes: string[] = [];
  const view = makeView(administrator, { connection: null, health: "not_configured", repositories: [], notCovered: [], latestRun: null });
  await page.route(API_PATH, (route) => route.fulfill({ json: view }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/**`, (route) => {
    if (route.request().method() === "GET") return route.fallback();
    writes.push(route.request().method());
    return route.fulfill({ status: 500, json: { error: "unavailable" } });
  });
  await page.route(`${RULE_PATH}/settings/*`, (route) => {
    if (route.request().method() === "GET") return route.fallback();
    writes.push(route.request().method());
    return route.fulfill({ status: 500, json: { error: "unavailable" } });
  });

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Connect Azure DevOps" }).click();
  const connect = page.getByRole("dialog", { name: "Connect Azure DevOps" });
  const connectButton = connect.getByRole("button", { name: "Connect and verify" });
  await expect(connectButton).toBeEnabled();
  await expect(connect.locator('[aria-invalid="true"]')).toHaveCount(0);

  // A field is judged when the person leaves it, not while it is typed in or before it is reached.
  const organisation = connect.getByLabel("Organisation", { exact: true });
  await organisation.fill("-northwind");
  await expect(organisation).not.toHaveAttribute("aria-invalid", "true");
  await organisation.press("Tab");
  await expect(organisation).toHaveAttribute("aria-invalid", "true");
  await expect(connect.getByLabel("Microsoft Entra tenant ID")).not.toHaveAttribute("aria-invalid", "true");
  await organisation.fill("");

  await connectButton.click();
  await expect(connect.getByLabel("Organisation", { exact: true })).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);
  await connect.getByLabel("Organisation", { exact: true }).fill("northwind");
  await connect.getByLabel("Microsoft Entra tenant ID").fill(TENANT_GUID);
  await expect(connect.getByLabel("Organisation", { exact: true })).not.toHaveAttribute("aria-invalid", "true");
});

test("the repository decision, retrospective approval and emergency setting forms hold back an incomplete submit", async ({ page }) => {
  await mockSession(page, administrator);
  const writes: string[] = [];
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView() }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.route(`${API_PATH}/repositories/*`, (route) => {
    if (route.request().method() === "GET") return route.fallback();
    writes.push(route.request().method());
    return route.fulfill({ status: 500, json: { error: "unavailable" } });
  });
  await page.route(`${API_PATH}/retrospective-approvals`, (route) => {
    if (route.request().method() === "GET") return route.fallback();
    writes.push(route.request().method());
    return route.fulfill({ status: 500, json: { error: "unavailable" } });
  });
  await page.route(`${RULE_PATH}/settings/*`, (route) => {
    if (route.request().method() === "GET") return route.fallback();
    writes.push(route.request().method());
    return route.fulfill({ status: 500, json: { error: "unavailable" } });
  });

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Repository actions for Labs/scratchpad" }).click();
  await page.getByRole("menuitem", { name: "Decide repository" }).click();
  const decide = page.getByRole("dialog", { name: "Decide repository" });
  await expect(decide.getByRole("button", { name: "Save decision" })).toBeEnabled();
  await expect(decide.locator('[aria-invalid="true"]')).toHaveCount(0);
  await decide.getByRole("radio", { name: /Mark out of scope/i }).check();
  await decide.getByRole("button", { name: "Mark out of scope" }).click();
  await expect(decide.getByLabel("Reason")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);
  await decide.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(decide).toBeHidden();

  await page.getByRole("button", { name: "Retrospective approval actions for pull request #42" }).click();
  await page.getByRole("menuitem", { name: "Record retrospective approval" }).click();
  const approval = page.getByRole("dialog", { name: "Record retrospective approval" });
  await expect(approval.getByRole("button", { name: "Record approval" })).toBeEnabled();
  await expect(approval.locator('[aria-invalid="true"]')).toHaveCount(0);
  await approval.getByRole("button", { name: "Record approval" }).click();
  await expect(approval.getByLabel("Azure DevOps identity (GUID or email)")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);
  await approval.getByRole("button", { name: "Cancel" }).click();
  await expect(approval).toBeHidden();

  const daysRow = page.getByRole("table", { name: "Emergency change settings" }).getByRole("row")
    .filter({ hasText: "Days for retrospective approval" });
  await daysRow.getByRole("button", { name: "More actions for days for retrospective approval" }).click();
  await page.getByRole("menuitem", { name: "Change days for retrospective approval" }).click();
  const setting = page.getByRole("dialog", { name: "Change days for retrospective approval" });
  await expect(setting.getByRole("button", { name: "Save setting" })).toBeEnabled();
  await expect(setting.locator('[aria-invalid="true"]')).toHaveCount(0);
  await setting.getByLabel("Days").fill("abc");
  await expect(setting.getByLabel("Days")).not.toHaveAttribute("aria-invalid", "true");
  await setting.getByLabel("Days").press("Tab");
  await expect(setting.getByLabel("Days")).toHaveAttribute("aria-invalid", "true");
  await setting.getByRole("button", { name: "Save setting" }).click();
  await expect(setting.getByLabel("Days")).toHaveAttribute("aria-invalid", "true");
  await expect(setting.getByLabel("Days")).toBeFocused();
  expect(writes).toEqual([]);
});

test("the connection form opens as wide as the repository decision form", async ({ page }) => {
  await mockSession(page, administrator);
  await page.route(API_PATH, (route) => route.fulfill({ json: makeView(administrator) }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  const width = (dialog: ReturnType<Page["getByRole"]>) => dialog.evaluate((node) => Math.round(node.getBoundingClientRect().width));

  await page.goto("/azure-devops");
  await page.getByRole("button", { name: "Repository actions for Labs/scratchpad" }).click();
  await page.getByRole("menuitem", { name: "Decide repository" }).click();
  const decide = page.getByRole("dialog", { name: "Decide repository" });
  await expect(decide).toBeVisible();
  const siblingWidth = await width(decide);
  await decide.getByRole("button", { name: "Cancel" }).click();
  await expect(decide).toHaveCount(0);

  await page.getByRole("button", { name: "Azure DevOps connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify or change connection" }).click();
  const connect = page.getByRole("dialog", { name: "Verify or change connection" });
  await expect(connect).toBeVisible();
  await expect.poll(() => width(connect)).toBe(siblingWidth);
});

test("a long production branch wraps after its separators in its column instead of stacking the repositories", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await mockSession(page, administrator);
  const branch = "release/2026q4/payments_settlement_reconciliation_hotfix_for_the_quarter_close";
  const view = makeView(administrator, {
    repositories: [
      makeRepo({
        repositoryId: REPO_PAYMENTS,
        name: "payments-api",
        decision: "selected",
        productionBranch: `refs/heads/${branch}`,
        decidedAt: "2026-12-06T12:00:00Z",
      }),
    ],
  });
  await page.route(API_PATH, (route) => route.fulfill({ json: view }));
  await page.route(RULE_PATH, (route) => route.fulfill({ json: makeEmergencyRuleDetail() }));
  await page.goto("/azure-devops");

  const repositories = page.getByRole("region", { name: "Repositories" }).getByRole("table");
  await expect(repositories.getByText(branch)).toBeVisible();
  // The register keeps its columns: the branch cell is beside the repository, not under it.
  await expect(repositories.getByRole("columnheader", { name: "Production branch" })).toBeVisible();
  const row = repositories.locator("tbody tr").first();
  expect(await row.locator(":scope > td").evaluateAll((cells) => cells.filter((cell) => cell.getClientRects().length > 0).length))
    .toBeGreaterThanOrEqual(4);
  // Each part of the branch between separators stays on one line.
  const splitParts = await repositories.getByText(branch).evaluate((element) => {
    const text = element.textContent ?? "";
    const split: string[] = [];
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode() as Text | null; node; node = walker.nextNode() as Text | null) {
      for (const match of node.data.matchAll(/[^/.@_-]+/g)) {
        const range = document.createRange();
        range.setStart(node, match.index ?? 0);
        range.setEnd(node, (match.index ?? 0) + match[0].length);
        const lines = new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top)));
        if (lines.size > 1) split.push(match[0]);
      }
    }
    return text ? split : ["(no text)"];
  });
  expect(splitParts).toEqual([]);
});

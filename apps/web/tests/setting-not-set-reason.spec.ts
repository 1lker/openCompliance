import { expect, test, type Page } from "@playwright/test";
import { decodeCheckSource, isCoverageReasons, type Check, type WorkspaceAccess } from "../src/api";
import { readContinuity } from "../src/audit-engagements/continuityTransport";
import { connectionState } from "../src/connectors/connectionState";
import { loadInventory, type Connector } from "../src/connectors/transport";
import type { components } from "../src/generated/schema";
import { readSettingsTests } from "../src/github-connection/testResults";
import { decodeGoogleAdminReceipt, GOOGLE_ADMIN_RULE_VERSION } from "../src/google-workspace/transport";
import { loadJumpcloudConnection } from "../src/jumpcloud-connection/transport";
import type { RipplingConnection } from "../src/rippling-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { azureUnreadScopes, mockConnectorCoverage } from "./support/connectorCoverage";

type Entry = components["schemas"]["TestCatalogEntry"];
type Detail = components["schemas"]["TestRuleDetail"];
type IntuneConnection = components["schemas"]["IntuneConnection"];
type JamfProConnection = components["schemas"]["JamfProConnection"];
type KandjiConnection = components["schemas"]["KandjiConnection"];
type TestCatalog = components["schemas"]["TestCatalog"];

const workspaceAdmin: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const LEAVER_RULE_ID = "google-workspace.leavers-suspended";
const LEAVER_SETTING_LABEL = "Leaver grace days";
const SETTINGS_HREF = `/tests?rule=${LEAVER_RULE_ID}&tab=settings`;

const leaverEntry: Entry = {
  ruleId: LEAVER_RULE_ID,
  title: "Accounts of people who left are suspended",
  provider: "google_workspace",
  version: `${LEAVER_RULE_ID}@1`,
  permissions: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
  resourceScope: "Every person the latest people roster records as having left.",
  cadence: { kind: "on_request" },
  requirements: [],
  howToFix: "Suspend or delete accounts of people who left after the grace window.",
  versions: [{
    version: `${LEAVER_RULE_ID}@1`,
    checks: "Matches people who left against active Google Workspace user accounts.",
    passesWhen: "Every person who left has no active account after the grace days.",
    failsWhen: "A person who left still has an active account after the grace days.",
    insufficientWhen: "Leaver grace days is not set or the roster could not be read.",
  }],
  connectorHealth: "verified",
  state: "run",
  scopes: [{
    targetId: "C0123456",
    targetName: "Google Workspace C0123456",
    result: "insufficient_evidence",
    ruleVersion: `${LEAVER_RULE_ID}@1`,
    versionKnown: true,
    checkId: "google-leavers-unset",
    checkedAt: "2026-12-02T09:05:00Z",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    unsetSettings: [LEAVER_SETTING_LABEL],
    runReason: null,
    lastCompleteRunAt: null,
  }],
};

const leaverCheck: Check = {
  id: "google-leavers-unset",
  title: "Accounts of people who left are suspended",
  description: "Google Workspace accounts of the 1 people who left, from the Rippling roster, in Google Workspace C0123456.",
  repository: "Google Workspace C0123456",
  checkedAt: "2026-12-02T09:05:00Z",
  status: "insufficient_evidence",
  rule: "Every person the people roster records as having left has no Google Workspace account once grace days pass.",
  observations: [{
    id: "obs-gap-grace",
    label: "Evidence gap",
    detail: "Leaver grace days is not set, so 1 person who left is not judged.",
    recordedAt: "2026-12-02T09:05:00Z",
    source: "Open Compliance test settings",
  }],
  source: {
    provider: "google_workspace",
    ruleId: LEAVER_RULE_ID,
    targetName: "Google Workspace C0123456",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    unsetSettings: [LEAVER_SETTING_LABEL],
    health: "verified",
  },
};

const rosterDiffCheck: Check = {
  id: "google-admin-roster",
  title: "Administrator 2-Step Verification",
  description: "Every account in the confirmed Google Workspace administrator roster must have 2SV enrolled and enforced.",
  repository: "Google Workspace C0123456",
  checkedAt: "2026-12-02T09:00:00Z",
  status: "insufficient_evidence",
  rule: "Every administrator in the confirmed roster must have 2-Step Verification enrolled and enforced.",
  observations: [{
    id: "obs-roster-diff",
    label: "Undecided administrator difference",
    detail: "Administrator 102 was discovered and is not yet accepted or excluded.",
    recordedAt: "2026-12-02T09:00:00Z",
    source: "Google Admin SDK Directory API",
  }],
  source: {
    provider: "google_workspace",
    ruleId: "google-workspace.selected-super-admin-2sv",
    targetName: "Google Workspace C0123456",
    coverage: "partial",
    coverageReasons: ["unconfirmed_roster"],
    health: "verified",
  },
};

function leaverDetail(access: WorkspaceAccess): Detail {
  return {
    access,
    entry: leaverEntry,
    runs: [
      {
        checkId: "google-leavers-unset",
        title: leaverEntry.title,
        ruleVersion: leaverEntry.version,
        versionKnown: true,
        targetName: "Google Workspace C0123456",
        pullRequest: null,
        result: "insufficient_evidence",
        checkedAt: "2026-12-02T09:05:00Z",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: [LEAVER_SETTING_LABEL],
      },
      {
        checkId: "google-leavers-earlier",
        title: leaverEntry.title,
        ruleVersion: leaverEntry.version,
        versionKnown: true,
        targetName: "Google Workspace C0123456",
        pullRequest: null,
        result: "insufficient_evidence",
        checkedAt: "2026-12-01T09:05:00Z",
        coverage: "partial",
        coverageReasons: ["unconfirmed_roster"],
      },
    ],
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
    settings: access.role === "operator" ? [{
      key: "leaver_grace_days",
      label: LEAVER_SETTING_LABEL,
      description: "The whole days after a person's end date that the account may still sign in.",
      kind: "days",
      control: "days",
      nameHint: "",
      current: { state: "unset" },
      default: null,
      setBy: null,
      setAt: null,
    }] : [],
  };
}

async function withMockedFetch<T>(responseBody: unknown, run: () => Promise<T>): Promise<T> {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify(responseBody), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })) as typeof fetch;
  try {
    return await run();
  } finally {
    globalThis.fetch = original;
  }
}

async function mockEvidenceSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/checks/*/review", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/checks/*/remediation", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [leaverCheck, rosterDiffCheck] } }));
}

async function mockTestPageSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({
    json: { access, entries: [leaverEntry], unknown: [] },
  }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) => route.fulfill({
    json: { access, rules: [], nextAfter: null, total: 0 },
  }));
  await page.route(`**/api/test-catalog/${LEAVER_RULE_ID}*`, (route) => route.fulfill({
    json: leaverDetail(access),
  }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations).toEqual([]);
}

test("every updated web coverage-reason decoder accepts setting_not_set", async () => {
  // 1. Core API check source decoder
  expect(isCoverageReasons(["setting_not_set"])).toBe(true);
  expect(isCoverageReasons(["not_a_real_reason"])).toBe(false);
  const decodedSource = decodeCheckSource(leaverCheck.source);
  expect(decodedSource.coverageReasons).toEqual(["setting_not_set"]);
  expect(decodedSource.ruleId).toBe(LEAVER_RULE_ID);
  expect(decodedSource.unsetSettings).toEqual([LEAVER_SETTING_LABEL]);

  // 2. Connector inventory decoder + state presentation
  const baseConnector: Connector = {
    provider: "google_workspace",
    collection: "connected",
    health: "degraded",
    healthReason: "setting_not_set",
    resources: ["C0123456"],
    secretReference: { reference: "oauth", source: "setting" },
    previousSecretReference: null,
    rotatedAt: null,
    lastAttemptAt: "2026-12-02T09:05:00Z",
    lastCompleteRunAt: null,
    nextRunAt: null,
    collectedResource: null,
    secretProblem: null,
    lastRunCoverage: "incomplete",
    disconnected: null,
    actions: { validate: true, changeScope: false, rotateSecret: false },
  };
  const inventory = await withMockedFetch(
    { access: complianceManager, connectors: [baseConnector] },
    () => loadInventory(complianceManager, new AbortController().signal),
  );
  expect(inventory[0]?.healthReason).toBe("setting_not_set");
  const settingState = connectionState(baseConnector);
  const rosterState = connectionState({ ...baseConnector, healthReason: "unconfirmed_roster" });
  expect(settingState.detail).not.toBe(rosterState.detail);

  // 3. Engagement continuity decoder
  const continuity = await withMockedFetch({
    access: complianceManager,
    from: "2026-11-01T00:00:00Z",
    until: "2026-12-01T00:00:00Z",
    githubConnected: true,
    uncheckedConnectors: [],
    checks: [{
      source: "github",
      repositoryId: "77",
      repository: "northwind/payments-api",
      gaps: 1,
      intervals: [{
        from: "2026-11-01T00:00:00Z",
        until: "2026-12-01T00:00:00Z",
        state: "incomplete",
        reason: "setting_not_set",
      }],
    }],
  }, () => readContinuity("eng-1", new AbortController().signal));
  expect(continuity.checks[0]?.intervals[0]?.reason).toBe("setting_not_set");

  // 4. Google Workspace admin receipt decoder
  const googleReceipt = decodeGoogleAdminReceipt({
    customerId: "C0123456",
    rosterUserIds: ["101"],
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    sourceErrors: { discovery: null, accounts: null },
    missingScopes: [],
    check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "insufficient_evidence" },
    enrollment: { satisfied: 1, total: 1 },
    enforcement: { satisfied: 1, total: 1 },
    suspendedUserIds: [],
    archivedUserIds: [],
    administrators: [],
    differences: [],
    observations: [],
  });
  expect(googleReceipt.coverageReasons).toEqual(["setting_not_set"]);

  // 5. JumpCloud connection decoder
  const jumpcloudSummary = {
    ruleId: "jumpcloud.leavers-suspended",
    ruleVersion: "jumpcloud.leavers-suspended@1",
    outcome: "insufficient_evidence",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    description: "Waiting on leaver grace days.",
  };
  const jumpcloud = await withMockedFetch({
    configured: true,
    region: "us",
    health: "verified",
    disconnected: false,
    scopes: [],
    connection: null,
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-02T09:00:00Z",
      finishedAt: "2026-12-02T09:05:00Z",
      complete: true,
      failure: null,
      checks: [],
      receipt: {
        receiptVersion: "jumpcloud.receipt@1",
        inputs: {
          orgId: "org-1",
          orgName: "Northwind",
          providerId: null,
          startedAt: "2026-12-02T09:00:00Z",
          observedAt: "2026-12-02T09:05:00Z",
          missingScopes: [],
          organizationError: null,
          administrators: [],
          administratorsError: null,
          users: [],
          usersError: null,
          insightsEventCount: 0,
          insightsError: null,
        },
        assessment: {
          adminMfa: jumpcloudSummary,
          usersMfa: jumpcloudSummary,
          leavers: jumpcloudSummary,
          directoryInsights: jumpcloudSummary,
        },
      },
    },
  }, () => loadJumpcloudConnection(new AbortController().signal));
  expect(jumpcloud.latestRun?.receipt.assessment.leavers.coverageReasons).toEqual(["setting_not_set"]);

  // 6. GitHub settings tests decoder
  const githubTests = await withMockedFetch({
    workspaceId: complianceManager.workspaceId,
    memberId: complianceManager.memberId,
    installationId: "42",
    repositories: [],
    organization: {
      targetId: "org-1",
      name: "northwind",
      tests: [{
        ruleId: "github.default-code-security-configuration",
        title: "Default code security configuration",
        outcome: "insufficient_evidence",
        coverageReasons: ["setting_not_set"],
        missingPermissions: [],
        checkId: "gh-code-sec-1",
        checkedAt: "2026-12-02T09:05:00Z",
      }],
    },
    missingPermissions: [],
    lastRunAt: "2026-12-02T09:05:00Z",
  }, () => readSettingsTests({ workspaceId: complianceManager.workspaceId, memberId: complianceManager.memberId }, new AbortController().signal));
  expect(githubTests.organization?.tests[0]?.coverageReasons).toEqual(["setting_not_set"]);
});

test("run view names the unset setting, stays distinct from unconfirmed_roster, and gates the Settings link by role", { tag: "@matrix" }, async ({ page }) => {
  await mockEvidenceSession(page, complianceManager);
  await page.goto(`/evidence?check=${leaverCheck.id}`);

  const detail = page.locator("#check-detail");
  await expect(detail).toBeVisible();
  const coverageFact = detail.locator("dt", { hasText: /^Coverage$/ }).locator("+ dd");
  await expect(coverageFact).toContainText(LEAVER_SETTING_LABEL);
  const unsetText = (await coverageFact.textContent()) ?? "";
  expect(unsetText.toLowerCase()).not.toContain("roster");

  const settingsLink = coverageFact.locator(`a[href="${SETTINGS_HREF}"]`);
  await expect(settingsLink).toBeVisible();
  await expectAccessible(page);

  // Compare against a real roster difference on the same screen: distinct reason, no Settings link.
  await page.goto(`/evidence?check=${rosterDiffCheck.id}`);
  await expect(detail).toBeVisible();
  const rosterCoverageText = (await coverageFact.textContent()) ?? "";
  expect(rosterCoverageText).not.toBe(unsetText);
  expect(rosterCoverageText.toLowerCase()).toContain("roster");
  await expect(coverageFact.locator('a[href*="tab=settings"]')).toHaveCount(0);

  // Operator without test_settings capability sees the setting name but no Settings link.
  await mockEvidenceSession(page, controlOwner);
  await page.goto(`/evidence?check=${leaverCheck.id}`);
  await expect(coverageFact).toContainText(LEAVER_SETTING_LABEL);
  await expect(coverageFact.locator('a[href*="tab=settings"]')).toHaveCount(0);

  // Reviewer sees the setting name but no Settings link.
  await mockEvidenceSession(page, reviewer);
  await page.goto(`/evidence?check=${leaverCheck.id}`);
  await expect(coverageFact).toContainText(LEAVER_SETTING_LABEL);
  await expect(coverageFact.locator('a[href*="tab=settings"]')).toHaveCount(0);
});

test("test page displays setting_not_set with setting name, keeps earlier unconfirmed_roster distinct, and gates the Settings link", { tag: "@matrix" }, async ({ page }) => {
  await mockTestPageSession(page, complianceManager);
  await page.goto(`/tests?rule=${LEAVER_RULE_ID}`);

  const latestResult = page.locator("dt", { hasText: /^Latest result$/ }).locator("+ dd");
  await expect(latestResult).toContainText(LEAVER_SETTING_LABEL);
  const latestText = (await latestResult.textContent()) ?? "";
  expect(latestText.toLowerCase()).not.toContain("roster");

  // Runs table distinguishes the new setting_not_set run from an earlier unconfirmed_roster run.
  const runsTable = page.getByRole("table", { name: "Runs" });
  const rows = runsTable.locator("tbody tr");
  await expect(rows).toHaveCount(2);
  const newestRowText = (await rows.nth(0).textContent()) ?? "";
  const olderRowText = (await rows.nth(1).textContent()) ?? "";
  expect(newestRowText).toContain(LEAVER_SETTING_LABEL);
  expect(newestRowText.toLowerCase()).not.toContain("roster");
  expect(olderRowText.toLowerCase()).toContain("roster");
  expect(olderRowText).not.toContain(LEAVER_SETTING_LABEL);

  // Operator with test_settings:workspace gets a working link to the Settings tab on Runs and
  // Details tabs, and omits it on the Settings tab (both via tab click and direct ?tab=settings).
  const settingsLink = latestResult.locator(`a[href="${SETTINGS_HREF}"]`);
  await expect(settingsLink).toHaveCount(1);
  await expect(settingsLink).toBeVisible();
  await expectAccessible(page);

  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page).toHaveURL(/tab=details/);
  await expect(settingsLink).toHaveCount(1);

  await settingsLink.click();
  await expect(page).toHaveURL(/tab=settings/);
  await expect(page.getByText(LEAVER_SETTING_LABEL).first()).toBeVisible();
  await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(0);

  await page.goto(`/tests?rule=${LEAVER_RULE_ID}&tab=settings`);
  await expect(latestResult).toContainText(LEAVER_SETTING_LABEL);
  await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(0);

  // Operator without test_settings:workspace sees the setting name, not the Settings link.
  await mockTestPageSession(page, controlOwner);
  await page.goto(`/tests?rule=${LEAVER_RULE_ID}`);
  await expect(latestResult).toContainText(LEAVER_SETTING_LABEL);
  await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(0);

  // Reviewer sees the setting name, not the Settings link.
  await mockTestPageSession(page, reviewer);
  await page.goto(`/tests?rule=${LEAVER_RULE_ID}`);
  await expect(latestResult).toContainText(LEAVER_SETTING_LABEL);
  await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(0);
});

const MULTI_SCOPE_RULE_ID = "github.visibility";
const PUBLIC_REPOS_LABEL = "Approved public repositories";
const MULTI_SCOPE_TARGETS = [
  { targetId: "repo-1", targetName: "northwind/api", checkId: "gh-vis-api" },
  { targetId: "repo-2", targetName: "northwind/web", checkId: "gh-vis-web" },
  { targetId: "repo-3", targetName: "northwind/infra", checkId: "gh-vis-infra" },
] as const;

const multiScopeEntry: Entry = {
  ruleId: MULTI_SCOPE_RULE_ID,
  title: "Public repositories are approved",
  provider: "github",
  version: `${MULTI_SCOPE_RULE_ID}@1`,
  permissions: ["metadata:read"],
  resourceScope: "Every selected GitHub repository.",
  cadence: { kind: "on_request" },
  requirements: [],
  howToFix: "Approve intentional public repositories or make unexpected public repositories private.",
  versions: [{
    version: `${MULTI_SCOPE_RULE_ID}@1`,
    checks: "Checks repository visibility against the approved public repository list.",
    passesWhen: "Every public repository is approved.",
    failsWhen: "A public repository is not approved.",
    insufficientWhen: "Approved public repositories is not set.",
  }],
  connectorHealth: "verified",
  state: "run",
  scopes: MULTI_SCOPE_TARGETS.map(({ targetId, targetName, checkId }) => ({
    targetId,
    targetName,
    result: "insufficient_evidence",
    ruleVersion: `${MULTI_SCOPE_RULE_ID}@1`,
    versionKnown: true,
    checkId,
    checkedAt: "2026-12-05T09:00:00Z",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    unsetSettings: [PUBLIC_REPOS_LABEL],
    runReason: null,
    lastCompleteRunAt: null,
  })),
};

const multiScopeDetail: Detail = {
  access: complianceManager,
  entry: multiScopeEntry,
  runs: MULTI_SCOPE_TARGETS.map(({ targetName, checkId }) => ({
    checkId,
    title: multiScopeEntry.title,
    ruleVersion: multiScopeEntry.version,
    versionKnown: true,
    targetName,
    pullRequest: null,
    result: "insufficient_evidence",
    checkedAt: "2026-12-05T09:00:00Z",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    unsetSettings: [PUBLIC_REPOS_LABEL],
  })),
  controls: [],
  intendedControls: [],
  starterControls: [],
  detachedControls: [],
  settings: [{
    key: "approved_public_repositories",
    label: PUBLIC_REPOS_LABEL,
    description: "Repositories that may remain public.",
    kind: "names",
    control: "names",
    nameHint: "owner/repo",
    current: { state: "unset" },
    default: null,
    setBy: null,
    setAt: null,
  }],
};

const CONNECTOR_FINISHED_AT = "2026-12-05T09:00:00Z";
const CONNECTOR_NEWER_CATALOG_AT = "2026-12-05T10:00:00Z";
const INTUNE_TENANT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const JAMF_SERVER_HOST = "northwind.jamfcloud.com";

function connectorCatalogEntry(params: {
  ruleId: string;
  title: string;
  provider: Entry["provider"];
  targetId: string;
  targetName: string;
  checkId: string;
  checkedAt: string;
  result: "passed" | "failed" | "insufficient_evidence";
  coverage: "complete" | "partial";
  coverageReasons: Entry["scopes"][number]["coverageReasons"];
  unsetSettings?: string[];
}): Entry {
  return {
    ruleId: params.ruleId,
    title: params.title,
    provider: params.provider,
    version: `${params.ruleId}@1`,
    permissions: [],
    resourceScope: "Connected workspace target.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Set the required test settings and run again.",
    versions: [{
      version: `${params.ruleId}@1`,
      checks: params.title,
      passesWhen: "All items in scope pass.",
      failsWhen: "Any item in scope fails.",
      insufficientWhen: "Required settings or data are missing.",
    }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: params.targetId,
      targetName: params.targetName,
      result: params.result,
      ruleVersion: `${params.ruleId}@1`,
      versionKnown: true,
      checkId: params.checkId,
      checkedAt: params.checkedAt,
      coverage: params.coverage,
      coverageReasons: params.coverageReasons,
      ...(params.unsetSettings ? { unsetSettings: params.unsetSettings } : {}),
      runReason: null,
      lastCompleteRunAt: params.coverage === "complete" ? params.checkedAt : null,
    }],
  };
}

test("multi-scope test record renders a single Settings link across all unset scopes", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: complianceManager }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({
    json: { access: complianceManager, entries: [multiScopeEntry], unknown: [] },
  }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) => route.fulfill({
    json: { access: complianceManager, rules: [], nextAfter: null, total: 0 },
  }));
  await page.route(`**/api/test-catalog/${MULTI_SCOPE_RULE_ID}*`, (route) => route.fulfill({
    json: multiScopeDetail,
  }));

  await page.goto(`/tests?rule=${MULTI_SCOPE_RULE_ID}`);
  const latestResult = page.locator("dt", { hasText: /^Latest result$/ }).locator("+ dd");
  for (const { targetName } of MULTI_SCOPE_TARGETS) {
    await expect(latestResult).toContainText(targetName);
  }
  await expect(latestResult).toContainText(PUBLIC_REPOS_LABEL);
  await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(1);

  await page.goto(`/tests?peek=test:${MULTI_SCOPE_RULE_ID}`);
  const peek = page.getByRole("dialog", { name: multiScopeEntry.title });
  const peekLatest = peek.locator("dt", { hasText: /^Latest result$/ }).locator("+ dd");
  for (const { targetName } of MULTI_SCOPE_TARGETS) {
    await expect(peekLatest).toContainText(targetName);
  }
  await expect(peekLatest).toContainText(PUBLIC_REPOS_LABEL);
  await expect(peekLatest.locator('a[href*="tab=settings"]')).toHaveCount(1);
});

test("Rippling tests table names missing settings on both catalog-backed and run-backed rows", async ({ page }) => {
  const ripplingConnection: RipplingConnection = {
    access: workspaceAdmin,
    configured: true,
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    scopes: [
      { scope: "workers.read", purpose: "People roster.", granted: true },
      { scope: "departments.read", purpose: "Departments.", granted: true },
      { scope: "devices.read", purpose: "Managed devices.", granted: true },
    ],
    parameters: { platforms: null, maxDaysSinceMdmSync: 7 },
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-05T08:59:30Z",
      finishedAt: CONNECTOR_FINISHED_AT,
      outcome: "insufficient_evidence",
      failure: null,
      checkId: "check-rippling-disk-encryption",
      assessment: {
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["inScopePlatforms"],
        inScope: 0,
        encrypted: 0,
        notEncrypted: 0,
        undecided: 0,
        devices: [],
      },
    },
    roster: { asOf: CONNECTOR_FINISHED_AT, complete: true, people: [] },
  };
  const catalog: TestCatalog = {
    access: workspaceAdmin,
    entries: [
      connectorCatalogEntry({
        ruleId: "rippling.device-disk-encryption",
        title: "Disk encryption of computers managed through Rippling",
        provider: "rippling",
        targetId: "rippling-company",
        targetName: "Rippling",
        checkId: "check-rippling-disk-encryption",
        checkedAt: CONNECTOR_FINISHED_AT,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Platforms in scope"],
      }),
      connectorCatalogEntry({
        ruleId: LEAVER_RULE_ID,
        title: "Accounts of people who left are suspended",
        provider: "google_workspace",
        targetId: "C0123456",
        targetName: "Google Workspace C0123456",
        checkId: "check-google-leavers",
        checkedAt: "2026-12-05T08:00:00Z",
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: [LEAVER_SETTING_LABEL],
      }),
    ],
    unknown: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: workspaceAdmin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/rippling", (route) => route.fulfill({ json: ripplingConnection }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog }));

  await page.goto("/rippling");
  const table = page.getByRole("table", { name: "Rippling tests" });
  const googleLeaversRow = table.getByRole("row").filter({ hasText: "Accounts of people who left are suspended" });
  const deviceRow = table.getByRole("row").filter({ hasText: "Disk encryption of computers managed through Rippling" });

  await expect(googleLeaversRow).toContainText(LEAVER_SETTING_LABEL);
  await expect(deviceRow).toContainText("Platforms in scope");
});

test("Intune tests table names missing settings on both run-backed and catalog-backed rows", async ({ page }) => {
  const intuneConnection: IntuneConnection = {
    access: workspaceAdmin,
    configured: true,
    tenantId: INTUNE_TENANT_ID,
    clientId: "12345678-90ab-cdef-1234-567890abcdef",
    credentialSource: "client_secret",
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    tests: [
      {
        ruleId: "microsoft-intune.disk-encryption",
        title: "Disk encryption on Intune managed devices",
        permissions: ["DeviceManagementManagedDevices.Read.All"],
      },
      {
        ruleId: "microsoft-intune.antimalware-policy",
        title: "Anti-malware compliance policy on Intune Windows devices",
        permissions: ["DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All"],
      },
      {
        ruleId: "microsoft-intune.defender-protection-state",
        title: "Microsoft Defender protection state on Intune Windows devices",
        permissions: ["DeviceManagementManagedDevices.Read.All"],
      },
    ],
    permissions: [
      {
        permission: "DeviceManagementManagedDevices.Read.All",
        unlocks: "Managed devices and disk encryption state",
        licence: "Microsoft Intune",
        granted: true,
      },
      {
        permission: "DeviceManagementConfiguration.Read.All",
        unlocks: "Compliance policies and device states",
        licence: "Microsoft Intune",
        granted: true,
      },
    ],
    parameters: {
      diskEncryption: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        includedPlatforms: null,
        maxDaysSinceLastSync: 7,
      },
      antimalwarePolicy: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 7,
        selectedCompliancePolicyIds: null,
      },
      defenderProtectionState: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 7,
      },
      defenderTamperProtection: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 7,
      },
    },
    latestRun: {
      checkId: "check-intune-disk-encryption",
      complete: true,
      startedAt: "2026-12-05T08:59:30Z",
      finishedAt: CONNECTOR_FINISHED_AT,
      trigger: "manual",
      outcome: "insufficient_evidence",
      failure: null,
      diskEncryption: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        inScope: 1,
        encrypted: 1,
        notEncrypted: 0,
        undecided: 0,
        reason: "All devices encrypted.",
        devices: [],
      },
      antimalwarePolicy: {
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["selectedCompliancePolicyIds"],
        missingPolicyIds: [],
        inScope: 0,
        compliant: 0,
        nonCompliant: 0,
        undecided: 0,
        reason: "Selected anti-malware compliance policies is not set.",
        devices: [],
      },
      defenderProtectionState: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        inScope: 1,
        protected: 1,
        unprotected: 0,
        undecided: 0,
        reason: "All Windows devices protected.",
        devices: [],
      },
      defenderTamperProtection: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        inScope: 1,
        protected: 1,
        unprotected: 0,
        undecided: 0,
        reason: "All Windows devices have Tamper Protection enabled.",
        devices: [],
      },
    },
  };
  const catalog: TestCatalog = {
    access: workspaceAdmin,
    entries: [
      connectorCatalogEntry({
        ruleId: "microsoft-intune.disk-encryption",
        title: "Disk encryption on Intune managed devices",
        provider: "intune",
        targetId: INTUNE_TENANT_ID,
        targetName: "Northwind Intune tenant",
        checkId: "check-intune-disk-encryption-newer",
        checkedAt: CONNECTOR_NEWER_CATALOG_AT,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Platforms in scope"],
      }),
      connectorCatalogEntry({
        ruleId: "microsoft-intune.antimalware-policy",
        title: "Anti-malware compliance policy on Intune Windows devices",
        provider: "intune",
        targetId: INTUNE_TENANT_ID,
        targetName: "Northwind Intune tenant",
        checkId: "check-intune-antimalware",
        checkedAt: CONNECTOR_FINISHED_AT,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Selected anti-malware compliance policies"],
      }),
      connectorCatalogEntry({
        ruleId: "microsoft-intune.defender-protection-state",
        title: "Microsoft Defender protection state on Intune Windows devices",
        provider: "intune",
        targetId: INTUNE_TENANT_ID,
        targetName: "Northwind Intune tenant",
        checkId: "check-intune-defender",
        checkedAt: CONNECTOR_FINISHED_AT,
        result: "passed",
        coverage: "complete",
        coverageReasons: [],
      }),
    ],
    unknown: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: workspaceAdmin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/intune", (route) => route.fulfill({ json: intuneConnection }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog }));

  await page.goto("/intune");
  const table = page.getByRole("table", { name: "Microsoft Intune tests" });
  const antimalwareRow = table.getByRole("row").filter({ hasText: "Anti-malware compliance policy on Intune Windows devices" });
  const diskEncryptionRow = table.getByRole("row").filter({ hasText: "Disk encryption on Intune managed devices" });

  await expect(antimalwareRow).toContainText("Selected anti-malware compliance policies");
  await expect(diskEncryptionRow).toContainText("Platforms in scope");
});

test("Jamf Pro tests table names missing settings on both run-backed and catalog-backed rows", async ({ page }) => {
  const jamfConnection: JamfProConnection = {
    access: workspaceAdmin,
    configured: true,
    serverHost: JAMF_SERVER_HOST,
    health: "verified",
    healthReason: null,
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    privileges: [{
      privilege: "Read Computers",
      purpose: "Managed Mac inventory and installed applications.",
      granted: true,
    }],
    filevaultParameters: {
      excludedComputerGroupIds: [],
      maxDaysSinceInventoryReport: 7,
    },
    antimalwareParameters: {
      approvedApplications: null,
      excludedComputerGroupIds: [],
      maxDaysSinceInventoryReport: 7,
    },
    latestRun: {
      checkId: "check-jamf-pro-filevault",
      startedAt: "2026-12-05T08:59:30Z",
      finishedAt: CONNECTOR_FINISHED_AT,
      trigger: "manual",
      outcome: "insufficient_evidence",
      failure: null,
      filevault: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        inScope: 1,
        encrypted: 1,
        notEncrypted: 0,
        undecided: 0,
        reason: "All managed Macs are encrypted.",
        computers: [],
      },
      antimalware: {
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["approvedAntimalwareApplications"],
        inScope: 0,
        installed: 0,
        missing: 0,
        undecided: 0,
        reason: "Approved anti-malware applications is not set.",
        computers: [],
      },
    },
  };
  const catalog: TestCatalog = {
    access: workspaceAdmin,
    entries: [
      connectorCatalogEntry({
        ruleId: "jamf-pro.filevault-enabled",
        title: "FileVault enabled on managed Macs",
        provider: "jamf_pro",
        targetId: JAMF_SERVER_HOST,
        targetName: JAMF_SERVER_HOST,
        checkId: "check-jamf-pro-filevault-newer",
        checkedAt: CONNECTOR_NEWER_CATALOG_AT,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Inventory report age window"],
      }),
      connectorCatalogEntry({
        ruleId: "jamf-pro.antimalware-installed",
        title: "Approved anti-malware or EDR installed on managed Macs",
        provider: "jamf_pro",
        targetId: JAMF_SERVER_HOST,
        targetName: JAMF_SERVER_HOST,
        checkId: "check-jamf-pro-antimalware",
        checkedAt: CONNECTOR_FINISHED_AT,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Approved anti-malware applications"],
      }),
    ],
    unknown: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: workspaceAdmin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/jamf-pro", (route) => route.fulfill({ json: jamfConnection }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog }));

  await page.goto("/jamf-pro");
  const table = page.getByRole("table", { name: "Jamf Pro tests" });
  const antimalwareRow = table.getByRole("row").filter({ hasText: "Approved anti-malware or EDR installed on managed Macs" });
  const filevaultRow = table.getByRole("row").filter({ hasText: "FileVault enabled on managed Macs" });

  await expect(antimalwareRow).toContainText("Approved anti-malware applications");
  await expect(filevaultRow).toContainText("Inventory report age window");
});

test("Kandji (Iru) tests table names missing check-in age window setting on run-backed row", async ({ page }) => {
  const kandjiHost = "northwind.api.kandji.io";
  const kandjiConnection: KandjiConnection = {
    access: workspaceAdmin,
    configured: true,
    apiHost: kandjiHost,
    health: "verified",
    healthReason: null,
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    permissions: [
      { permission: "Device information", purpose: "Read managed devices.", granted: true },
      { permission: "FileVault", purpose: "Read FileVault status.", granted: true },
    ],
    parameters: {
      excludedBlueprintIds: [],
      maxDaysSinceLastCheckin: null,
    },
    latestRun: {
      checkId: "check-kandji-filevault",
      startedAt: "2026-12-05T08:59:30Z",
      finishedAt: CONNECTOR_FINISHED_AT,
      trigger: "manual",
      outcome: "insufficient_evidence",
      failure: null,
      filevault: {
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["maxDaysSinceLastCheckin"],
        inScope: 1,
        encrypted: 0,
        notEncrypted: 0,
        keyNotEscrowed: 0,
        missingEncryptionReport: 0,
        missingFromRoster: 0,
        undecided: 1,
        reason: "Check-in age window is not set.",
        computers: [],
      },
    },
  };
  const catalog: TestCatalog = {
    access: workspaceAdmin,
    entries: [
      connectorCatalogEntry({
        ruleId: "kandji.filevault-enabled",
        title: "FileVault disk encryption enabled on managed Macs",
        provider: "kandji",
        targetId: kandjiHost,
        targetName: kandjiHost,
        checkId: "check-kandji-filevault",
        checkedAt: CONNECTOR_FINISHED_AT,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Check-in age window"],
      }),
    ],
    unknown: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: workspaceAdmin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/kandji", (route) => route.fulfill({ json: kandjiConnection }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog }));

  await page.goto("/kandji");
  const table = page.getByRole("table", { name: "Kandji (Iru) tests" });
  const filevaultRow = table.getByRole("row").filter({ hasText: "FileVault disk encryption enabled on managed Macs" });
  await expect(filevaultRow).toContainText("Check-in age window");
});

const JIRA_OVERLAP_RULE_ID = "jira.change-and-access-approvals";
const LINEAR_OVERLAP_RULE_ID = "linear.change-and-access-approvals";
const JIRA_OVERLAP_SETTINGS = ["Approved statuses", "Implemented statuses"];
const LINEAR_OVERLAP_SETTINGS = ["Approved workflow states", "Implemented workflow states"];
const JIRA_OVERLAP_SETTINGS_HREF = `/tests?rule=${JIRA_OVERLAP_RULE_ID}&tab=settings`;

const jiraOverlapEntry: Entry = {
  ruleId: JIRA_OVERLAP_RULE_ID,
  title: "Jira Cloud change and access request approvals",
  provider: "jira",
  version: `${JIRA_OVERLAP_RULE_ID}@1`,
  permissions: ["read:jira-work"],
  resourceScope: "Implemented change and access tickets in configured Jira Cloud projects.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [],
  howToFix: "Choose disjoint approved and implemented statuses.",
  versions: [{
    version: `${JIRA_OVERLAP_RULE_ID}@1`,
    checks: "Checks approval before implementation on sampled Jira Cloud tickets.",
    passesWhen: "Every sampled ticket has independent approval before implementation.",
    failsWhen: "Any sampled ticket lacks independent pre-implementation approval.",
    insufficientWhen: "Required settings are unset or overlapping.",
  }],
  connectorHealth: "verified",
  state: "run",
  scopes: [{
    targetId: "11111111-2222-3333-4444-555555555555",
    targetName: "Jira Cloud (northwind.atlassian.net)",
    result: "insufficient_evidence",
    ruleVersion: `${JIRA_OVERLAP_RULE_ID}@1`,
    versionKnown: true,
    checkId: "jira-overlap-check",
    checkedAt: "2026-12-08T09:05:00Z",
    coverage: "partial",
    coverageReasons: ["overlapping_settings"],
    overlappingSettings: JIRA_OVERLAP_SETTINGS,
    runReason: null,
    lastCompleteRunAt: null,
  }],
};

const linearOverlapEntry: Entry = {
  ruleId: LINEAR_OVERLAP_RULE_ID,
  title: "Linear change and access request approvals",
  provider: "linear",
  version: `${LINEAR_OVERLAP_RULE_ID}@1`,
  permissions: ["read"],
  resourceScope: "Implemented change and access issues in configured Linear teams.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [],
  howToFix: "Choose disjoint approved and implemented workflow states.",
  versions: [{
    version: `${LINEAR_OVERLAP_RULE_ID}@1`,
    checks: "Checks approval before implementation on sampled Linear issues.",
    passesWhen: "Every sampled issue has independent approval before implementation.",
    failsWhen: "Any sampled issue lacks independent pre-implementation approval.",
    insufficientWhen: "Required settings are unset or overlapping.",
  }],
  connectorHealth: "verified",
  state: "run",
  scopes: [{
    targetId: "northwind-eng",
    targetName: "Linear (northwind-eng)",
    result: "insufficient_evidence",
    ruleVersion: `${LINEAR_OVERLAP_RULE_ID}@1`,
    versionKnown: true,
    checkId: "linear-overlap-check",
    checkedAt: "2026-12-08T09:05:00Z",
    coverage: "partial",
    coverageReasons: ["overlapping_settings"],
    overlappingSettings: LINEAR_OVERLAP_SETTINGS,
    runReason: null,
    lastCompleteRunAt: null,
  }],
};

const jiraOverlapCheck: Check = {
  id: "jira-overlap-check",
  title: jiraOverlapEntry.title,
  description: "Jira Cloud change and access tickets could not be judged because approved and implemented statuses overlap.",
  repository: "Jira Cloud (northwind.atlassian.net)",
  checkedAt: "2026-12-08T09:05:00Z",
  status: "insufficient_evidence",
  rule: "Every sampled ticket has independent approval before implementation.",
  observations: [{
    id: "obs-jira-overlap",
    label: "Evidence gap",
    detail: "Approved statuses and Implemented statuses share Done.",
    recordedAt: "2026-12-08T09:05:00Z",
    source: "Open Compliance test settings",
  }],
  source: {
    provider: "jira",
    ruleId: JIRA_OVERLAP_RULE_ID,
    targetName: "Jira Cloud (northwind.atlassian.net)",
    coverage: "partial",
    coverageReasons: ["overlapping_settings"],
    overlappingSettings: JIRA_OVERLAP_SETTINGS,
    health: "verified",
  },
};

function jiraOverlapDetail(access: WorkspaceAccess): Detail {
  return {
    access,
    entry: jiraOverlapEntry,
    runs: [
      {
        checkId: "jira-overlap-check",
        title: jiraOverlapEntry.title,
        ruleVersion: jiraOverlapEntry.version,
        versionKnown: true,
        targetName: "Jira Cloud (northwind.atlassian.net)",
        pullRequest: null,
        result: "insufficient_evidence",
        checkedAt: "2026-12-08T09:05:00Z",
        coverage: "partial",
        coverageReasons: ["overlapping_settings"],
        overlappingSettings: JIRA_OVERLAP_SETTINGS,
      },
      {
        checkId: "jira-unset-earlier",
        title: jiraOverlapEntry.title,
        ruleVersion: jiraOverlapEntry.version,
        versionKnown: true,
        targetName: "Jira Cloud (northwind.atlassian.net)",
        pullRequest: null,
        result: "insufficient_evidence",
        checkedAt: "2026-12-07T09:05:00Z",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Jira project keys"],
      },
    ],
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
    settings: access.role === "operator" ? [
      {
        key: "approved_statuses",
        label: "Approved statuses",
        description: "Jira workflow statuses recording approval.",
        kind: "names",
        control: "names",
        nameHint: "Approved",
        current: { state: "operator", value: { kind: "names", names: ["Approved", "Done"] } },
        default: null,
        setBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
        setAt: "2026-12-08T08:00:00Z",
      },
      {
        key: "implemented_statuses",
        label: "Implemented statuses",
        description: "Jira workflow statuses recording implementation.",
        kind: "names",
        control: "names",
        nameHint: "Done",
        current: { state: "operator", value: { kind: "names", names: ["Done"] } },
        default: null,
        setBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
        setAt: "2026-12-08T08:00:00Z",
      },
    ] : [],
  };
}

test("every updated web coverage-reason decoder accepts overlapping_settings", async () => {
  // 1. Core API check source decoder
  expect(isCoverageReasons(["overlapping_settings"])).toBe(true);
  const decodedSource = decodeCheckSource(jiraOverlapCheck.source);
  expect(decodedSource.coverageReasons).toEqual(["overlapping_settings"]);
  expect(decodedSource.overlappingSettings).toEqual(JIRA_OVERLAP_SETTINGS);
  expect(decodedSource.unsetSettings).toBeUndefined();

  // 2. Connector inventory decoder + state presentation
  const baseConnector: Connector = {
    provider: "jira",
    collection: "connected",
    health: "degraded",
    healthReason: "overlapping_settings",
    resources: ["https://northwind.atlassian.net"],
    secretReference: { reference: "token_file", source: "setting" },
    previousSecretReference: null,
    rotatedAt: null,
    lastAttemptAt: "2026-12-08T09:05:00Z",
    lastCompleteRunAt: null,
    nextRunAt: null,
    collectedResource: null,
    secretProblem: null,
    lastRunCoverage: "incomplete",
    disconnected: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  };
  const inventory = await withMockedFetch(
    { access: complianceManager, connectors: [baseConnector] },
    () => loadInventory(complianceManager, new AbortController().signal),
  );
  expect(inventory[0]?.healthReason).toBe("overlapping_settings");
  const overlapState = connectionState(baseConnector);
  const unsetState = connectionState({ ...baseConnector, healthReason: "setting_not_set" });
  expect(overlapState.detail).toBe("Test settings overlap");
  expect(overlapState.detail).not.toBe(unsetState.detail);

  // 3. Engagement continuity decoder
  const continuity = await withMockedFetch({
    access: complianceManager,
    from: "2026-11-01T00:00:00Z",
    until: "2026-12-01T00:00:00Z",
    githubConnected: true,
    uncheckedConnectors: [],
    checks: [{
      source: "github",
      repositoryId: "77",
      repository: "northwind/payments-api",
      gaps: 1,
      intervals: [{
        from: "2026-11-01T00:00:00Z",
        until: "2026-12-01T00:00:00Z",
        state: "incomplete",
        reason: "overlapping_settings",
      }],
    }],
  }, () => readContinuity("eng-1", new AbortController().signal));
  expect(continuity.checks[0]?.intervals[0]?.reason).toBe("overlapping_settings");

  // 4. Google Workspace admin receipt decoder
  const googleReceipt = decodeGoogleAdminReceipt({
    customerId: "C0123456",
    rosterUserIds: ["101"],
    coverage: "partial",
    coverageReasons: ["overlapping_settings"],
    sourceErrors: { discovery: null, accounts: null },
    missingScopes: [],
    check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "insufficient_evidence" },
    enrollment: { satisfied: 1, total: 1 },
    enforcement: { satisfied: 1, total: 1 },
    suspendedUserIds: [],
    archivedUserIds: [],
    administrators: [],
    differences: [],
    observations: [],
  });
  expect(googleReceipt.coverageReasons).toEqual(["overlapping_settings"]);

  // 5. JumpCloud connection decoder
  const jumpcloudSummary = {
    ruleId: "jumpcloud.leavers-suspended",
    ruleVersion: "jumpcloud.leavers-suspended@1",
    outcome: "insufficient_evidence",
    coverage: "partial",
    coverageReasons: ["overlapping_settings"],
    description: "Overlapping settings.",
  };
  const jumpcloud = await withMockedFetch({
    configured: true,
    region: "us",
    health: "verified",
    disconnected: false,
    scopes: [],
    connection: null,
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-08T09:00:00Z",
      finishedAt: "2026-12-08T09:05:00Z",
      complete: true,
      failure: null,
      checks: [],
      receipt: {
        receiptVersion: "jumpcloud.receipt@1",
        inputs: {
          orgId: "org-1",
          orgName: "Northwind",
          providerId: null,
          startedAt: "2026-12-08T09:00:00Z",
          observedAt: "2026-12-08T09:05:00Z",
          missingScopes: [],
          organizationError: null,
          administrators: [],
          administratorsError: null,
          users: [],
          usersError: null,
          insightsEventCount: 0,
          insightsError: null,
        },
        assessment: {
          adminMfa: jumpcloudSummary,
          usersMfa: jumpcloudSummary,
          leavers: jumpcloudSummary,
          directoryInsights: jumpcloudSummary,
        },
      },
    },
  }, () => loadJumpcloudConnection(new AbortController().signal));
  expect(jumpcloud.latestRun?.receipt.assessment.leavers.coverageReasons).toEqual(["overlapping_settings"]);

  // 6. GitHub settings tests decoder
  const githubTests = await withMockedFetch({
    workspaceId: complianceManager.workspaceId,
    memberId: complianceManager.memberId,
    installationId: "42",
    repositories: [],
    organization: {
      targetId: "org-1",
      name: "northwind",
      tests: [{
        ruleId: "github.default-code-security-configuration",
        title: "Default code security configuration",
        outcome: "insufficient_evidence",
        coverageReasons: ["overlapping_settings"],
        missingPermissions: [],
        checkId: "gh-code-sec-1",
        checkedAt: "2026-12-08T09:05:00Z",
      }],
    },
    missingPermissions: [],
    lastRunAt: "2026-12-08T09:05:00Z",
  }, () => readSettingsTests({ workspaceId: complianceManager.workspaceId, memberId: complianceManager.memberId }, new AbortController().signal));
  expect(githubTests.organization?.tests[0]?.coverageReasons).toEqual(["overlapping_settings"]);
});

test("shared /tests and /evidence views show overlapping Jira and Linear settings as overlapping and gate the Settings link", async ({ page }) => {
  const mockOverlapTests = async (access: WorkspaceAccess) => {
    await page.unroute("**/api/session");
    await page.unroute(/\/api\/test-catalog(?:\?|$)/);
    await page.unroute(/\/api\/test-catalog\/custom-rules(?:\?|$)/);
    await page.unroute(`**/api/test-catalog/${JIRA_OVERLAP_RULE_ID}*`);
    await page.route("**/api/session", (route) => route.fulfill({ json: access }));
    await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({
      json: { access, entries: [jiraOverlapEntry, linearOverlapEntry], unknown: [] },
    }));
    await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) => route.fulfill({
      json: { access, rules: [], nextAfter: null, total: 0 },
    }));
    await page.route(`**/api/test-catalog/${JIRA_OVERLAP_RULE_ID}*`, (route) => route.fulfill({
      json: jiraOverlapDetail(access),
    }));
  };

  // /tests catalog table renders overlapping settings distinctly for both Jira and Linear.
  await mockOverlapTests(complianceManager);
  await page.goto("/tests");
  const jiraRow = page.getByRole("row").filter({ hasText: jiraOverlapEntry.title });
  await expect(jiraRow).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(jiraRow).not.toContainText(/not set/i);
  const linearRow = page.getByRole("row").filter({ hasText: linearOverlapEntry.title });
  await expect(linearRow).toContainText("Approved workflow states and Implemented workflow states overlap");
  await expect(linearRow).not.toContainText(/not set/i);

  // /tests peek renders overlapping settings and offers Open test settings for operators with test_settings.
  await page.goto(`/tests?peek=test:${JIRA_OVERLAP_RULE_ID}`);
  const peek = page.getByRole("dialog", { name: jiraOverlapEntry.title });
  const peekLatest = peek.locator("dt", { hasText: /^Latest result$/ }).locator("+ dd");
  await expect(peekLatest).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(peekLatest).not.toContainText(/not set/i);
  await expect(peekLatest.locator(`a[href="${JIRA_OVERLAP_SETTINGS_HREF}"]`)).toHaveCount(1);

  // /tests record renders overlapping latest result, keeps earlier setting_not_set run distinct, and gates Settings link.
  await page.goto(`/tests?rule=${JIRA_OVERLAP_RULE_ID}`);
  const latestResult = page.locator("dt", { hasText: /^Latest result$/ }).locator("+ dd");
  await expect(latestResult).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(latestResult).not.toContainText(/not set/i);
  await expect(latestResult.locator(`a[href="${JIRA_OVERLAP_SETTINGS_HREF}"]`)).toHaveCount(1);

  const runsTable = page.getByRole("table", { name: "Runs" });
  const rows = runsTable.locator("tbody tr");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(rows.nth(0)).not.toContainText(/not set/i);
  await expect(rows.nth(1)).toContainText("Jira project keys is not set");
  await expect(rows.nth(1)).not.toContainText(/overlap/i);
  await expectAccessible(page);

  await page.goto(`/tests?rule=${JIRA_OVERLAP_RULE_ID}&tab=settings`);
  await expect(latestResult).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(0);

  for (const restrictedAccess of [controlOwner, reviewer]) {
    await mockOverlapTests(restrictedAccess);
    await page.goto(`/tests?rule=${JIRA_OVERLAP_RULE_ID}`);
    await expect(latestResult).toContainText("Approved statuses and Implemented statuses overlap");
    await expect(latestResult).not.toContainText(/not set/i);
    await expect(latestResult.locator('a[href*="tab=settings"]')).toHaveCount(0);
  }

  // /evidence check detail renders overlapping settings and gates Open test settings by role.
  const mockOverlapEvidence = async (access: WorkspaceAccess) => {
    await page.unroute("**/api/session");
    await page.unroute("**/api/checks/*/review");
    await page.unroute("**/api/checks/*/remediation");
    await page.route("**/api/session", (route) => route.fulfill({ json: access }));
    await page.route("**/api/checks/*/review", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/checks/*/remediation", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [jiraOverlapCheck] } }));
  };

  await mockOverlapEvidence(complianceManager);
  await page.goto(`/evidence?check=${jiraOverlapCheck.id}`);
  const detail = page.locator("#check-detail");
  const coverageFact = detail.locator("dt", { hasText: /^Coverage$/ }).locator("+ dd");
  await expect(coverageFact).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(coverageFact).not.toContainText(/not set/i);
  await expect(coverageFact.locator(`a[href="${JIRA_OVERLAP_SETTINGS_HREF}"]`)).toBeVisible();
  await expectAccessible(page);

  for (const restrictedAccess of [controlOwner, reviewer]) {
    await mockOverlapEvidence(restrictedAccess);
    await page.goto(`/evidence?check=${jiraOverlapCheck.id}`);
    await expect(coverageFact).toContainText("Approved statuses and Implemented statuses overlap");
    await expect(coverageFact).not.toContainText(/not set/i);
    await expect(coverageFact.locator('a[href*="tab=settings"]')).toHaveCount(0);
  }
});

test("/connector-coverage shows overlapping Jira and Linear settings as overlapping rather than unset", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: workspaceAdmin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  const base = azureUnreadScopes();
  await mockConnectorCoverage(page, {
    ...base,
    connectors: [
      ...base.connectors,
      {
        provider: "jira",
        state: "never_run",
        lastCompleteRunAt: null,
        manualWithout: [],
        tests: [{
          ruleId: JIRA_OVERLAP_RULE_ID,
          title: jiraOverlapEntry.title,
          checks: "Every sampled Jira Cloud ticket has independent approval before implementation.",
          lastCompleteRunAt: null,
          covers: false,
          partialReasons: ["overlapping_settings"],
          partialRunReason: null,
          unreadScopes: [{
            targetId: "11111111-2222-3333-4444-555555555555",
            targetName: "Jira Cloud (northwind.atlassian.net)",
            kind: "tenant",
            hasRun: true,
            reasons: ["overlapping_settings"],
            overlappingSettings: JIRA_OVERLAP_SETTINGS,
            runReason: null,
          }],
          requirements: [],
          intendedControls: [],
          starterControls: [],
        }],
      },
      {
        provider: "linear",
        state: "never_run",
        lastCompleteRunAt: null,
        manualWithout: [],
        tests: [{
          ruleId: LINEAR_OVERLAP_RULE_ID,
          title: linearOverlapEntry.title,
          checks: "Every sampled Linear issue has independent approval before implementation.",
          lastCompleteRunAt: null,
          covers: false,
          partialReasons: ["overlapping_settings"],
          partialRunReason: null,
          unreadScopes: [{
            targetId: "northwind-eng",
            targetName: "Linear (northwind-eng)",
            kind: "organization",
            hasRun: true,
            reasons: ["overlapping_settings"],
            overlappingSettings: LINEAR_OVERLAP_SETTINGS,
            runReason: null,
          }],
          requirements: [],
          intendedControls: [],
          starterControls: [],
        }],
      },
    ],
  });

  await page.goto("/connector-coverage?peek=connector%3Ajira");
  const jiraPanel = page.getByRole("dialog", { name: "Jira Cloud" });
  const jiraItem = jiraPanel.getByRole("listitem")
    .filter({ has: page.getByRole("link", { name: jiraOverlapEntry.title, exact: true }) })
    .first();
  await expect(jiraItem).toContainText("Jira Cloud (northwind.atlassian.net)");
  await expect(jiraItem).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(jiraItem).not.toContainText(/not set|overlapping_settings/i);
  await expectAccessible(page);

  await page.goto("/connector-coverage?peek=connector%3Alinear");
  const linearPanel = page.getByRole("dialog", { name: "Linear" });
  const linearItem = linearPanel.getByRole("listitem")
    .filter({ has: page.getByRole("link", { name: linearOverlapEntry.title, exact: true }) })
    .first();
  await expect(linearItem).toContainText("Linear (northwind-eng)");
  await expect(linearItem).toContainText("Approved workflow states and Implemented workflow states overlap");
  await expect(linearItem).not.toContainText(/not set|overlapping_settings/i);

  await page.goto("/connector-coverage?peek=connector%3Aazure");
  const azurePanel = page.getByRole("dialog", { name: "Azure" });
  const azureUnset = azurePanel.getByRole("listitem")
    .filter({ has: page.getByRole("link", { name: "Backup roles approved", exact: true }) })
    .first();
  await expect(azureUnset).toContainText("Approved backup principals is not set");
  await expect(azureUnset).not.toContainText(/overlap/i);
});

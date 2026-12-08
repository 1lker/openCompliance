import { expect, test, type Page } from "@playwright/test";
import { decodeCheckSource, isCoverageReasons, type Check, type WorkspaceAccess } from "../src/api";
import { readContinuity } from "../src/audit-engagements/continuityTransport";
import { connectionState } from "../src/connectors/connectionState";
import { loadInventory, type Connector } from "../src/connectors/transport";
import type { components } from "../src/generated/schema";
import { readSettingsTests } from "../src/github-connection/testResults";
import { decodeGoogleAdminReceipt, GOOGLE_ADMIN_RULE_VERSION } from "../src/google-workspace/transport";
import { loadJumpcloudConnection } from "../src/jumpcloud-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

type Entry = components["schemas"]["TestCatalogEntry"];
type Detail = components["schemas"]["TestRuleDetail"];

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

  // Operator with test_settings:workspace gets a working link to the Settings tab.
  const settingsLink = latestResult.locator(`a[href="${SETTINGS_HREF}"]`);
  await expect(settingsLink).toBeVisible();
  await expectAccessible(page);
  await settingsLink.click();
  await expect(page).toHaveURL(/tab=settings/);
  await expect(page.getByText(LEAVER_SETTING_LABEL).first()).toBeVisible();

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

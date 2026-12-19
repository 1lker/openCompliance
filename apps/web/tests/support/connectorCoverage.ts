import { expect, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";
import { connectorTables, openConnectorGroups } from "./connectorList";

type View = components["schemas"]["ConnectorCoverageView"];
type Connector = components["schemas"]["ConnectorCoverageViewConnector"];
type Test = components["schemas"]["ConnectorCoverageViewTest"];
type Framework = components["schemas"]["ConnectorCoverageViewFramework"];
type Requirement = components["schemas"]["ConnectorCoverageViewRequirement"];

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const soc2 = { framework: "aicpa-soc2-security", frameworkName: "SOC 2 Security (Common Criteria)", edition: "2017" };
const iso = { framework: "iso-iec-27001", frameworkName: "ISO/IEC 27001", edition: "2022" };
const gdpr = { framework: "eu-gdpr", frameworkName: "GDPR", edition: "2016-679" };

const requirement = (pack: typeof soc2, identifier: string, title: string): Requirement => ({ ...pack, identifier, title });

export const changeApprovalRequirements = [
  requirement(soc2, "CC5.2", "General technology controls"),
  requirement(soc2, "CC8.1", "Authorising and testing changes"),
  requirement(iso, "A.8.32", "Change management"),
];
export const twoStepRequirements = [
  requirement(soc2, "CC6.1", "Logical access protection"),
  requirement(iso, "A.5.17", "Authentication secrets"),
  requirement(iso, "A.8.5", "Secure authentication"),
  requirement(gdpr, "ART-32", "Security of processing"),
];

const changeApproval: Test = {
  ruleId: "github.change-approval", title: "Change approval",
  checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged.",
  lastCompleteRunAt: "2026-12-03T09:05:00Z", covers: true, partialReasons: [], partialRunReason: null, unreadScopes: [],
  requirements: changeApprovalRequirements,
  intendedControls: [{ controlId: "15", title: "Independent approval of production changes", controlRevision: 1, ruleVersion: "github.change-approval@1" }],
  starterControls: [],
};

const twoStep: Test = {
  ruleId: "google-workspace.selected-super-admin-2sv", title: "Administrator 2-Step Verification",
  checks: "Every active account in the confirmed administrator roster is enrolled in 2-Step Verification and has it enforced.",
  lastCompleteRunAt: null, covers: false, partialReasons: [], partialRunReason: null, unreadScopes: [],
  requirements: twoStepRequirements,
  intendedControls: [],
  starterControls: [{ entryId: "admin-two-step-verification", title: "Two-step verification for administrators" }],
};

const frameworks: Framework[] = [
  { origin: "shipped", framework: soc2.framework, edition: soc2.edition, name: soc2.frameworkName, requirementCount: 33, withTest: 3, manualOnly: 30, covered: 2 },
  { origin: "shipped", framework: iso.framework, edition: iso.edition, name: iso.frameworkName, requirementCount: 100, withTest: 3, manualOnly: 97, covered: 1 },
  { origin: "shipped", framework: gdpr.framework, edition: gdpr.edition, name: gdpr.frameworkName, requirementCount: 43, withTest: 1, manualOnly: 42, covered: 0 },
];

/** GitHub completed a run; Google Workspace is not set up. */
export function coverage(overrides: Partial<View> = {}): View {
  const github: Connector = {
    provider: "github", state: "healthy", health: "verified", lastCompleteRunAt: "2026-12-03T09:05:00Z", tests: [changeApproval],
    manualWithout: changeApprovalRequirements,
  };
  const google: Connector = {
    provider: "google_workspace", state: "not_set_up", health: "not_configured", lastCompleteRunAt: null, tests: [twoStep],
    manualWithout: twoStepRequirements,
  };
  return { access: operator, frameworks, connectors: [github, google], ...overrides };
}

/** The same connectors with nothing connected: no test counts as coverage. */
export function nothingConnected(): View {
  const view = coverage();
  return {
    ...view,
    frameworks: frameworks.map((framework) => ({ ...framework, covered: 0 })),
    connectors: view.connectors.map((connector) => ({
      ...connector, state: "not_set_up", health: "not_configured", lastCompleteRunAt: null,
      tests: connector.tests.map((test) => ({ ...test, covers: false, lastCompleteRunAt: null })),
    })),
  };
}

const recordedHealth: Record<Connector["state"], Connector["health"]> = {
  not_set_up: "not_configured", never_run: "configured", healthy: "verified", degraded: "degraded", failing: "revoked",
};

/** GitHub in a state that does not count, whatever its tests have run; a connector that never ran has no complete run. */
export function githubNotCounted(state: Exclude<Connector["state"], "healthy" | "degraded">): View {
  const view = coverage();
  const hasRun = state === "failing";
  return {
    ...view,
    connectors: view.connectors.map((connector) => connector.provider === "github"
      ? {
        ...connector, state, health: recordedHealth[state], lastCompleteRunAt: hasRun ? connector.lastCompleteRunAt : null,
        tests: connector.tests.map((test) => ({ ...test, covers: false, lastCompleteRunAt: hasRun ? test.lastCompleteRunAt : null })),
      }
      : connector),
  };
}

/**
 * Google Workspace is set up and its test has recorded one result, which read only part of its
 * scope, so it has no complete run; `reasons` are what that result recorded.
 */
export function googleFirstRunPartial(state: Connector["state"], reasons: Test["partialReasons"]): View {
  const view = nothingConnected();
  const unreadScopes: Test["unreadScopes"] = reasons.length > 0
    ? [{
      targetId: "C01234567",
      targetName: "Google Workspace C01234567",
      kind: "tenant",
      hasRun: true,
      reasons,
      runReason: null,
    }]
    : [];
  return {
    ...view,
    connectors: view.connectors.map((connector) => connector.provider === "google_workspace"
      ? { ...connector, state, health: recordedHealth[state], tests: connector.tests.map((test) => ({ ...test, partialReasons: reasons, unreadScopes })) }
      : connector),
  };
}

/**
 * GitHub needs attention. Change approval's latest run read its whole scope and still counts; a
 * second test's latest run was rate limited, so it does not.
 */
export function githubDegraded(): View {
  const view = coverage();
  const rateLimited: Test = {
    ruleId: "github.branch-protection", title: "Branch protection",
    checks: "Every protected branch requires a review before merging.",
    lastCompleteRunAt: null, covers: false, partialReasons: [], partialRunReason: "source_rate_limited",
    unreadScopes: [{
      targetId: "78",
      targetName: "northwind/web",
      kind: "repository",
      hasRun: true,
      reasons: [],
      runReason: "source_rate_limited",
    }],
    requirements: [requirement(soc2, "CC6.8", "Preventing unauthorised software")],
    intendedControls: [], starterControls: [],
  };
  return {
    ...view,
    connectors: view.connectors.map((connector) => connector.provider === "github"
      ? { ...connector, state: "degraded", health: "degraded", tests: [...connector.tests, rateLimited] }
      : connector),
  };
}

/**
 * Azure with two subscriptions configured per test: one read whole and the other either partial
 * or not run yet, alongside a test whose subscriptions all read whole.
 */
export function azureUnreadScopes(): View {
  const view = coverage();
  const azure: Connector = {
    provider: "azure",
    state: "degraded", health: "degraded",
    lastCompleteRunAt: "2026-12-03T09:05:00Z",
    manualWithout: [],
    tests: [
      {
        ruleId: "azure.storage-secure-transfer",
        title: "Storage accounts require secure transfer",
        checks: "Every storage account requires HTTPS.",
        lastCompleteRunAt: "2026-12-03T09:05:00Z",
        covers: false,
        partialReasons: ["missing_permission"],
        partialRunReason: null,
        unreadScopes: [{
          targetId: "sub-staging",
          targetName: "Northwind staging",
          kind: "subscription",
          hasRun: true,
          reasons: ["missing_permission"],
          runReason: null,
        }],
        requirements: [requirement(soc2, "CC6.7", "Transmission encryption")],
        intendedControls: [],
        starterControls: [],
      },
      {
        ruleId: "azure.key-vault-recoverable",
        title: "Key Vault recovery protection",
        checks: "Every Key Vault enables soft delete and purge protection.",
        lastCompleteRunAt: "2026-12-03T09:05:00Z",
        covers: false,
        partialReasons: [],
        partialRunReason: null,
        unreadScopes: [{
          targetId: "sub-dev",
          targetName: "Northwind dev",
          kind: "subscription",
          hasRun: false,
          reasons: [],
          runReason: null,
        }],
        requirements: [requirement(soc2, "CC6.1", "Logical access protection")],
        intendedControls: [],
        starterControls: [],
      },
      {
        ruleId: "azure.backup-roles",
        title: "Backup roles approved",
        checks: "Every backup role holder is on the approved list.",
        lastCompleteRunAt: "2026-12-03T09:05:00Z",
        covers: false,
        partialReasons: ["setting_not_set"],
        partialRunReason: null,
        unreadScopes: [{
          targetId: "sub-prod",
          targetName: "Northwind production",
          kind: "subscription",
          hasRun: true,
          reasons: ["setting_not_set"],
          unsetSettings: ["Approved backup principals"],
          runReason: null,
        }],
        requirements: [requirement(soc2, "CC6.2", "Access authorization")],
        intendedControls: [],
        starterControls: [],
      },
      {
        ruleId: "azure.sql-auditing",
        title: "SQL auditing enabled",
        checks: "Every SQL server enables auditing.",
        lastCompleteRunAt: "2026-12-03T09:05:00Z",
        covers: true,
        partialReasons: [],
        partialRunReason: null,
        unreadScopes: [],
        requirements: [requirement(soc2, "CC7.2", "Monitoring")],
        intendedControls: [],
        starterControls: [],
      },
    ],
  };
  return { ...view, connectors: [...view.connectors, azure] };
}

export async function mockConnectorCoverage(page: Page, view: View = coverage()) {
  const reads = { count: 0 };
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) => {
    reads.count += 1;
    return route.fulfill({ json: view });
  });
  return reads;
}

/** The sample coverage read, also naming these connectors with no tests, so their rows on Connectors open a peek. */
export function coverageNaming(providers: Connector["provider"][], view: View = coverage()): View {
  const listed = new Set<string>(view.connectors.map((connector) => connector.provider));
  const added = providers.filter((provider) => !listed.has(provider)).map((provider): Connector => ({
    provider, state: "not_set_up", health: "not_configured", lastCompleteRunAt: null, tests: [], manualWithout: [],
  }));
  return { ...view, connectors: [...view.connectors, ...added] };
}

/** The Secret reference fact of a connector's peek on Connectors, opened from its row's test count. */
export async function connectorPeekSecret(page: Page, label: string) {
  await openConnectorGroups(page);
  await connectorTables(page).getByRole("link", { name: new RegExp(`^View tests for ${label}:`) }).click();
  const peek = page.getByRole("dialog", { name: label, exact: true });
  await expect(peek).toBeVisible();
  return peek.locator("dt", { hasText: /^Secret reference$/ }).locator("xpath=following-sibling::dd[1]");
}

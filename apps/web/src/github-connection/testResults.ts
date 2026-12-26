import { connectorText } from "../connectors/connectorText";
import { isCoverageReasons } from "../api";
import type { components } from "../generated/schema";
import { isVulnerabilityFeed, type VulnerabilityFeed } from "../connectors/vulnerabilityFeed";
import { isIsoTimestamp, isNonEmptyString, isRecord } from "../shared/decoders";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { connectorRequest } from "./request";
import type { RepositoryScope } from "./repositories";

export const SETTINGS_TESTS_PATH = "/api/connectors/github/tests";

export type TestOutcome = Exclude<CheckResult, "not_run">;
export type TestCoverage = components["schemas"]["ConnectorCoverage"];
export type CoverageReason = components["schemas"]["ConnectorCoverageReason"];

export type SettingsTest = {
  ruleId: string;
  title: string;
  outcome: TestOutcome;
  coverage: TestCoverage;
  coverageReasons: CoverageReason[];
  /** GitHub App permission keys the installation has not accepted, such as `administration`. */
  missingPermissions: string[];
  checkId: string;
  checkedAt: string;
};

export type TestTarget = { targetId: string; name: string; tests: SettingsTest[] };
export type MissingPermission = { permission: string; tests: string[] };

export type SettingsReport = RepositoryScope & {
  installationId: string;
  /** The GitHub the App is installed on, such as `https://github.com`. */
  githubUrl: string;
  repositories: TestTarget[];
  organization: TestTarget | null;
  missingPermissions: MissingPermission[];
  lastRunAt: string | null;
  /** Whether Dependabot's alerts enter the vulnerability register. */
  dependabotFeed: VulnerabilityFeed;
};

/** GitHub's names for the permissions the tests read, as its App settings page shows them. */
const PERMISSION_NAMES: Record<string, string> = {
  get metadata() { return connectorText("providers.github.metadata"); },
  get pull_requests() { return connectorText("providers.github.pullRequests"); },
  get administration() { return connectorText("providers.github.administration"); },
  get contents() { return connectorText("providers.github.contents"); },
  get organization_administration() { return connectorText("providers.github.organizationAdministration"); },
  get security_events() { return connectorText("providers.github.codeScanningAlerts"); },
  get members() { return connectorText("providers.github.members"); },
  get vulnerability_alerts() { return connectorText("providers.github.dependabotAlerts"); },
  get secret_scanning_alerts() { return connectorText("providers.github.secretScanningAlerts"); },
};

export function permissionName(permission: string): string {
  return connectorText("providers.github.read", { v0: PERMISSION_NAMES[permission] ?? permission });
}

const outcomes: readonly string[] = ["passed", "failed", "insufficient_evidence", "not_applicable"] satisfies TestOutcome[];
const coverages: readonly string[] = ["complete", "partial", "unknown"] satisfies TestCoverage[];

function isTextList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isNonEmptyString);
}

function decodeTest(value: unknown): SettingsTest {
  if (!isRecord(value) || !isNonEmptyString(value.ruleId) || !isNonEmptyString(value.title)
    || typeof value.outcome !== "string" || !outcomes.includes(value.outcome)
    || typeof value.coverage !== "string" || !coverages.includes(value.coverage)
    || !isCoverageReasons(value.coverageReasons)
    || !isTextList(value.missingPermissions) || !isNonEmptyString(value.checkId) || !isIsoTimestamp(value.checkedAt)) {
    throw new Error("Invalid GitHub settings test");
  }
  return {
    ruleId: value.ruleId,
    title: value.title,
    outcome: value.outcome as TestOutcome,
    coverage: value.coverage as TestCoverage,
    coverageReasons: value.coverageReasons,
    missingPermissions: value.missingPermissions,
    checkId: value.checkId,
    checkedAt: value.checkedAt,
  };
}

function decodeTarget(value: unknown): TestTarget {
  if (!isRecord(value) || !isNonEmptyString(value.targetId) || !isNonEmptyString(value.name) || !Array.isArray(value.tests)) {
    throw new Error("Invalid GitHub settings target");
  }
  return { targetId: value.targetId, name: value.name, tests: value.tests.map(decodeTest) };
}

function decodeMissing(value: unknown): MissingPermission {
  if (!isRecord(value) || !isNonEmptyString(value.permission) || !isTextList(value.tests)) {
    throw new Error("Invalid missing permission");
  }
  return { permission: value.permission, tests: value.tests };
}

function decodeReport(payload: unknown, scope: RepositoryScope): SettingsReport {
  if (!isRecord(payload) || payload.workspaceId !== scope.workspaceId || payload.memberId !== scope.memberId
    || !isNonEmptyString(payload.installationId)
    || !isNonEmptyString(payload.githubUrl) || !payload.githubUrl.startsWith("https://") || !Array.isArray(payload.repositories)
    || !Array.isArray(payload.missingPermissions) || !isVulnerabilityFeed(payload.dependabotFeed)
    || (payload.lastRunAt !== null && !isIsoTimestamp(payload.lastRunAt))) {
    throw new Error("Invalid GitHub settings tests");
  }
  return {
    ...scope,
    installationId: payload.installationId,
    githubUrl: payload.githubUrl,
    repositories: payload.repositories.map(decodeTarget),
    organization: payload.organization === null || payload.organization === undefined ? null : decodeTarget(payload.organization),
    missingPermissions: payload.missingPermissions.map(decodeMissing),
    lastRunAt: payload.lastRunAt,
    dependabotFeed: payload.dependabotFeed,
  };
}

export async function readSettingsTests(scope: RepositoryScope, signal: AbortSignal): Promise<SettingsReport> {
  return decodeReport(await connectorRequest(SETTINGS_TESTS_PATH, { signal }), scope);
}

/** Runs every test now for each selected repository and the organization. */
export async function runSettingsTests(scope: RepositoryScope, signal: AbortSignal): Promise<SettingsReport> {
  const body = { workspaceId: scope.workspaceId, memberId: scope.memberId };
  return decodeReport(await connectorRequest(`${SETTINGS_TESTS_PATH}/run`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  }), scope);
}

/** Lets Dependabot's alerts into the vulnerability register from the next run on, or stops adding them. */
export async function setDependabotFeed(scope: RepositoryScope, enabled: boolean, signal: AbortSignal): Promise<VulnerabilityFeed> {
  const body = { workspaceId: scope.workspaceId, memberId: scope.memberId, enabled };
  const saved = await connectorRequest("/api/connectors/github/dependabot-feed", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (!isVulnerabilityFeed(saved)) throw new Error("Invalid Dependabot setting");
  return saved;
}

/** Where the organization's owner accepts the App's new permissions. */
export function installationUrl(report: SettingsReport): string {
  const owner = report.organization?.name;
  return owner
    ? `${report.githubUrl}/organizations/${encodeURIComponent(owner)}/settings/installations/${report.installationId}`
    : `${report.githubUrl}/settings/installations/${report.installationId}`;
}

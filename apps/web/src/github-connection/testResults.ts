import { isRecord } from "../api";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { connectorRequest } from "./request";
import type { RepositoryScope } from "./repositories";
import { isTimestamp } from "./verification";

export const SETTINGS_TESTS_PATH = "/api/connectors/github/tests";

export type TestOutcome = Exclude<CheckResult, "not_run">;
export type CoverageReason =
  | "missing_permission"
  | "pagination_gap"
  | "rate_limit"
  | "source_unavailable"
  | "out_of_licence"
  | "unconfirmed_roster"
  | "setting_not_set";

export type SettingsTest = {
  ruleId: string;
  title: string;
  outcome: TestOutcome;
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
  repositories: TestTarget[];
  organization: TestTarget | null;
  missingPermissions: MissingPermission[];
  lastRunAt: string | null;
};

/** GitHub's names for the permissions the tests read, as its App settings page shows them. */
const PERMISSION_NAMES: Record<string, string> = {
  metadata: "Metadata",
  pull_requests: "Pull requests",
  administration: "Administration",
  contents: "Contents",
  organization_administration: "Organization administration",
  security_events: "Code scanning alerts",
  members: "Members",
  vulnerability_alerts: "Dependabot alerts",
  secret_scanning_alerts: "Secret scanning alerts",
};

export function permissionName(permission: string): string {
  return `${PERMISSION_NAMES[permission] ?? permission} (read)`;
}

const outcomes: readonly string[] = ["passed", "failed", "insufficient_evidence", "not_applicable"] satisfies TestOutcome[];
const reasons: readonly string[] = [
  "missing_permission", "pagination_gap", "rate_limit", "source_unavailable",
  "out_of_licence", "unconfirmed_roster", "setting_not_set",
] satisfies CoverageReason[];

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isTextList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isText);
}

function decodeTest(value: unknown): SettingsTest {
  if (!isRecord(value) || !isText(value.ruleId) || !isText(value.title)
    || typeof value.outcome !== "string" || !outcomes.includes(value.outcome)
    || !Array.isArray(value.coverageReasons) || !value.coverageReasons.every((reason) => typeof reason === "string" && reasons.includes(reason))
    || !isTextList(value.missingPermissions) || !isText(value.checkId) || !isTimestamp(value.checkedAt)) {
    throw new Error("Invalid GitHub settings test");
  }
  return {
    ruleId: value.ruleId,
    title: value.title,
    outcome: value.outcome as TestOutcome,
    coverageReasons: value.coverageReasons as CoverageReason[],
    missingPermissions: value.missingPermissions,
    checkId: value.checkId,
    checkedAt: value.checkedAt,
  };
}

function decodeTarget(value: unknown): TestTarget {
  if (!isRecord(value) || !isText(value.targetId) || !isText(value.name) || !Array.isArray(value.tests)) {
    throw new Error("Invalid GitHub settings target");
  }
  return { targetId: value.targetId, name: value.name, tests: value.tests.map(decodeTest) };
}

function decodeMissing(value: unknown): MissingPermission {
  if (!isRecord(value) || !isText(value.permission) || !isTextList(value.tests)) {
    throw new Error("Invalid missing permission");
  }
  return { permission: value.permission, tests: value.tests };
}

function decodeReport(payload: unknown, scope: RepositoryScope): SettingsReport {
  if (!isRecord(payload) || payload.workspaceId !== scope.workspaceId || payload.memberId !== scope.memberId
    || !isText(payload.installationId) || !Array.isArray(payload.repositories)
    || !Array.isArray(payload.missingPermissions)
    || (payload.lastRunAt !== null && !isTimestamp(payload.lastRunAt))) {
    throw new Error("Invalid GitHub settings tests");
  }
  return {
    ...scope,
    installationId: payload.installationId,
    repositories: payload.repositories.map(decodeTarget),
    organization: payload.organization === null || payload.organization === undefined ? null : decodeTarget(payload.organization),
    missingPermissions: payload.missingPermissions.map(decodeMissing),
    lastRunAt: payload.lastRunAt,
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

/** Where the organization's owner accepts the App's new permissions. */
export function installationUrl(report: SettingsReport): string {
  const owner = report.organization?.name;
  return owner
    ? `https://github.com/organizations/${encodeURIComponent(owner)}/settings/installations/${report.installationId}`
    : `https://github.com/settings/installations/${report.installationId}`;
}

/** Counts of each outcome, in the order the summary reads them. */
export function tally(tests: SettingsTest[]): { outcome: TestOutcome; count: number }[] {
  return (["failed", "insufficient_evidence", "passed", "not_applicable"] as const)
    .map((outcome) => ({ outcome, count: tests.filter((test) => test.outcome === outcome).length }))
    .filter((item) => item.count > 0);
}

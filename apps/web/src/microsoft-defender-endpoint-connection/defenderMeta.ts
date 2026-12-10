import { hasCompleteCollection, resolveRunUnsetSettings } from "../connectors/runCoverage";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type {
  DeviceRosterPlatform,
  MicrosoftDefenderEndpointAssessment,
  MicrosoftDefenderEndpointComputerResult,
  MicrosoftDefenderEndpointConnection,
  MicrosoftDefenderEndpointCredentialSource,
  MicrosoftDefenderEndpointMatchedBy,
  MicrosoftDefenderEndpointUnmatchedMachine,
} from "./transport";

export const DEFENDER_MARK = { kind: "connector", id: "microsoft_defender_endpoint" } as const;

export const SENSOR_COVERAGE_RULE_ID = "microsoft-defender-endpoint-sensor-coverage";
export const DEFENDER_SCOPE = "https://api.securitycenter.microsoft.com/.default";
export const GRAPH_SCOPE = "https://graph.microsoft.com/.default";
export const MACHINE_READ_ALL_PERMISSION = "Machine.Read.All";
export const VULNERABILITY_READ_ALL_PERMISSION = "Vulnerability.Read.All";
export const SECURITY_ALERT_READ_ALL_PERMISSION = "SecurityAlert.Read.All";
export const SECURITY_INCIDENT_READ_ALL_PERMISSION = "SecurityIncident.Read.All";
export const THREAT_HUNTING_READ_ALL_PERMISSION = "ThreatHunting.Read.All";

export const DEFENDER_API_PERMISSIONS: ReadonlySet<string> = new Set([
  MACHINE_READ_ALL_PERMISSION,
  VULNERABILITY_READ_ALL_PERMISSION,
]);

export const GRAPH_API_PERMISSIONS: ReadonlySet<string> = new Set([
  SECURITY_ALERT_READ_ALL_PERMISSION,
  SECURITY_INCIDENT_READ_ALL_PERMISSION,
]);

export const DEFENDER_RULES = [
  {
    ruleId: SENSOR_COVERAGE_RULE_ID,
    title: "Every managed computer is onboarded to Defender for Endpoint and reporting",
  },
] as const;

export const CREDENTIAL_LABELS: Record<MicrosoftDefenderEndpointCredentialSource, string> = {
  client_secret: "Client secret file",
  client_certificate: "Client certificate file",
};

export const PLATFORM_LABELS: Record<DeviceRosterPlatform, string> = {
  macos: "macOS",
  windows: "Windows",
  linux: "Linux",
  ios: "iOS",
  ipados: "iPadOS",
  android: "Android",
  chromeos: "ChromeOS",
  other: "Other",
};

export const MATCHED_BY_LABELS: Record<MicrosoftDefenderEndpointMatchedBy, string> = {
  entra_device_id: "Matched by Entra device ID",
  hostname: "Matched by hostname",
};

/** Research names emitted in `missingParameters[]`, mapped to Test Settings labels. */
export const PARAMETER_LABELS: Record<string, string> = {
  maxDaysSinceLastSeen: "Last-seen window",
  excludedDeviceNames: "Excluded device names",
};

export const COVERAGE_KINDS: Record<MicrosoftDefenderEndpointAssessment["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

export type CatalogLoadState = "loading" | "error" | "ready";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

export type DefenderTestRow = {
  ruleId: string;
  title: string;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  scopeSummary: string | null;
  scopeDetail: string | null;
  checkedAt: string | null;
  checkId: string | null;
};

export function parameterLabel(researchName: string): string {
  return PARAMETER_LABELS[researchName] ?? researchName;
}

export function formatLastSeenWindow(days: number): string {
  return days === 1 ? "1 day" : `${days} days`;
}

export function formatExcludedDeviceNames(names: readonly string[] | null): string {
  if (names === null) return "Not set";
  if (names.length === 0) return "None";
  if (names.length <= 2) return names.join(", ");
  return `${names.slice(0, 2).join(", ")} (+${names.length - 2} more)`;
}

export function computerDisplayName(computer: Pick<
  MicrosoftDefenderEndpointComputerResult,
  "deviceId" | "name" | "serialNumber"
>): string {
  return computer.name?.trim() || computer.serialNumber?.trim() || computer.deviceId;
}

export function machineDisplayName(machine: Pick<
  MicrosoftDefenderEndpointUnmatchedMachine,
  "machineId" | "computerDnsName"
>): string {
  return machine.computerDnsName?.trim() || machine.machineId;
}

/**
 * Whether `GET /api/machines` explicitly returned page-1 HTTP 404 (no machines reported within the
 * tenant's retention window), independent of aggregate multi-rule connection health.
 */
export function isNoMachinesInRetention(connection: MicrosoftDefenderEndpointConnection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null) return false;
  return run.machinesError === "no_machines_in_retention";
}

/**
 * Whether `GET /api/machines` succeeded cleanly while the workspace lacked a complete device
 * roster, regardless of whether a companion endpoint degraded aggregate connection health.
 */
export function isMissingOrIncompleteRoster(connection: MicrosoftDefenderEndpointConnection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null || run.machinesError !== null) return false;
  return (
    !hasCompleteCollection(run.assessment)
    && run.assessment.coverageReasons.includes("source_unavailable")
  );
}

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, targetId: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = targetId
    ? entry.scopes.filter((scope) => scope.targetId === targetId)
    : entry.scopes;
  if (matching.length === 0) return undefined;
  return [...matching].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function formatAssessmentScope(connection: MicrosoftDefenderEndpointConnection): {
  summary: string | null;
  detail: string | null;
} {
  const run = connection.latestRun;
  if (!run) return { summary: null, detail: null };
  if (run.failure !== null) return { summary: "Authentication failed", detail: null };
  const { assessment } = run;
  if (!hasCompleteCollection(assessment)) {
    if (isNoMachinesInRetention(connection)) {
      return { summary: "No machines in retention", detail: null };
    }
    if (isMissingOrIncompleteRoster(connection)) {
      return {
        summary: assessment.rosterSource ? "Incomplete device roster" : "No device roster",
        detail: assessment.rosterSource,
      };
    }
    if (assessment.coverageReasons.includes("missing_permission")) {
      return { summary: "Permission missing", detail: MACHINE_READ_ALL_PERMISSION };
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return { summary: "Rate limited", detail: null };
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return { summary: "Pagination interrupted", detail: null };
    }
    return { summary: "Not read in full", detail: null };
  }

  const parts: string[] = [];
  if (assessment.notOnboarded > 0) parts.push(`${assessment.notOnboarded} not onboarded`);
  if (assessment.stale > 0) parts.push(`${assessment.stale} stale`);
  if (assessment.unmatched > 0) parts.push(`${assessment.unmatched} unmatched`);
  if (assessment.undecided > 0) parts.push(`${assessment.undecided} undecided`);
  if (assessment.excluded > 0) parts.push(`${assessment.excluded} excluded`);
  return {
    summary: `${assessment.onboarded} of ${assessment.inScope} onboarded`,
    detail: parts.length > 0 ? parts.join(" · ") : assessment.rosterSource,
  };
}

export function buildDefenderTestRows(
  connection: MicrosoftDefenderEndpointConnection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): DefenderTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: DefenderTestRow[] = [];
  const run = connection.latestRun;
  const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

  const toRow = (ruleId: string, fallbackTitle: string): DefenderTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.tenantId);
    const title = entry?.title ?? fallbackTitle;

    if (ruleId === SENSOR_COVERAGE_RULE_ID) {
      if (!run) {
        if (scope) {
          return {
            ruleId,
            title,
            status: "ready",
            result: scope.result,
            coverage: COVERAGE_KINDS[scope.coverage],
            coverageReasons: scope.coverageReasons,
            unsetSettings: scope.unsetSettings,
            scopeSummary: null,
            scopeDetail: null,
            checkedAt: scope.checkedAt,
            checkId: scope.checkId,
          };
        }
        return {
          ruleId,
          title,
          status: catalogState === "loading" ? "loading" : catalogState === "error" ? "unavailable" : "ready",
          result: catalogState === "ready" ? "not_run" : null,
          coverage: null,
          coverageReasons: [],
          scopeSummary: null,
          scopeDetail: null,
          checkedAt: null,
          checkId: null,
        };
      }
      const scopeMatchesRun = scope !== undefined
        && ((run.checkId !== "" && scope.checkId === run.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      const scopeInfo = formatAssessmentScope(connection);
      return {
        ruleId,
        title,
        status: "ready",
        result: run.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          run.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          run.assessment.missingParameters,
          parameterLabel,
        ),
        scopeSummary: scopeInfo.summary,
        scopeDetail: scopeInfo.detail,
        checkedAt: run.finishedAt,
        checkId: run.checkId,
      };
    }

    // Any future non-primary Defender rules never fall back to `latestRun.checkId`.
    const catalogMatchesRun = run !== null
      && scope !== undefined
      && Number.isFinite(runFinishedAt)
      && timestampMs(scope.checkedAt) === runFinishedAt;
    if (catalogState !== "ready") {
      return {
        ruleId,
        title,
        status: catalogState === "loading" ? "loading" : "unavailable",
        result: null,
        coverage: null,
        coverageReasons: [],
        scopeSummary: null,
        scopeDetail: null,
        checkedAt: null,
        checkId: null,
      };
    }
    return {
      ruleId,
      title,
      status: "ready",
      result: scope?.result ?? "not_run",
      coverage: scope ? COVERAGE_KINDS[scope.coverage] : null,
      coverageReasons: scope?.coverageReasons ?? [],
      unsetSettings: scope?.unsetSettings,
      scopeSummary: null,
      scopeDetail: null,
      checkedAt: scope?.checkedAt ?? null,
      checkId: catalogMatchesRun || !run ? (scope?.checkId ?? null) : null,
    };
  };

  for (const rule of DEFENDER_RULES) {
    seen.add(rule.ruleId);
    rows.push(toRow(rule.ruleId, rule.title));
  }

  for (const entry of entries ?? []) {
    if (entry.provider === "microsoft_defender_endpoint" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }

  return rows;
}

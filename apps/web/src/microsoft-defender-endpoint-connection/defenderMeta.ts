import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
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
    get title() { return connectorText("providers.microsoftDefenderEndpoint.everyManagedComputerIsOnboardedToDefenderFor"); },
  },
] as const;

export const CREDENTIAL_LABELS: Record<MicrosoftDefenderEndpointCredentialSource, string> = {
  get client_secret() { return connectorText("providers.common.clientSecretFile"); },
  get client_certificate() { return connectorText("providers.common.clientCertificateFile"); },
};

export const PLATFORM_LABELS: Record<DeviceRosterPlatform, string> = {
  macos: "macOS",
  get windows() { return connectorText("providers.common.windows"); },
  get linux() { return connectorText("providers.common.linux"); },
  ios: "iOS",
  ipados: "iPadOS",
  get android() { return connectorText("providers.common.android"); },
  get chromeos() { return connectorText("providers.common.chromeos"); },
  get other() { return connectorText("providers.common.other"); },
};

export const MATCHED_BY_LABELS: Record<MicrosoftDefenderEndpointMatchedBy, string> = {
  get entra_device_id() { return connectorText("providers.microsoftDefenderEndpoint.matchedByEntraDeviceID"); },
  get hostname() { return connectorText("providers.microsoftDefenderEndpoint.matchedByHostname"); },
};

/** Research names emitted in `missingParameters[]`, mapped to Test Settings labels. */
export const PARAMETER_LABELS: Record<string, string> = {
  get maxDaysSinceLastSeen() { return connectorText("providers.microsoftDefenderEndpoint.lastSeenWindow"); },
  get excludedDeviceNames() { return connectorText("providers.microsoftDefenderEndpoint.excludedDeviceNames"); },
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
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

export function formatExcludedDeviceNames(names: readonly string[] | null): string {
  if (names === null) return connectorText("providers.common.notSet");
  if (names.length === 0) return connectorText("providers.common.none");
  if (names.length <= 2) return names.join(", ");
  return connectorText("providers.common.more", { v0: names.slice(0, 2).join(", "), v1: names.length - 2 });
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
  if (run.failure !== null) return { summary: connectorText("providers.microsoftDefenderEndpoint.authenticationFailed"), detail: null };
  const { assessment } = run;
  if (!hasCompleteCollection(assessment)) {
    if (isNoMachinesInRetention(connection)) {
      return { summary: connectorText("providers.microsoftDefenderEndpoint.noMachinesInRetention"), detail: null };
    }
    if (isMissingOrIncompleteRoster(connection)) {
      return {
        summary: assessment.rosterSource ? connectorText("providers.microsoftDefenderEndpoint.incompleteDeviceRoster") : connectorText("providers.microsoftDefenderEndpoint.noDeviceRoster"),
        detail: assessment.rosterSource,
      };
    }
    if (assessment.coverageReasons.includes("missing_permission")) {
      return { summary: connectorText("providers.microsoftDefenderEndpoint.permissionMissing"), detail: MACHINE_READ_ALL_PERMISSION };
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return { summary: connectorText("providers.microsoftDefenderEndpoint.rateLimited"), detail: null };
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return { summary: connectorText("providers.microsoftDefenderEndpoint.paginationInterrupted"), detail: null };
    }
    return { summary: connectorText("providers.microsoftDefenderEndpoint.notReadInFull"), detail: null };
  }

  const parts: string[] = [];
  if (assessment.notOnboarded > 0) parts.push(connectorText("providers.microsoftDefenderEndpoint.notOnboarded", { v0: assessment.notOnboarded }));
  if (assessment.stale > 0) parts.push(connectorText("providers.microsoftDefenderEndpoint.stale", { v0: assessment.stale }));
  if (assessment.unmatched > 0) parts.push(connectorText("providers.microsoftDefenderEndpoint.unmatched", { v0: assessment.unmatched }));
  if (assessment.undecided > 0) parts.push(connectorText("providers.common.undecided", { v0: formatCount(assessment.undecided) }));
  if (assessment.excluded > 0) parts.push(connectorText("providers.common.excluded", { v0: formatCount(assessment.excluded) }));
  return {
    summary: connectorText("providers.microsoftDefenderEndpoint.ofOnboarded", { v0: formatCount(assessment.onboarded), v1: formatCount(assessment.inScope) }),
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

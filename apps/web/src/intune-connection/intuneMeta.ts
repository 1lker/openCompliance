import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { resolveRunUnsetSettings } from "../connectors/runCoverage";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type {
  IntuneConnection,
  IntuneCredentialSource,
  IntuneOwnerType,
  IntunePlatform,
  IntuneRun,
} from "./transport";

export const INTUNE_MARK = { kind: "connector", id: "intune" } as const;

export const DISK_ENCRYPTION_RULE_ID = "microsoft-intune.disk-encryption";
export const ANTIMALWARE_POLICY_RULE_ID = "microsoft-intune.antimalware-policy";
export const DEFENDER_PROTECTION_RULE_ID = "microsoft-intune.defender-protection-state";
export const DEFENDER_TAMPER_RULE_ID = "microsoft-intune.defender-tamper-protection";

export const INTUNE_RULES = [
  {
    ruleId: DISK_ENCRYPTION_RULE_ID,
    get shortTitle() { return connectorText("providers.common.diskEncryption"); },
    get title() { return connectorText("providers.intune.diskEncryptionOnIntuneManagedDevices"); },
  },
  {
    ruleId: ANTIMALWARE_POLICY_RULE_ID,
    get shortTitle() { return connectorText("providers.intune.antiMalwarePolicy"); },
    get title() { return connectorText("providers.intune.antiMalwareCompliancePolicyOnIntuneWindowsDevices"); },
  },
  {
    ruleId: DEFENDER_PROTECTION_RULE_ID,
    get shortTitle() { return connectorText("providers.intune.defenderProtectionState"); },
    get title() { return connectorText("providers.intune.microsoftDefenderProtectionStateOnIntuneWindowsDevices"); },
  },
  {
    ruleId: DEFENDER_TAMPER_RULE_ID,
    get shortTitle() { return connectorText("providers.intune.defenderTamperProtection"); },
    get title() { return connectorText("providers.intune.microsoftDefenderTamperProtectionOnIntuneWindowsDevices"); },
  },
] as const;

export const CREDENTIAL_LABELS: Record<IntuneCredentialSource, string> = {
  get client_secret() { return connectorText("providers.common.clientSecretFile"); },
  get client_certificate() { return connectorText("providers.common.clientCertificateFile"); },
};

export const PLATFORM_LABELS: Record<IntunePlatform, string> = {
  get windows() { return connectorText("providers.common.windows"); },
  macos: "macOS",
  ios: "iOS",
  ipados: "iPadOS",
  get android() { return connectorText("providers.common.android"); },
  get linux() { return connectorText("providers.common.linux"); },
};

export const OWNER_TYPE_LABELS: Record<IntuneOwnerType, string> = {
  get company() { return connectorText("providers.intune.company"); },
  get personal() { return connectorText("providers.common.personal"); },
  get unknown() { return connectorText("providers.common.unknown"); },
};

/** Research names emitted in `missingParameters[]`, mapped to Test Settings labels. */
export const PARAMETER_LABELS: Record<string, string> = {
  get maxDaysSinceLastSync() { return connectorText("providers.intune.lastSyncWindow"); },
  get includedOwnerTypes() { return connectorText("providers.intune.ownerTypesInScope"); },
  get includedPlatforms() { return connectorText("providers.common.platformsInScope"); },
  get selectedCompliancePolicyIds() { return connectorText("providers.intune.selectedAntiMalwareCompliancePolicies"); },
  get excludedDeviceIds() { return connectorText("providers.intune.excludedDeviceIDs"); },
};

export const COVERAGE_KINDS: Record<IntuneRun["diskEncryption"]["coverage"], Coverage> = {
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

export type IntuneTestRow = {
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

export function formatSyncWindow(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

export function formatPlatforms(platforms: readonly IntunePlatform[] | null): string {
  if (platforms === null) return connectorText("providers.common.notSet");
  if (platforms.length === 0) return connectorText("providers.common.none");
  return platforms.map((platform) => PLATFORM_LABELS[platform]).join(", ");
}

export function formatOwnerTypes(owners: readonly IntuneOwnerType[] | null): string {
  if (owners === null) return connectorText("providers.common.notSet");
  if (owners.length === 0) return connectorText("providers.common.none");
  return owners.map((owner) => OWNER_TYPE_LABELS[owner]).join(", ");
}

export function formatPolicyIds(policyIds: readonly string[] | null): string {
  if (policyIds === null) return connectorText("providers.common.notSet");
  if (policyIds.length === 0) return connectorText("providers.common.none");
  if (policyIds.length <= 2) return policyIds.join(", ");
  return connectorText("providers.common.more", { v0: policyIds.slice(0, 2).join(", "), v1: policyIds.length - 2 });
}

export function formatExcludedDevices(ids: readonly string[]): string | null {
  if (ids.length === 0) return null;
  return connectorText("providers.intune.excludedDevices", { count: ids.length, amount: formatCount(ids.length) });
}

export function deviceDisplayName(device: {
  id: string;
  deviceName: string | null;
  serialNumber: string | null;
}): string {
  return device.deviceName?.trim() || device.serialNumber?.trim() || device.id;
}

export function deviceOsLabel(device: {
  operatingSystem: string | null;
  osVersion: string | null;
}): string {
  const os = device.operatingSystem?.trim();
  const version = device.osVersion?.trim();
  if (os && version) return `${os} ${version}`;
  if (os) return os;
  return connectorText("providers.common.platformNotReported");
}

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, targetId: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const scopes = targetId === null
    ? entry.scopes
    : entry.scopes.filter((scope) => scope.targetId === targetId);
  if (scopes.length === 0) return undefined;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

type RuleRunSnapshot = {
  outcome: CheckResult;
  coverage: Coverage;
  coverageReasons: CoverageReason[];
  missingParameters: readonly string[];
  scopeSummary: string | null;
  scopeDetail: string | null;
};

function countDetail(failing: number, failingLabel: string, undecided: number): string | null {
  const parts: string[] = [];
  if (failing > 0) parts.push(`${failing} ${failingLabel}`);
  if (undecided > 0) parts.push(connectorText("providers.common.undecided", { v0: formatCount(undecided) }));
  return parts.length > 0 ? parts.join(" · ") : null;
}

function formatScopeCount(passing: number, inScope: number, word: string): string {
  return inScope === 0 ? connectorText("providers.intune.0DevicesInScope") : connectorText("providers.common.of", { v0: formatCount(passing), v1: formatCount(inScope), v2: word });
}

function ruleRunSnapshot(run: IntuneRun, ruleId: string): RuleRunSnapshot | null {
  if (ruleId === DISK_ENCRYPTION_RULE_ID) {
    const assessment = run.diskEncryption;
    return {
      outcome: assessment.outcome,
      coverage: COVERAGE_KINDS[assessment.coverage],
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      scopeSummary: run.failure ? null : formatScopeCount(assessment.encrypted, assessment.inScope, connectorText("providers.intune.scopeEncrypted")),
      scopeDetail: run.failure ? null : countDetail(assessment.notEncrypted, connectorText("providers.intune.notEncrypted"), assessment.undecided),
    };
  }
  if (ruleId === ANTIMALWARE_POLICY_RULE_ID) {
    const assessment = run.antimalwarePolicy;
    return {
      outcome: assessment.outcome,
      coverage: COVERAGE_KINDS[assessment.coverage],
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      scopeSummary: run.failure ? null : formatScopeCount(assessment.compliant, assessment.inScope, connectorText("providers.intune.scopeCompliant")),
      scopeDetail: run.failure ? null : countDetail(assessment.nonCompliant, "non-compliant", assessment.undecided),
    };
  }
  if (ruleId === DEFENDER_PROTECTION_RULE_ID) {
    const assessment = run.defenderProtectionState;
    return {
      outcome: assessment.outcome,
      coverage: COVERAGE_KINDS[assessment.coverage],
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      scopeSummary: run.failure ? null : formatScopeCount(assessment.protected, assessment.inScope, connectorText("providers.intune.scopeProtected")),
      scopeDetail: run.failure ? null : countDetail(assessment.unprotected, "unprotected", assessment.undecided),
    };
  }
  if (ruleId === DEFENDER_TAMPER_RULE_ID && run.defenderTamperProtection) {
    const assessment = run.defenderTamperProtection;
    return {
      outcome: assessment.outcome,
      coverage: COVERAGE_KINDS[assessment.coverage],
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      scopeSummary: run.failure ? null : formatScopeCount(assessment.protected, assessment.inScope, connectorText("providers.intune.scopeProtected")),
      scopeDetail: run.failure ? null : countDetail(assessment.unprotected, "unprotected", assessment.undecided),
    };
  }
  return null;
}

/**
 * Builds table rows for every Microsoft Intune test.
 *
 * `IntuneRun.checkId` stores only the primary `microsoft-intune.disk-encryption` check ID, so
 * non-primary rules resolve their "Open check" link solely from their own `TestCatalogEntry` scope
 * for this tenant when that scope matches `latestRun.finishedAt`.
 */
export function buildIntuneTestRows(
  connection: IntuneConnection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
  targetId: string | null = connection.tenantId,
): IntuneTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: IntuneTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): IntuneTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, targetId);
    const run = connection.latestRun;
    const snapshot = run ? ruleRunSnapshot(run, ruleId) : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (run && snapshot && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      // Only the primary disk-encryption rule may fall back to `latestRun.checkId`.
      // Non-primary rules only link a catalog scope when it belongs to this run's timestamp.
      const scopeMatchesRun = scope !== undefined
        && Number.isFinite(runFinishedAt)
        && timestampMs(scope.checkedAt) === runFinishedAt;
      const checkId = ruleId === DISK_ENCRYPTION_RULE_ID
        ? run.checkId
        : (scopeMatchesRun ? (scope.checkId ?? null) : null);
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        status: "ready",
        result: snapshot.outcome,
        coverage: snapshot.coverage,
        coverageReasons: snapshot.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          snapshot.coverageReasons,
          scope,
          scopeMatchesRun,
          snapshot.missingParameters,
          parameterLabel,
        ),
        scopeSummary: snapshot.scopeSummary,
        scopeDetail: snapshot.scopeDetail,
        checkedAt: run.finishedAt,
        checkId,
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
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

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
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
      title: entry?.title ?? fallbackTitle,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      scopeSummary: null,
      scopeDetail: null,
      checkedAt: null,
      checkId: null,
    };
  };

  const baseTests = connection.tests.length > 0
    ? connection.tests.map((test) => ({ ruleId: test.ruleId, title: test.title }))
    : INTUNE_RULES.map((rule) => ({ ruleId: rule.ruleId, title: rule.title }));

  for (const test of baseTests) {
    if (seen.has(test.ruleId)) continue;
    seen.add(test.ruleId);
    rows.push(toRow(test.ruleId, test.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "intune" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

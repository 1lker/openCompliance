import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { hasCompleteCollection, resolveRunUnsetSettings } from "../connectors/runCoverage";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import {
  TRAINING_COMPLETION_RULE_ID,
  type Knowbe4Assessment,
  type Knowbe4Connection,
  type Knowbe4Run,
} from "./transport";

export const KNOWBE4_MARK = { kind: "connector", id: "knowbe4" } as const;

export const KNOWBE4_RULES = [
  {
    ruleId: TRAINING_COMPLETION_RULE_ID,
    get title() { return connectorText("providers.knowbe4.everyActivePersonCompletedSecurityAwarenessTrainingIn"); },
  },
] as const;

/** Research names emitted in `missingParameters[]`, mapped to Test Settings labels. */
export const PARAMETER_LABELS: Readonly<Record<string, string>> = {
  get trainingWindowDays() { return connectorText("providers.knowbe4.trainingCompletionWindow"); },
  get onboardingGraceDays() { return connectorText("providers.knowbe4.newHireOnboardingGraceDays"); },
  get excludedEmails() { return connectorText("providers.knowbe4.excludedWorkEmails"); },
};

export const OFFICIAL_KNOWBE4_REGIONS: Readonly<Record<string, string>> = {
  get "https://us.api.knowbe4.com"() { return connectorText("providers.knowbe4.usUsApiKnowbe4Com"); },
  get "https://eu.api.knowbe4.com"() { return connectorText("providers.knowbe4.euEuApiKnowbe4Com"); },
  get "https://ca.api.knowbe4.com"() { return connectorText("providers.knowbe4.caCaApiKnowbe4Com"); },
  get "https://uk.api.knowbe4.com"() { return connectorText("providers.knowbe4.ukUkApiKnowbe4Com"); },
  get "https://de.api.knowbe4.com"() { return connectorText("providers.knowbe4.deDeApiKnowbe4Com"); },
};

export const COVERAGE_KINDS: Record<Knowbe4Assessment["coverage"], Coverage> = {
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

export type KnowBe4TestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

export function parameterLabel(researchName: string): string {
  return PARAMETER_LABELS[researchName] ?? researchName;
}

export function knowBe4RegionLabel(baseUrl: string | null, regionLabel: string | null): string {
  if (baseUrl && Object.hasOwn(OFFICIAL_KNOWBE4_REGIONS, baseUrl)) {
    return OFFICIAL_KNOWBE4_REGIONS[baseUrl]!;
  }
  if (regionLabel && baseUrl) {
    return `${regionLabel.toUpperCase()} (${baseUrl.replace(/^https?:\/\//, "")})`;
  }
  if (baseUrl) return baseUrl.replace(/^https?:\/\//, "");
  if (regionLabel) return regionLabel.toUpperCase();
  return connectorText("providers.common.notAvailable");
}

export function formatDays(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

export function formatExcludedEmails(emails: readonly string[] | null): string {
  if (emails === null) return connectorText("providers.common.notSet");
  if (emails.length === 0) return connectorText("providers.common.none");
  if (emails.length <= 2) return emails.join(", ");
  return connectorText("providers.common.excluded", { v0: formatCount(emails.length) });
}

export function rosterFactText(run: Knowbe4Run | null): string {
  if (!run) return connectorText("providers.common.readOnNextRun");
  if (run.failure !== null) return connectorText("providers.common.notRead");
  if (!run.assessment.rosterSource) return connectorText("providers.common.noneRecorded");
  return run.assessment.rosterComplete
    ? run.assessment.rosterSource
    : connectorText("providers.common.incomplete", { v0: run.assessment.rosterSource });
}

/** Whether the latest run read KnowBe4 cleanly, but the workspace lacked a complete HR roster. */
export function isMissingOrIncompleteRoster(connection: Knowbe4Connection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null) return false;
  return (
    connection.health === "verified"
    && !hasCompleteCollection(run.assessment)
    && (!run.assessment.rosterSource || !run.assessment.rosterComplete)
  );
}

/** Whether KnowBe4 returned anonymized or unidentifiable user or enrolment records. */
export function isAnonymizedOrUnidentifiableResponse(connection: Knowbe4Connection): boolean {
  const run = connection.latestRun;
  return Boolean(run && run.failure === null && run.assessment.anonymizedConsole);
}

export function notEvaluatedReason(connection: Knowbe4Connection, runLabel: string): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.knowbe4.noRunYetReconnectKnowBe4ToCompareActive")
      : connectorText("providers.knowbe4.noRunYetChooseToReadUsersCampaigns", { v0: runLabel });
  }
  if (run.failure !== null) {
    return connectorText("providers.knowbe4.theLatestRunCouldNotReadTheKnowBe4");
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return connectorText("providers.knowbe4.knowbe4RefusedAccessToARequiredReportingAPI");
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.knowbe4.knowbe4RateLimitedTheReportingAPIListingSo");
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.knowbe4.knowbe4CursorPaginationEndedEarlyOrRepeatedA");
  }
  if (connection.health === "revoked") {
    return connectorText("providers.knowbe4.knowbe4RefusedTheReportingAPIBearerTokenSo");
  }
  if (run.assessment.coverageReasons.includes("out_of_licence")) {
    return connectorText("providers.knowbe4.thisKnowBe4SubscriptionPlanDoesNotIncludeReporting");
  }
  if (isMissingOrIncompleteRoster(connection)) {
    return run.assessment.rosterSource
      ? connectorText("providers.knowbe4.theLatestHRRosterFromIsIncompleteSo", { v0: run.assessment.rosterSource })
      : connectorText("providers.knowbe4.noHRRosterIsRecordedForThisWorkspace");
  }
  if (isAnonymizedOrUnidentifiableResponse(connection)) {
    return connectorText("providers.knowbe4.knowbe4ReturnedAnonymizedOrUnidentifiableUserOrEnrolment");
  }
  return connectorText("providers.knowbe4.theLatestRunDidNotReadKnowBe4Training");
}

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, baseUrl: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = baseUrl
    ? entry.scopes.filter((scope) => scope.targetId === baseUrl)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

export function buildKnowBe4TestRows(
  connection: Knowbe4Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): KnowBe4TestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: KnowBe4TestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): KnowBe4TestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.baseUrl);
    const run = connection.latestRun;
    const isTrainingRule = ruleId === TRAINING_COMPLETION_RULE_ID;
    const summary = isTrainingRule
      && run
      && run.failure === null
      && hasCompleteCollection(run.assessment)
      && run.assessment.inScope > 0
      ? run.assessment.withinOnboardingGrace > 0
        ? connectorText("providers.knowbe4.ofCompletedWithinOnboardingGrace", { v0: formatCount(run.assessment.completed), v1: formatCount(run.assessment.inScope), v2: run.assessment.withinOnboardingGrace })
        : connectorText("providers.common.ofCompleted", { v0: formatCount(run.assessment.completed), v1: formatCount(run.assessment.inScope) })
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (isTrainingRule && run && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((run.checkId !== "" && scope.checkId === run.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary,
        status: "ready",
        result: run.assessment.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          run.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          run.assessment.missingParameters,
          parameterLabel,
        ),
        checkedAt: run.finishedAt,
        checkId: run.checkId || null,
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary: null,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        unsetSettings: scope.unsetSettings,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary: null,
        status: catalogState === "loading" ? "loading" : "unavailable",
        result: null,
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      };
    }

    return {
      ruleId,
      title: entry?.title ?? fallbackTitle,
      summary: null,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of KNOWBE4_RULES) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "knowbe4" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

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
    title: "Every active person completed security awareness training in the window",
  },
] as const;

/** Research names emitted in `missingParameters[]`, mapped to Test Settings labels. */
export const PARAMETER_LABELS: Readonly<Record<string, string>> = {
  trainingWindowDays: "Training completion window",
  onboardingGraceDays: "New-hire onboarding grace days",
  excludedEmails: "Excluded work emails",
};

export const OFFICIAL_KNOWBE4_REGIONS: Readonly<Record<string, string>> = {
  "https://us.api.knowbe4.com": "US (us.api.knowbe4.com)",
  "https://eu.api.knowbe4.com": "EU (eu.api.knowbe4.com)",
  "https://ca.api.knowbe4.com": "CA (ca.api.knowbe4.com)",
  "https://uk.api.knowbe4.com": "UK (uk.api.knowbe4.com)",
  "https://de.api.knowbe4.com": "DE (de.api.knowbe4.com)",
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
  return "Not available";
}

export function formatDays(days: number | null): string {
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

export function formatExcludedEmails(emails: readonly string[] | null): string {
  if (emails === null) return "Not set";
  if (emails.length === 0) return "None";
  if (emails.length <= 2) return emails.join(", ");
  return `${emails.length} excluded`;
}

export function rosterFactText(run: Knowbe4Run | null): string {
  if (!run) return "Read on next run";
  if (run.failure !== null) return "Not read";
  if (!run.assessment.rosterSource) return "None recorded";
  return run.assessment.rosterComplete
    ? run.assessment.rosterSource
    : `${run.assessment.rosterSource} (incomplete)`;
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

/**
 * Whether KnowBe4 answered cleanly with a complete HR roster, yet collection stayed incomplete
 * with `source_unavailable` (e.g., KnowBe4 returned anonymized or unidentifiable user/enrolment records).
 */
export function isAnonymizedOrUnidentifiableResponse(connection: Knowbe4Connection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null) return false;
  return (
    connection.health === "verified"
    && !hasCompleteCollection(run.assessment)
    && Boolean(run.assessment.rosterSource)
    && run.assessment.rosterComplete
    && run.assessment.coverageReasons.includes("source_unavailable")
  );
}

export function notEvaluatedReason(connection: Knowbe4Connection, runLabel: string): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect KnowBe4 to compare active HR roster people against KnowBe4 training enrolments."
      : `No run yet. Choose ${runLabel} to read users, campaigns, and enrolments from KnowBe4 and match them against the HR roster.`;
  }
  if (run.failure !== null) {
    return "The latest run could not read the KnowBe4 Reporting API key file, so no active people were evaluated.";
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return "KnowBe4 refused access to a required Reporting API endpoint, so no active people were evaluated.";
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return "KnowBe4 rate-limited the Reporting API listing, so no active people were evaluated.";
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return "KnowBe4 cursor pagination ended early or repeated a cursor, so no active people were evaluated.";
  }
  if (connection.health === "revoked") {
    return "KnowBe4 refused the Reporting API Bearer token, so no active people were evaluated.";
  }
  if (run.assessment.coverageReasons.includes("out_of_licence")) {
    return "This KnowBe4 subscription plan does not include Reporting API access, so no active people were evaluated.";
  }
  if (isMissingOrIncompleteRoster(connection)) {
    return run.assessment.rosterSource
      ? `The latest HR roster from ${run.assessment.rosterSource} is incomplete, so no active people were evaluated.`
      : "No HR roster is recorded for this workspace yet, so no active people were evaluated.";
  }
  if (isAnonymizedOrUnidentifiableResponse(connection)) {
    return "KnowBe4 returned anonymized or unidentifiable user or enrolment records, so training completion could not be evaluated.";
  }
  return "The latest run did not read KnowBe4 training records in full, so no active people were evaluated.";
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
      ? `${run.assessment.completed + run.assessment.withinOnboardingGrace} of ${run.assessment.inScope} completed`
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

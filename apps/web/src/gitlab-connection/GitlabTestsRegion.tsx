import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { type CheckResult } from "../ui/status/CheckResultBadge";
import { type Coverage } from "../ui/status/CoverageText";
import {
  GITLAB_SHIPPED_RULES,
  type GitlabRecordedCheck,
  type GitlabRunSummary,
} from "./transport";

export type GitlabCatalogState = "disabled" | "loading" | "error" | "ready";

type GitlabTestRow = {
  ruleId: string;
  title: string;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings: string[];
  checkedAt: string | null;
  checkId: string | null;
  projectCount: number;
};

const RESULT_PRIORITY: readonly CheckResult[] = [
  "failed",
  "insufficient_evidence",
  "passed",
  "not_applicable",
  "not_run",
];

const COVERAGE_KINDS: Record<GitlabRecordedCheck["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const COVERAGE_PRIORITY: readonly Coverage[] = ["not_assessed", "partial", "covered"];

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function worstResult(results: readonly CheckResult[]): CheckResult {
  for (const candidate of RESULT_PRIORITY) {
    if (results.includes(candidate)) return candidate;
  }
  return "not_run";
}

function worstCoverage(coverages: readonly Coverage[]): Coverage | null {
  for (const candidate of COVERAGE_PRIORITY) {
    if (coverages.includes(candidate)) return candidate;
  }
  return null;
}

function primaryCheck(checks: readonly GitlabRecordedCheck[]): GitlabRecordedCheck | undefined {
  for (const candidate of RESULT_PRIORITY) {
    const match = checks.find((check) => check.outcome === candidate);
    if (match) return match;
  }
  return checks[0];
}

function latestScope(entry: TestCatalogEntry | undefined): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  return [...entry.scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function primaryScope(scopes: readonly TestScopeState[]): TestScopeState | undefined {
  for (const candidate of RESULT_PRIORITY) {
    const match = scopes.find((scope) => scope.result === candidate);
    if (match) return match;
  }
  return scopes[0];
}

export function buildGitlabTestRows(
  latestRun: GitlabRunSummary | null,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: GitlabCatalogState,
): GitlabTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: GitlabTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): GitlabTestRow => {
    const entry = byId.get(ruleId);
    const title = entry?.title ?? fallbackTitle;
    const runChecks = latestRun?.checks.filter((check) => check.ruleId === ruleId) ?? [];
    const newestScope = latestScope(entry);
    const runTime = latestRun ? timestampMs(latestRun.finishedAt) : Number.NEGATIVE_INFINITY;
    const scopeTime = newestScope ? timestampMs(newestScope.checkedAt) : Number.NEGATIVE_INFINITY;

    if (runChecks.length > 0 && latestRun && (!newestScope || runTime >= scopeTime)) {
      const lead = primaryCheck(runChecks);
      return {
        ruleId,
        title,
        status: "ready",
        result: worstResult(runChecks.map((check) => check.outcome as CheckResult)),
        coverage: worstCoverage(runChecks.map((check) => COVERAGE_KINDS[check.coverage])),
        coverageReasons: [],
        unsetSettings: [],
        checkedAt: latestRun.finishedAt,
        checkId: lead?.checkId ?? null,
        projectCount: runChecks.length,
      };
    }

    if (entry && entry.scopes.length > 0 && newestScope) {
      const lead = primaryScope(entry.scopes) ?? newestScope;
      const reasons = [...new Set(entry.scopes.flatMap((scope) => scope.coverageReasons))];
      const unsetSettings = [...new Set(entry.scopes.flatMap((scope) => scope.unsetSettings ?? []))];
      return {
        ruleId,
        title,
        status: "ready",
        result: worstResult(entry.scopes.map((scope) => scope.result as CheckResult)),
        coverage: worstCoverage(entry.scopes.map((scope) => COVERAGE_KINDS[scope.coverage])),
        coverageReasons: reasons,
        unsetSettings,
        checkedAt: newestScope.checkedAt,
        checkId: lead.checkId,
        projectCount: entry.scopes.length,
      };
    }

    if (catalogState === "loading") {
      return {
        ruleId,
        title,
        status: "loading",
        result: null,
        coverage: null,
        coverageReasons: [],
        unsetSettings: [],
        checkedAt: null,
        checkId: null,
        projectCount: 0,
      };
    }

    if (catalogState === "error") {
      return {
        ruleId,
        title,
        status: "unavailable",
        result: null,
        coverage: null,
        coverageReasons: [],
        unsetSettings: [],
        checkedAt: null,
        checkId: null,
        projectCount: 0,
      };
    }

    return {
      ruleId,
      title,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      unsetSettings: [],
      checkedAt: null,
      checkId: null,
      projectCount: 0,
    };
  };

  for (const known of GITLAB_SHIPPED_RULES) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "gitlab" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

export function GitlabTestsRegion({
  latestRun,
  catalogEntries,
  catalogState,
  running,
  connected,
  scheduleEnabled,
}: {
  latestRun: GitlabRunSummary | null;
  catalogEntries: readonly TestCatalogEntry[] | undefined;
  catalogState: GitlabCatalogState;
  running: boolean;
  connected: boolean;
  scheduleEnabled: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const rows = buildGitlabTestRows(latestRun, catalogEntries, catalogState);

  const description = latestRun === null
    ? running
      ? t("providers.gitlab.collectionIsRunningNowResultsAppearHereWhen")
      : !connected
        ? t("providers.gitlab.noResultYetReconnectGitLabAndSelectProjects")
        : scheduleEnabled
          ? t("providers.gitlab.noResultYetSelectProjectsBelowTheNext")
          : t("providers.gitlab.noResultYetSelectProjectsBelowAndChoose")
    : t("providers.gitlab.latestResultsAcrossSelectedGitLabProjectsOpenA");

  return (
    <ConnectorTestsRegion isDescriptionShown
      running={running}
      description={description}
    >
      <ConnectorTestsTable
        label={t("providers.gitlab.gitlabTests")}
        labels={{ openCheck: t("providers.common.openCheck2") }}
        rows={rows.map((row) => ({
          ...row,
          summary: row.projectCount > 0
            ? t("providers.gitlab.projectsChecked", { count: row.projectCount, amount: connectorCount(row.projectCount) })
            : null,
        }))}
        running={running}
      />
    </ConnectorTestsRegion>
  );
}

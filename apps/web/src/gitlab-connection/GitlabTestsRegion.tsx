import { connectorCount } from "../connectors/connectorText";
import { isUnreadTarget } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { type CheckResult } from "../ui/status/CheckResultBadge";
import { type Coverage } from "../ui/status/CoverageText";
import {
  GITLAB_SHIPPED_RULES,
  type GitlabRecordedCheck,
  type GitlabRunSummary,
} from "./transport";
import { latestScope, timestampMs } from "../connectors/latestScope";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { connectorText } from "../connectors/connectorText";

export type GitlabCatalogState = "disabled" | "loading" | "error" | "ready";

type GitlabTestRow = {
  ruleId: string;
  title: string;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  isLapsed?: boolean;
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
    // A result that no longer counts, such as one of a project taken out of scope, says nothing about the test.
    const counted = entry?.scopes.filter((scope) => !scope.lapsed) ?? [];
    const lapsed = new Set(entry?.scopes.filter((scope) => scope.lapsed).map((scope) => scope.checkId));
    const ruleChecks = latestRun?.checks.filter((check) => check.ruleId === ruleId) ?? [];
    // A run can record several merge request windows of one project, and the catalogue names only the newest: once
    // that one lapsed, none of the project's others counts either.
    const standing = new Set(counted.map((scope) => scope.targetId));
    const lapsedProjects = new Set(ruleChecks
      .filter((check) => lapsed.has(check.checkId) && !standing.has(String(check.projectId)))
      .map((check) => check.projectId));
    const runChecks = ruleChecks.filter((check) => !lapsed.has(check.checkId) && !lapsedProjects.has(check.projectId));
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
      const lead = primaryScope(counted) ?? newestScope;
      const reasons = [...new Set(counted.filter((scope) => !isUnreadTarget(scope)).flatMap((scope) => scope.coverageReasons))];
      const unsetSettings = [...new Set(counted.flatMap((scope) => scope.unsetSettings ?? []))];
      return {
        ruleId,
        title,
        status: "ready",
        result: worstResult(counted.map((scope) => scope.result as CheckResult)),
        isLapsed: counted.length === 0,
        coverage: worstCoverage(counted.map((scope) => COVERAGE_KINDS[scope.coverage])),
        coverageReasons: reasons,
        unsetSettings,
        checkedAt: entry.scopes.filter((scope) => !isUnreadTarget(scope)).map((scope) => scope.checkedAt).sort().at(-1) ?? null,
        checkId: lead.checkId,
        projectCount: counted.filter((scope) => !isUnreadTarget(scope)).length,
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

/** GitLab's tests over every selected project, each with how many projects it read. */
export function gitlabTestRows(
  latestRun: GitlabRunSummary | null,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: GitlabCatalogState,
): ConnectorTestRow[] {
  return buildGitlabTestRows(latestRun, entries, catalogState).map((row) => ({
    ...row,
    summary: row.projectCount > 0
      ? connectorText("providers.gitlab.projectsChecked", { count: row.projectCount, amount: connectorCount(row.projectCount) })
      : null,
  }));
}

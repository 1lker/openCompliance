import type { IconName } from "@astryxdesign/core/Icon";
import type { Overview } from "../api";
import { type CoverageLag, formatBehind, RUN_REASONS } from "../collection-coverage/coverageText";
import type { FreshnessCounts, ScopeCheckOutcomes } from "../scoped-control-evidence/transport";
import { formatDateTime } from "../ui/format";
import { workspaceHref } from "../routes/paths";

export function evidenceHref(checkId: string) {
  return workspaceHref("evidence", { check: checkId });
}

export type CoverageSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | {
      phase: "ready";
      scopeStatus: "not_configured" | "unverified" | "recorded";
      repository: string | null;
      freshness: "unknown" | "unscheduled" | "current" | "stale";
      lastWindowComplete: boolean | null;
      hasCheckpoint: boolean;
    };

export type ScheduleSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | {
      phase: "ready";
      configured: boolean;
      enabled: boolean;
      requiresScopeRefresh: boolean;
      coverage?: CoverageLag | null;
    };

export type OverdueSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | {
      phase: "ready";
      scope: "mine" | "all";
      totalOverdue: number;
      firstRequestHref?: string;
    };

export type ScopedControlsSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | { phase: "ready_empty_scopes" }
  | {
      phase: "ready";
      scopeName: string;
      currentEvidence: number;
      /** Controls whose evidence on the current revision is stale; absent from older releases. */
      staleEvidence?: number;
      earlierEvidenceOnly: number;
      noEvidence: number;
      earlierScopeOnly: number;
      currentCheckOutcomes?: ScopeCheckOutcomes;
      freshness?: FreshnessCounts;
      firstCheckGapHref?: string;
      firstGapHref?: string;
      firstLinkedHref?: string;
    };

export type ExceptionsSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | {
      phase: "ready";
      pending: number;
      approved: number;
      firstOpenHref?: string;
    };

export type RemediationSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | {
      phase: "ready";
      openTasks: number;
      totalTasksShown: number;
    };

export type NeedsAttentionSnapshot =
  | { phase: "loading" | "unavailable" | "error" }
  | {
      phase: "ready";
      /** Records across every needs-attention group. */
      total: number;
      /** Applicable controls without current-revision evidence in any program scope entry. */
      scopeEvidenceGaps: number;
      firstScopeGapHref?: string;
      /** Approved exceptions past expiry while their check still fails. */
      expiredExceptions?: number;
      /** Open remediation tasks past their due date. */
      overdueRemediations?: number;
    };

export type WorkflowStageTone = "neutral" | "warning" | "error";
export type WorkflowStageReadiness = "ready" | "pending" | "unavailable" | "gap";

export interface OperatorWorkflowStage {
  id: "source" | "checks" | "controls" | "audit";
  title: string;
  statusLabel: string;
  statusTone: WorkflowStageTone;
  statusIcon: IconName;
  readiness: WorkflowStageReadiness;
  scopeCode?: string;
  summary: string;
  actionLabel: string;
  actionHref: string;
}

export interface WorkflowDerivationInput {
  isDemoWorkspace: boolean;
  overview?: Overview;
  coverage: CoverageSnapshot;
  schedule: ScheduleSnapshot;
  overdue: OverdueSnapshot;
  scopedControls: ScopedControlsSnapshot;
  exceptions: ExceptionsSnapshot;
  remediation: RemediationSnapshot;
  needsAttention?: NeedsAttentionSnapshot;
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** Expired exceptions and overdue remediation tasks, as the server counted them in Needs attention. */
function attentionNotes(needsAttention: NeedsAttentionSnapshot | undefined): string[] {
  if (needsAttention?.phase !== "ready") return [];
  const notes: string[] = [];
  const expired = needsAttention.expiredExceptions ?? 0;
  const overdue = needsAttention.overdueRemediations ?? 0;
  if (expired > 0) notes.push(`${plural(expired, "exception", "exceptions")} expired while failing`);
  if (overdue > 0) notes.push(plural(overdue, "remediation task overdue", "remediation tasks overdue"));
  return notes;
}

function deriveSourceStage({
  isDemoWorkspace,
  coverage,
  schedule,
}: Pick<WorkflowDerivationInput, "isDemoWorkspace" | "coverage" | "schedule">): OperatorWorkflowStage {
  if (isDemoWorkspace) {
    if (schedule.phase === "loading") {
      return {
        id: "source",
        title: "GitHub connection & coverage",
        statusLabel: "Loading coverage",
        statusTone: "neutral",
        statusIcon: "clock",
        readiness: "pending",
        summary: "Checking GitHub connector schedule status.",
        actionLabel: "Inspect connector scope",
        actionHref: workspaceHref("github"),
      };
    }

    if (schedule.phase === "ready") {
      if (!schedule.configured) {
        return {
          id: "source",
          title: "GitHub connection & coverage",
          statusLabel: "Not configured",
          statusTone: "warning",
          statusIcon: "warning",
          readiness: "gap",
          summary: "Configure a GitHub App connection to schedule and record checks.",
          actionLabel: "Configure GitHub scope",
          actionHref: workspaceHref("github"),
        };
      }

      if (schedule.requiresScopeRefresh) {
        return {
          id: "source",
          title: "GitHub connection & coverage",
          statusLabel: "Scope changed",
          statusTone: "warning",
          statusIcon: "warning",
          readiness: "gap",
          summary: "Save the schedule again to bind it to the current GitHub installation.",
          actionLabel: "Refresh schedule scope",
          actionHref: "#github-schedule-heading",
        };
      }

      if (!schedule.enabled) {
        return {
          id: "source",
          title: "GitHub connection & coverage",
          statusLabel: "Schedule disabled",
          statusTone: "warning",
          statusIcon: "warning",
          readiness: "gap",
          summary: "GitHub connection is configured; scheduled collection is currently off.",
          actionLabel: "Enable collection schedule",
          actionHref: "#github-schedule-heading",
        };
      }
    }

    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Coverage unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "Recorded GitHub source coverage is unavailable in the synthetic demo workspace.",
      actionLabel: "Inspect connector scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (coverage.phase === "loading") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Loading coverage",
      statusTone: "neutral",
      statusIcon: "clock",
      readiness: "pending",
      summary: "Loading GitHub repository scope and recorded collection coverage.",
      actionLabel: "Inspect connector scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (coverage.phase !== "ready") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Coverage unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "Recorded GitHub coverage could not be verified right now.",
      actionLabel: "Inspect connector scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (coverage.scopeStatus === "not_configured") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Not configured",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: "Connect a GitHub installation and repository scope to capture evidence.",
      actionLabel: "Configure GitHub scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (coverage.scopeStatus === "unverified") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Unverified scope",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: "Saved repository scope has no recorded verification check yet.",
      actionLabel: "Verify GitHub scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (schedule.phase === "loading") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Loading coverage",
      statusTone: "neutral",
      statusIcon: "clock",
      readiness: "pending",
      scopeCode: coverage.repository ?? undefined,
      summary: "Verifying scheduled GitHub collection settings for this repository scope.",
      actionLabel: "Inspect connector scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (schedule.phase !== "ready") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Coverage unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      scopeCode: coverage.repository ?? undefined,
      summary: "GitHub schedule status is unavailable; collection cadence cannot be confirmed.",
      actionLabel: "Review GitHub schedule",
      actionHref: "#github-schedule-heading",
    };
  }

  if (!schedule.configured) {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Not configured",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: "Configure a GitHub App connection to schedule and record checks.",
      actionLabel: "Configure GitHub scope",
      actionHref: workspaceHref("github"),
    };
  }

  if (schedule.requiresScopeRefresh) {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Scope changed",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: "Save the schedule again to bind it to the current GitHub installation.",
      actionLabel: "Refresh schedule scope",
      actionHref: "#github-schedule-heading",
    };
  }

  if (schedule.coverage?.state === "behind") {
    const lag = schedule.coverage;
    const reason = lag.lastIncompleteReason ? RUN_REASONS.get(lag.lastIncompleteReason) : undefined;
    const through = lag.coveredThrough
      ? `Covered through ${formatDateTime(lag.coveredThrough)}`
      : `Nothing collected since ${formatDateTime(lag.behindSince)}`;
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Collection behind",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: `${through}, ${formatBehind(lag.behindSince, lag.asOf)}.${reason ? ` ${reason}` : ""}`,
      actionLabel: "Review GitHub schedule",
      actionHref: "#github-schedule-heading",
    };
  }

  if (coverage.lastWindowComplete === false) {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Incomplete coverage",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: "Latest collection window did not capture complete pull request data.",
      actionLabel: "Review incomplete coverage",
      actionHref: "#recorded-github-coverage-heading",
    };
  }

  if (coverage.freshness === "stale") {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Stale coverage",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: "Recorded collection horizon is behind the scheduled interval.",
      actionLabel: "Refresh stale coverage",
      actionHref: "#recorded-github-coverage-heading",
    };
  }

  if (coverage.freshness === "unscheduled" || !schedule.enabled) {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Unscheduled",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: coverage.repository ?? undefined,
      summary: "Scope verified; enable scheduled runs to maintain continuous source coverage.",
      actionLabel: "Enable collection schedule",
      actionHref: "#github-schedule-heading",
    };
  }

  if (!coverage.hasCheckpoint) {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Coverage pending",
      statusTone: "warning",
      statusIcon: "clock",
      readiness: "pending",
      scopeCode: coverage.repository ?? undefined,
      summary: "No complete collection horizon has been recorded yet.",
      actionLabel: "Inspect recorded coverage",
      actionHref: "#recorded-github-coverage-heading",
    };
  }

  // Require BOTH affirmative current freshness AND affirmative complete latest window.
  if (coverage.freshness !== "current" || coverage.lastWindowComplete !== true) {
    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Coverage unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      scopeCode: coverage.repository ?? undefined,
      summary:
        coverage.freshness !== "current"
          ? "Coverage freshness is unknown; current source coverage cannot be confirmed."
          : "Latest collection window completeness is not recorded.",
      actionLabel: "Inspect recorded coverage",
      actionHref: "#recorded-github-coverage-heading",
    };
  }

  return {
    id: "source",
    title: "GitHub connection & coverage",
    statusLabel: "Coverage current",
    statusTone: "neutral",
    statusIcon: "check",
    readiness: "ready",
    scopeCode: coverage.repository ?? undefined,
    summary: "Verified repository scope with complete latest window and current freshness.",
    actionLabel: "Inspect connector scope",
    actionHref: workspaceHref("github"),
  };
}

function deriveChecksStage({
  isDemoWorkspace,
  overview,
  exceptions,
  remediation,
  needsAttention,
}: Pick<
  WorkflowDerivationInput,
  "isDemoWorkspace" | "overview" | "exceptions" | "remediation" | "needsAttention"
>): OperatorWorkflowStage {
  if (!overview) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Loading checks",
      statusTone: "neutral",
      statusIcon: "clock",
      readiness: "pending",
      summary: "Loading recorded check results for this workspace.",
      actionLabel: "Browse check evidence",
      actionHref: workspaceHref("evidence"),
    };
  }

  const { total, failed, insufficientEvidence: insufficient, recentChecks } = overview;

  if (total === 0) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "No checks yet",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: "No recorded check evaluations yet; capture a pull request or window first.",
      actionLabel: "Record pull request check",
      actionHref: workspaceHref("github"),
    };
  }

  const openNotes: string[] = attentionNotes(needsAttention);
  if (remediation.phase === "ready" && remediation.openTasks > 0) {
    openNotes.push(
      `${remediation.openTasks} open ${remediation.openTasks === 1 ? "remediation" : "remediations"}`,
    );
  }
  if (exceptions.phase === "ready" && exceptions.pending > 0) {
    openNotes.push(
      `${exceptions.pending} pending ${exceptions.pending === 1 ? "exception" : "exceptions"}`,
    );
  }

  if (failed > 0) {
    const firstFailed = recentChecks.find((check) => check.status === "failed");
    const countsText =
      insufficient > 0
        ? `${failed} failed, ${insufficient} insufficient evidence`
        : `${failed} of ${total} ${total === 1 ? "check" : "checks"} failed`;
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Failed",
      statusTone: "error",
      statusIcon: "close",
      readiness: "gap",
      scopeCode: firstFailed?.repository,
      summary: openNotes.length > 0 ? `${countsText} · ${openNotes.join(" · ")}.` : `${countsText}.`,
      actionLabel: firstFailed ? "Inspect failed check" : "Review failed checks",
      actionHref: firstFailed ? evidenceHref(firstFailed.id) : workspaceHref("evidence"),
    };
  }

  if (insufficient > 0) {
    const firstIncomplete = recentChecks.find((check) => check.status === "insufficient_evidence");
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Insufficient evidence",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      scopeCode: firstIncomplete?.repository,
      summary: `${insufficient} of ${total} recorded ${total === 1 ? "check" : "checks"} evaluated as insufficient evidence.`,
      actionLabel: firstIncomplete ? "Inspect incomplete check" : "Review incomplete checks",
      actionHref: firstIncomplete ? evidenceHref(firstIncomplete.id) : workspaceHref("evidence"),
    };
  }

  const attentionOnly = attentionNotes(needsAttention);
  if (attentionOnly.length > 0) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Needs attention",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${attentionOnly.join(" · ")}.`,
      actionLabel: "Review failed checks",
      actionHref: workspaceHref("evidence"),
    };
  }

  if (!isDemoWorkspace && exceptions.phase === "ready" && exceptions.pending > 0) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Exception pending",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${exceptions.pending} pinned check ${exceptions.pending === 1 ? "exception awaits" : "exceptions await"} decision.`,
      actionLabel: "Review pending exception",
      actionHref: exceptions.firstOpenHref ?? "#exception-readiness-heading",
    };
  }

  if (remediation.phase === "ready" && remediation.openTasks > 0) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Remediation open",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${remediation.openTasks} assigned remediation ${remediation.openTasks === 1 ? "task awaits" : "tasks await"} passing proof.`,
      actionLabel: "Verify remediation proof",
      actionHref: "#github-remediations-heading",
    };
  }

  if ((!isDemoWorkspace && exceptions.phase === "loading") || remediation.phase === "loading") {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Loading governance",
      statusTone: "neutral",
      statusIcon: "clock",
      readiness: "pending",
      summary: "Loading exception and remediation records for recorded check evaluations.",
      actionLabel: "Browse check evidence",
      actionHref: workspaceHref("evidence"),
    };
  }

  if (!isDemoWorkspace && (exceptions.phase === "error" || exceptions.phase === "unavailable")) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Exceptions unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "Check exception readiness is unavailable; governance state cannot be confirmed.",
      actionLabel: "Review exceptions",
      actionHref: "#exception-readiness-heading",
    };
  }

  if (remediation.phase === "error" || (!isDemoWorkspace && remediation.phase === "unavailable")) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Remediation unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "GitHub remediation tasks could not be loaded.",
      actionLabel: "Browse check evidence",
      actionHref: workspaceHref("evidence"),
    };
  }

  const latest = recentChecks[0];
  return {
    id: "checks",
    title: "Check results & evidence",
    statusLabel: "Passed",
    statusTone: "neutral",
    statusIcon: "check",
    readiness: "ready",
    scopeCode: latest?.repository,
    summary: `All ${total} recorded ${total === 1 ? "check" : "checks"} evaluated as passed. Source coverage and reviewer disposition are tracked separately.`,
    actionLabel: "Browse check evidence",
    actionHref: latest ? evidenceHref(latest.id) : workspaceHref("evidence"),
  };
}

function deriveControlsStage({
  isDemoWorkspace,
  overdue,
  scopedControls,
}: Pick<WorkflowDerivationInput, "isDemoWorkspace" | "overdue" | "scopedControls">): OperatorWorkflowStage {
  if (isDemoWorkspace) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Controls unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "Control catalogue and program scope are unavailable in the synthetic demo workspace.",
      actionLabel: "Inspect check rules",
      actionHref: workspaceHref("evidence"),
    };
  }

  if (overdue.phase === "ready" && overdue.totalOverdue > 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Overdue evidence",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${overdue.totalOverdue} overdue evidence ${overdue.totalOverdue === 1 ? "request" : "requests"} ${overdue.scope === "mine" ? "assigned to you" : "in workspace"}.`,
      actionLabel: "Submit overdue evidence",
      actionHref: overdue.firstRequestHref ?? "#overdue-evidence-heading",
    };
  }

  if (overdue.phase === "loading" || scopedControls.phase === "loading") {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Loading controls",
      statusTone: "neutral",
      statusIcon: "clock",
      readiness: "pending",
      summary: "Loading overdue evidence requests and scoped control readiness.",
      actionLabel: "Manage control catalogue",
      actionHref: workspaceHref("controls"),
    };
  }

  if (scopedControls.phase === "ready_empty_scopes") {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Scope needed",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: "No program scope entries recorded yet to connect controls and evidence.",
      actionLabel: "Create program scope",
      actionHref: workspaceHref("program-scope"),
    };
  }

  if (overdue.phase !== "ready" || scopedControls.phase !== "ready") {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Controls unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "Control or overdue-evidence readiness could not be verified.",
      actionLabel: "Manage control catalogue",
      actionHref: workspaceHref("controls"),
    };
  }

  const totalScoped =
    scopedControls.currentEvidence +
    (scopedControls.staleEvidence ?? 0) +
    scopedControls.earlierEvidenceOnly +
    scopedControls.noEvidence;

  if (totalScoped === 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Unlinked scope",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary:
        scopedControls.earlierScopeOnly > 0
          ? `${scopedControls.scopeName} links only to older control revisions.`
          : `No applicable controls assigned to ${scopedControls.scopeName}.`,
      actionLabel: "Link controls to scope",
      actionHref: workspaceHref("program-scope"),
    };
  }

  const outcomes = scopedControls.currentCheckOutcomes;
  if (outcomes && (outcomes.failed > 0 || outcomes.insufficientEvidence > 0)) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: outcomes.failed > 0 ? "Linked checks failed" : "Insufficient linked evidence",
      statusTone: outcomes.failed > 0 ? "error" : "warning",
      statusIcon: outcomes.failed > 0 ? "close" : "warning",
      readiness: "gap",
      summary: `${outcomes.passed} passed, ${outcomes.failed} failed, and ${outcomes.insufficientEvidence} insufficient evidence among pinned checks on current control revisions in ${scopedControls.scopeName}.`,
      actionLabel: "Inspect scoped evidence",
      actionHref: scopedControls.firstCheckGapHref ?? "#scoped-control-evidence-heading",
    };
  }

  const gapCount = scopedControls.noEvidence + scopedControls.earlierEvidenceOnly;
  if (gapCount > 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Evidence gap",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${gapCount} of ${totalScoped} ${totalScoped === 1 ? "control" : "controls"} in ${scopedControls.scopeName} ${gapCount === 1 ? "lacks" : "lack"} current-revision evidence.`,
      actionLabel: "Resolve control evidence gap",
      actionHref: scopedControls.firstGapHref ?? workspaceHref("controls"),
    };
  }

  const freshness = scopedControls.freshness;
  if (freshness && freshness.stale > 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Stale evidence",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${freshness.stale} of ${totalScoped} ${totalScoped === 1 ? "control" : "controls"} in ${scopedControls.scopeName} ${freshness.stale === 1 ? "has" : "have"} no evidence for the current period.${freshness.dueSoon > 0 ? ` ${freshness.dueSoon} due soon.` : ""}`,
      actionLabel: "Inspect scoped evidence",
      actionHref: "#scoped-control-evidence-heading",
    };
  }

  if (scopedControls.earlierScopeOnly > 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Stale scope links",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `${scopedControls.earlierScopeOnly} applicable ${scopedControls.earlierScopeOnly === 1 ? "control has" : "controls have"} scope links only on earlier revisions.`,
      actionLabel: "Update program scope",
      actionHref: workspaceHref("program-scope"),
    };
  }

  if (!outcomes || outcomes.passed === 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: outcomes ? "No linked checks" : "Check outcomes unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: outcomes ? "gap" : "unavailable",
      summary: outcomes
        ? `No check outcomes are pinned to current control revisions in ${scopedControls.scopeName}.`
        : "Pinned check outcomes could not be confirmed for this scope.",
      actionLabel: "Inspect scoped evidence",
      actionHref: "#scoped-control-evidence-heading",
    };
  }

  return {
    id: "controls",
    title: "Linked controls & scope",
    statusLabel: "Current evidence",
    statusTone: "neutral",
    statusIcon: "check",
    readiness: "ready",
    summary: `${scopedControls.currentEvidence} scoped ${scopedControls.currentEvidence === 1 ? "control has" : "controls have"} current-revision evidence in ${scopedControls.scopeName}. ${outcomes.passed} pinned ${outcomes.passed === 1 ? "check passed" : "checks passed"}.${freshness && freshness.dueSoon > 0 ? ` ${freshness.dueSoon} due soon.` : ""}`,
    actionLabel: "Inspect linked control",
    actionHref: scopedControls.firstLinkedHref ?? workspaceHref("controls"),
  };
}

function withProgramScopeGaps(
  stage: OperatorWorkflowStage,
  needsAttention: NeedsAttentionSnapshot | undefined,
): OperatorWorkflowStage {
  if (stage.readiness !== "ready" || needsAttention?.phase !== "ready" || needsAttention.scopeEvidenceGaps === 0) {
    return stage;
  }
  const gaps = needsAttention.scopeEvidenceGaps;
  return {
    ...stage,
    statusLabel: "Evidence gap",
    statusTone: "warning",
    statusIcon: "warning",
    readiness: "gap",
    summary: `${gaps} applicable ${gaps === 1 ? "control lacks" : "controls lack"} current-revision evidence in other program scope entries.`,
    actionLabel: "Resolve control evidence gap",
    actionHref: needsAttention.firstScopeGapHref ?? "#needs-attention-heading",
  };
}

export function deriveOperatorWorkflowStages(
  input: WorkflowDerivationInput,
): readonly OperatorWorkflowStage[] {
  const sourceStage = deriveSourceStage(input);
  const checksStage = deriveChecksStage(input);
  const controlsStage = withProgramScopeGaps(deriveControlsStage(input), input.needsAttention);
  const upstream = [sourceStage, checksStage, controlsStage] as const;

  const gapAreas: string[] = [];
  if (sourceStage.readiness === "gap") gapAreas.push("source coverage");
  if (checksStage.readiness === "gap") gapAreas.push("check outcomes");
  if (controlsStage.readiness === "gap") gapAreas.push("control evidence");
  if (input.needsAttention?.phase === "ready" && input.needsAttention.total > 0) {
    gapAreas.push("records that need attention");
  }

  let auditStage: OperatorWorkflowStage;
  if (gapAreas.length > 0) {
    auditStage = {
      id: "audit",
      title: "Audit selection",
      statusLabel: "Review gaps first",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "gap",
      summary: `Resolve or document ${gapAreas.join(", ")} when selecting pinned records for reviewers.`,
      actionLabel: "Prepare audit engagement",
      actionHref: workspaceHref("engagements"),
    };
  } else if (upstream.some((stage) => stage.readiness === "unavailable")) {
    auditStage = {
      id: "audit",
      title: "Audit selection",
      statusLabel: "Readiness unavailable",
      statusTone: "warning",
      statusIcon: "warning",
      readiness: "unavailable",
      summary: "Upstream coverage, check, or control readiness is unavailable; verify records before scoping.",
      actionLabel: "Open audit engagements",
      actionHref: workspaceHref("engagements"),
    };
  } else if (upstream.some((stage) => stage.readiness === "pending")) {
    auditStage = {
      id: "audit",
      title: "Audit selection",
      statusLabel: "Verification pending",
      statusTone: "neutral",
      statusIcon: "clock",
      readiness: "pending",
      summary: "Waiting for source coverage, check governance, and scoped control evidence to finish loading.",
      actionLabel: "Open audit engagements",
      actionHref: workspaceHref("engagements"),
    };
  } else {
    auditStage = {
      id: "audit",
      title: "Audit selection",
      statusLabel: "Ready to scope",
      statusTone: "neutral",
      statusIcon: "checkDouble",
      readiness: "ready",
      summary: "Group pinned check windows, manual evidence, and applicability for scoped reviewer handoff.",
      actionLabel: "Select records for audit",
      actionHref: workspaceHref("engagements"),
    };
  }

  return [sourceStage, checksStage, controlsStage, auditStage];
}

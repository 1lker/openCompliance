import type { IconName } from "@astryxdesign/core/Icon";
import type { Overview } from "../api";

export function evidenceHref(checkId: string) {
  return `/?${new URLSearchParams({ view: "evidence", check: checkId })}`;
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
      earlierEvidenceOnly: number;
      noEvidence: number;
      earlierScopeOnly: number;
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

export type WorkflowStageTone = "neutral" | "warning" | "error";

export interface OperatorWorkflowStage {
  id: "source" | "checks" | "controls" | "audit";
  title: string;
  statusLabel: string;
  statusTone: WorkflowStageTone;
  statusIcon: IconName;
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
}

function deriveSourceStage({
  isDemoWorkspace,
  coverage,
  schedule,
}: Pick<WorkflowDerivationInput, "isDemoWorkspace" | "coverage" | "schedule">): OperatorWorkflowStage {
  if (!isDemoWorkspace && coverage.phase === "ready") {
    if (coverage.scopeStatus === "not_configured") {
      return {
        id: "source",
        title: "GitHub connection & coverage",
        statusLabel: "Not configured",
        statusTone: "warning",
        statusIcon: "warning",
        summary: "Connect a GitHub installation and repository scope to capture evidence.",
        actionLabel: "Configure GitHub scope",
        actionHref: "/?view=github",
      };
    }

    if (coverage.scopeStatus === "unverified") {
      return {
        id: "source",
        title: "GitHub connection & coverage",
        statusLabel: "Unverified scope",
        statusTone: "warning",
        statusIcon: "warning",
        scopeCode: coverage.repository ?? undefined,
        summary: "Saved repository scope has no recorded verification check yet.",
        actionLabel: "Verify GitHub scope",
        actionHref: "/?view=github",
      };
    }

    if (schedule.phase === "ready" && schedule.requiresScopeRefresh) {
      return {
        id: "source",
        title: "GitHub connection & coverage",
        statusLabel: "Scope changed",
        statusTone: "warning",
        statusIcon: "warning",
        scopeCode: coverage.repository ?? undefined,
        summary: "Save the schedule again to bind it to the current GitHub installation.",
        actionLabel: "Refresh schedule scope",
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
        scopeCode: coverage.repository ?? undefined,
        summary: "Recorded collection horizon is behind the scheduled interval.",
        actionLabel: "Refresh stale coverage",
        actionHref: "#recorded-github-coverage-heading",
      };
    }

    if (coverage.freshness === "unscheduled" || !coverage.hasCheckpoint) {
      return {
        id: "source",
        title: "GitHub connection & coverage",
        statusLabel: coverage.hasCheckpoint ? "Unscheduled" : "No window yet",
        statusTone: "warning",
        statusIcon: "warning",
        scopeCode: coverage.repository ?? undefined,
        summary: coverage.hasCheckpoint
          ? "Scope verified; enable scheduled runs to keep source coverage current."
          : "Scope verified; run or schedule a collection window to record coverage.",
        actionLabel: "Enable collection schedule",
        actionHref: "#github-schedule-heading",
      };
    }

    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Coverage current",
      statusTone: "neutral",
      statusIcon: "check",
      scopeCode: coverage.repository ?? undefined,
      summary: "Verified repository scope with complete, current source coverage.",
      actionLabel: "Inspect connector scope",
      actionHref: "/?view=github",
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
        summary: "Configure a GitHub App connection to schedule and record checks.",
        actionLabel: "Configure GitHub scope",
        actionHref: "/?view=github",
      };
    }

    if (schedule.requiresScopeRefresh) {
      return {
        id: "source",
        title: "GitHub connection & coverage",
        statusLabel: "Scope changed",
        statusTone: "warning",
        statusIcon: "warning",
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
        summary: "GitHub connection is configured; scheduled collection is currently off.",
        actionLabel: "Enable collection schedule",
        actionHref: "#github-schedule-heading",
      };
    }

    return {
      id: "source",
      title: "GitHub connection & coverage",
      statusLabel: "Schedule active",
      statusTone: "neutral",
      statusIcon: "check",
      summary: "Scheduled GitHub evidence collection is enabled for this workspace.",
      actionLabel: "Inspect connector scope",
      actionHref: "/?view=github",
    };
  }

  return {
    id: "source",
    title: "GitHub connection & coverage",
    statusLabel: coverage.phase === "loading" && !isDemoWorkspace ? "Checking scope" : "Connector scope",
    statusTone: "neutral",
    statusIcon: "wrench",
    summary: "Verify repository scope and separate collection coverage from check outcomes.",
    actionLabel: "Inspect connector scope",
    actionHref: "/?view=github",
  };
}

function deriveChecksStage({
  overview,
  exceptions,
  remediation,
}: Pick<WorkflowDerivationInput, "overview" | "exceptions" | "remediation">): OperatorWorkflowStage {
  const total = overview?.total ?? 0;
  const failed = overview?.failed ?? 0;
  const insufficient = overview?.insufficientEvidence ?? 0;
  const recentChecks = overview?.recentChecks ?? [];

  if (total === 0) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "No checks yet",
      statusTone: "warning",
      statusIcon: "warning",
      summary: "No recorded check evaluations yet; capture a pull request or window first.",
      actionLabel: "Record pull request check",
      actionHref: "/?view=github",
    };
  }

  const openNotes: string[] = [];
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
      scopeCode: firstFailed?.repository,
      summary: openNotes.length > 0 ? `${countsText} · ${openNotes.join(" · ")}.` : `${countsText}.`,
      actionLabel: firstFailed ? "Inspect failed check" : "Review failed checks",
      actionHref: firstFailed ? evidenceHref(firstFailed.id) : "/?view=evidence",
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
      scopeCode: firstIncomplete?.repository,
      summary: `${insufficient} of ${total} ${total === 1 ? "check lacks" : "checks lack"} complete source evidence.`,
      actionLabel: firstIncomplete ? "Inspect incomplete check" : "Review incomplete checks",
      actionHref: firstIncomplete ? evidenceHref(firstIncomplete.id) : "/?view=evidence",
    };
  }

  if (exceptions.phase === "ready" && exceptions.pending > 0) {
    return {
      id: "checks",
      title: "Check results & evidence",
      statusLabel: "Exception pending",
      statusTone: "warning",
      statusIcon: "warning",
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
      summary: `${remediation.openTasks} assigned remediation ${remediation.openTasks === 1 ? "task awaits" : "tasks await"} passing proof.`,
      actionLabel: "Verify remediation proof",
      actionHref: "#github-remediations-heading",
    };
  }

  const latest = recentChecks[0];
  return {
    id: "checks",
    title: "Check results & evidence",
    statusLabel: "Passed",
    statusTone: "neutral",
    statusIcon: "check",
    scopeCode: latest?.repository,
    summary: `All ${total} recorded ${total === 1 ? "check" : "checks"} passed with pinned observations.`,
    actionLabel: "Browse check evidence",
    actionHref: latest ? evidenceHref(latest.id) : "/?view=evidence",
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
      statusLabel: "Demo check rules",
      statusTone: "neutral",
      statusIcon: "copy",
      summary: "Control catalogue is inactive in demo mode; check rules are attached to each check.",
      actionLabel: "Inspect check rules",
      actionHref: "/?view=evidence",
    };
  }

  if (overdue.phase === "ready" && overdue.totalOverdue > 0) {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Overdue evidence",
      statusTone: "warning",
      statusIcon: "warning",
      summary: `${overdue.totalOverdue} overdue evidence ${overdue.totalOverdue === 1 ? "request" : "requests"} ${overdue.scope === "mine" ? "assigned to you" : "in workspace"}.`,
      actionLabel: "Submit overdue evidence",
      actionHref: overdue.firstRequestHref ?? "#overdue-evidence-heading",
    };
  }

  if (!isDemoWorkspace && scopedControls.phase === "ready_empty_scopes") {
    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Scope needed",
      statusTone: "warning",
      statusIcon: "warning",
      summary: "No program scope entries recorded yet to connect controls and evidence.",
      actionLabel: "Create program scope",
      actionHref: "/?view=program-scope",
    };
  }

  if (!isDemoWorkspace && scopedControls.phase === "ready") {
    const totalScoped =
      scopedControls.currentEvidence +
      scopedControls.earlierEvidenceOnly +
      scopedControls.noEvidence;

    if (totalScoped === 0) {
      return {
        id: "controls",
        title: "Linked controls & scope",
        statusLabel: "Unlinked scope",
        statusTone: "warning",
        statusIcon: "warning",
        summary:
          scopedControls.earlierScopeOnly > 0
            ? `${scopedControls.scopeName} links only to older control revisions.`
            : `No applicable controls assigned to ${scopedControls.scopeName}.`,
        actionLabel: "Link controls to scope",
        actionHref: "/?view=program-scope",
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
        summary: `${gapCount} of ${totalScoped} ${totalScoped === 1 ? "control" : "controls"} in ${scopedControls.scopeName} ${gapCount === 1 ? "lacks" : "lack"} current-revision evidence.`,
        actionLabel: "Resolve control evidence gap",
        actionHref: scopedControls.firstGapHref ?? "/?view=controls",
      };
    }

    return {
      id: "controls",
      title: "Linked controls & scope",
      statusLabel: "Current evidence",
      statusTone: "neutral",
      statusIcon: "check",
      summary: `${scopedControls.currentEvidence} scoped ${scopedControls.currentEvidence === 1 ? "control has" : "controls have"} current-revision evidence in ${scopedControls.scopeName}.`,
      actionLabel: "Inspect linked control",
      actionHref: scopedControls.firstLinkedHref ?? "/?view=controls",
    };
  }

  return {
    id: "controls",
    title: "Linked controls & scope",
    statusLabel:
      !isDemoWorkspace && (scopedControls.phase === "loading" || overdue.phase === "loading")
        ? "Checking controls"
        : "Controls register",
    statusTone: "neutral",
    statusIcon: "check",
    summary: "Connect applicable controls, program scope, and custody or check evidence.",
    actionLabel: "Manage control catalogue",
    actionHref: "/?view=controls",
  };
}

export function deriveOperatorWorkflowStages(
  input: WorkflowDerivationInput,
): readonly OperatorWorkflowStage[] {
  const sourceStage = deriveSourceStage(input);
  const checksStage = deriveChecksStage(input);
  const controlsStage = deriveControlsStage(input);

  const blockers: string[] = [];
  if (sourceStage.statusTone !== "neutral") blockers.push("source coverage");
  if (checksStage.statusTone !== "neutral") blockers.push("check outcomes");
  if (controlsStage.statusTone !== "neutral") blockers.push("control evidence");

  const hasChecks = (input.overview?.total ?? 0) > 0;
  const auditStage: OperatorWorkflowStage =
    !hasChecks
      ? {
          id: "audit",
          title: "Audit selection",
          statusLabel: "Awaiting evidence",
          statusTone: "neutral",
          statusIcon: "checkDouble",
          summary: "Record check windows or control custody evidence before packaging an engagement.",
          actionLabel: "Prepare audit engagement",
          actionHref: "/?view=engagements",
        }
      : blockers.length > 0
        ? {
            id: "audit",
            title: "Audit selection",
            statusLabel: "Review gaps first",
            statusTone: "neutral",
            statusIcon: "checkDouble",
            summary: `Resolve or document ${blockers.join(", ")} when selecting pinned records for reviewers.`,
            actionLabel: "Prepare audit engagement",
            actionHref: "/?view=engagements",
          }
        : {
            id: "audit",
            title: "Audit selection",
            statusLabel: "Ready to scope",
            statusTone: "neutral",
            statusIcon: "checkDouble",
            summary: "Group pinned check windows, manual evidence, and applicability for reviewer handoff.",
            actionLabel: "Select records for audit",
            actionHref: "/?view=engagements",
          };

  return [sourceStage, checksStage, controlsStage, auditStage];
}

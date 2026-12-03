import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo, useState } from "react";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import ExceptionReadiness from "../exception-readiness/ExceptionReadiness";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import OverdueEvidenceRequests from "../overdue-evidence/OverdueEvidenceRequests";
import NeedsAttention from "../needs-attention/NeedsAttention";
import { OverviewRemediationSection } from "../remediation";
import ScopedControlEvidence from "../scoped-control-evidence/ScopedControlEvidence";
import WorkspaceOverview from "../WorkspaceOverview";
import {
  deriveOperatorWorkflowStages,
  type CoverageSnapshot,
  type ExceptionsSnapshot,
  type NeedsAttentionSnapshot,
  type OperatorWorkflowStage,
  type OverdueSnapshot,
  type RemediationSnapshot,
  type ScheduleSnapshot,
  type ScopedControlsSnapshot,
} from "./workflowState";

function workflowHeaderSummary(stages: readonly OperatorWorkflowStage[]): string {
  const upstream = stages.slice(0, 3);
  const gapCount = upstream.filter((s) => s.readiness === "gap").length;
  const unavailableCount = upstream.filter((s) => s.readiness === "unavailable").length;
  const pendingCount = upstream.filter((s) => s.readiness === "pending").length;

  if (gapCount > 0) {
    return `${gapCount} workflow ${gapCount === 1 ? "stage needs" : "stages need"} operator action`;
  }
  if (unavailableCount > 0) {
    return `${unavailableCount} workflow ${unavailableCount === 1 ? "stage is" : "stages are"} unavailable`;
  }
  if (pendingCount > 0) {
    return "Loading source coverage, check, and control readiness";
  }
  return "Source coverage, check results, and scoped controls ready for audit selection";
}

export default function OperatorOverviewWorkflow({
  access,
  sessionKey,
  overview,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  sessionKey?: string;
  overview?: Overview;
  onAccessChange: (error?: ApiError) => void;
}) {
  const isDemoWorkspace = access.workspaceId === "demo";
  const overviewChecks = overview?.recentChecks ?? [];

  const [coverage, setCoverage] = useState<CoverageSnapshot>(() =>
    isDemoWorkspace ? { phase: "unavailable" } : { phase: "loading" },
  );
  const [schedule, setSchedule] = useState<ScheduleSnapshot>({ phase: "loading" });
  const [overdue, setOverdue] = useState<OverdueSnapshot>(() =>
    isDemoWorkspace ? { phase: "unavailable" } : { phase: "loading" },
  );
  const [scopedControls, setScopedControls] = useState<ScopedControlsSnapshot>(() =>
    isDemoWorkspace ? { phase: "unavailable" } : { phase: "loading" },
  );
  const [exceptions, setExceptions] = useState<ExceptionsSnapshot>(() =>
    isDemoWorkspace ? { phase: "unavailable" } : { phase: "loading" },
  );
  const [remediation, setRemediation] = useState<RemediationSnapshot>({ phase: "loading" });
  const [needsAttention, setNeedsAttention] = useState<NeedsAttentionSnapshot>(() =>
    isDemoWorkspace ? { phase: "unavailable" } : { phase: "loading" },
  );

  const stages = useMemo(
    () =>
      deriveOperatorWorkflowStages({
        isDemoWorkspace,
        overview,
        coverage,
        schedule,
        overdue,
        scopedControls,
        exceptions,
        remediation,
        needsAttention,
      }),
    [coverage, exceptions, isDemoWorkspace, needsAttention, overdue, overview, remediation, schedule, scopedControls],
  );

  return (
    <VStack gap={6} className="operator-overview-root">
      <VStack
        as="section"
        gap={2}
        aria-labelledby="overview-workflow-heading"
        className="overview-workflow-section"
      >
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="overview-workflow-heading">
            Compliance workflow
          </Heading>
          <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
            {workflowHeaderSummary(stages)}
          </Text>
        </HStack>

        <ol className="overview-workflow-strip" aria-label="Operator workflow path">
          {stages.map((stage) => (
            <li
              key={stage.id}
              className={`overview-workflow-step overview-workflow-step-${stage.statusTone}`}
            >
              <VStack gap={1.5} className="overview-workflow-step-top">
                <Text as="span" type="label" weight="semibold" className="overview-workflow-step-title">
                  {stage.title}
                </Text>
                <HStack gap={1.5} wrap="wrap" vAlign="center">
                  <Badge
                    variant={stage.statusTone}
                    icon={<Icon icon={stage.statusIcon} />}
                    label={<span className="result-label">{stage.statusLabel}</span>}
                    className={`result-badge ${
                      stage.statusTone === "error"
                        ? "result-badge-failed"
                        : stage.statusTone === "warning"
                          ? "result-badge-insufficient"
                          : "result-badge-passed"
                    }`}
                  />
                  {stage.scopeCode && (
                    <Code size="inherit" color="secondary" className="overview-workflow-scope">
                      <bdi>{stage.scopeCode}</bdi>
                    </Code>
                  )}
                </HStack>
                <Text as="p" type="supporting" color="secondary" className="overview-workflow-summary">
                  {stage.summary}
                </Text>
              </VStack>
              <HStack vAlign="center" className="overview-workflow-action">
                <Link href={stage.actionHref} hasUnderline className="overview-ledger-link">
                  {stage.actionLabel}
                </Link>
              </HStack>
            </li>
          ))}
        </ol>
      </VStack>

      {overview && overview.total > 0 ? (
        <WorkspaceOverview overview={overview} />
      ) : (
        <EmptyState
          title="No checks yet"
          description="Recorded check results will appear here."
          headingLevel={2}
        />
      )}

      {!isDemoWorkspace && (
        <NeedsAttention
          key={`needs-attention:${sessionKey}`}
          access={access}
          onAccessChange={onAccessChange}
          onSnapshot={setNeedsAttention}
        />
      )}

      <OverviewRemediationSection
        key={`remediation:${sessionKey}`}
        access={access}
        checks={overviewChecks}
        onAccessChange={onAccessChange}
        onSnapshot={setRemediation}
      />

      {!isDemoWorkspace && (
        <>
          <OverdueEvidenceRequests
            key={`overdue:${sessionKey}`}
            access={access}
            onAccessChange={onAccessChange}
            onSnapshot={setOverdue}
          />
          <ScopedControlEvidence
            key={`scoped-evidence:${sessionKey}`}
            access={access}
            onAccessChange={onAccessChange}
            onSnapshot={setScopedControls}
          />
          <ExceptionReadiness
            key={`exception-readiness:${sessionKey}`}
            access={access}
            onAccessChange={onAccessChange}
            onSnapshot={setExceptions}
          />
          <RecordedGitHubCoverage
            key={`coverage:${sessionKey}`}
            access={access}
            onAccessChange={onAccessChange}
            onSnapshot={setCoverage}
          />
        </>
      )}

      <GitHubSchedule
        key={`schedule:${sessionKey}`}
        access={access}
        onAccessChange={onAccessChange}
        onSnapshot={setSchedule}
      />
    </VStack>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { Text } from "@astryxdesign/core/Text";
import { inlineCount, translate } from "../i18n/auditEngagements";
import { ListRow, PageFailure, Rows } from "../ui/layout";
import { OutcomeBody, OutcomePanel, OutcomeSection, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { EditPlanDates, phaseDays, phaseName, planOutcomeSteps, useEngagementPlan } from "./EngagementPlan";
import { EngagementReviewShare } from "./EngagementReviewSummary";
import { engagementSentence, type EngagementFacts, type WaitingCount } from "./engagementSentence";
import type { PhaseKind } from "./phasesTransport";
import { auditEngagementKeys } from "./queries";
import { isWaitingOnOrganization, listRequests } from "./requestsTransport";
import type { AuditEngagement, ReviewSummary } from "./types";
import type { EngagementSectionId } from "./helpers";

/** One thing the engagement still waits for, and the tab where it is dealt with. */
export type OpenPoint = {
  id: string;
  form: "attention" | "progress";
  label: string;
  detail?: string | undefined;
  section?: EngagementSectionId;
};

/**
 * The engagement's answer first (DESIGN.md "The record page"): one sentence on where it stands and what it waits for,
 * what the audit team decided so far, and its plan as steps that open the work of each phase. On a tab of work it is
 * slim, the sentence and the bar.
 */
export function EngagementOutcome({ access, engagement, facts, summary, hasRequests, isSlim, canEditDates, targetOf, blockers, openPoints, hrefOf, onSelectSection, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  facts: Pick<EngagementFacts, "isOperator" | "reviewers" | "items" | "hasRecords" | "missingRedactions">
    & { unansweredFollowUps: number; answeredFollowUps: number };
  /** Absent when nothing is there to review or the reader may not see it. */
  summary?: ReviewSummary;
  hasRequests: boolean;
  isSlim: boolean;
  canEditDates: boolean;
  targetOf: (kind: PhaseKind) => OutcomeStep["target"];
  /** Listed before the requests, which this component reads, and `openPoints` after them. */
  blockers: readonly OpenPoint[];
  openPoints: readonly OpenPoint[];
  hrefOf: (section: EngagementSectionId) => string;
  onSelectSection: (section: EngagementSectionId) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { isOperator, unansweredFollowUps, answeredFollowUps } = facts;
  const plan = useEngagementPlan(access, engagement, onAuthFailure);
  const requests = useQuery({
    queryKey: auditEngagementKeys.requests(access, engagement.id),
    queryFn: ({ signal }) => listRequests(engagement.id, withRequestTimeout(signal)),
    enabled: hasRequests,
  });
  if (plan.isPending || (hasRequests && requests.isPending)) return <RegionSkeleton label={auditT("plan.loading")} rows={isSlim ? 1 : 3} />;

  const isOpen = !engagement.revokedAt && engagement.state !== "completed" && !engagement.completedAt;
  // A draft's requests wait for nobody: the audit team sees them with the release, which the sentence counts them for.
  const isDraft = engagement.state === "draft";
  const open = isOpen && !isDraft ? requests.data?.requests ?? [] : [];
  const unansweredRequests = open.filter(isWaitingOnOrganization);
  const answeredRequests = open.filter((request) => request.state === "submitted");
  const forOrganization: WaitingCount[] = [
    { kind: "request", count: unansweredRequests.length },
    { kind: "followUp", count: unansweredFollowUps },
    { kind: "redactedCopy", count: facts.missingRedactions },
  ];
  const forAuditor: WaitingCount[] = [
    { kind: "item", count: summary?.waitingForReview ?? 0 },
    { kind: "request", count: answeredRequests.length },
    { kind: "followUp", count: answeredFollowUps },
  ];
  const late = plan.data?.open ? plan.data.phases.find((phase) => phase.status === "late") : undefined;
  const { lead, rest } = engagementSentence({
    ...facts,
    engagement,
    review: summary && {
      accepted: summary.accepted,
      flagged: summary.flagged,
      waiting: summary.waitingForReview,
      total: summary.accepted + summary.flagged + summary.notProvided + summary.waitingForReview,
    },
    requestsToRelease: isDraft ? requests.data?.requests.filter(({ state }) => state !== "withdrawn").length ?? 0 : 0,
    waitsForReader: isOperator ? forOrganization : forAuditor,
    // The sentence already says how many items are reviewed, so an operator reads only the rest of the auditor's work.
    waitsForOthers: isOperator ? forAuditor.filter(({ kind }) => kind !== "item") : forOrganization,
    isComplete: Boolean(plan.data) && (!hasRequests || Boolean(requests.data)),
    latePhase: late && plan.data ? { name: phaseName(late.kind, engagement.assuranceType), days: Math.abs(phaseDays(late, plan.data.today)) } : undefined,
    today: plan.data?.today,
  });
  const overdue = unansweredRequests.filter((request) => request.dueState === "overdue").length;
  const unanswered: OpenPoint[] = unansweredRequests.length > 0 ? [{
    id: "open-requests",
    form: isOperator ? "attention" : "progress",
    label: translate("outcome.openRequests", { count: unansweredRequests.length, value: inlineCount(unansweredRequests.length) }),
    detail: overdue > 0 ? translate("counts.overdueRequest", { count: overdue, value: inlineCount(overdue) }) : auditT("outcome.openRequestsDetail"),
    section: "requests",
  }] : [];
  const answered: OpenPoint[] = answeredRequests.length > 0 ? [{
    id: "answered-requests",
    form: isOperator ? "progress" : "attention",
    label: translate("outcome.answeredRequests", { count: answeredRequests.length, value: inlineCount(answeredRequests.length) }),
    detail: auditT(isOperator ? "outcome.answeredWaits" : "outcome.answeredCheck"),
    section: "requests",
  }] : [];
  const points = [...blockers, ...(isOperator ? [...unanswered, ...answered] : [...answered, ...unanswered]), ...openPoints];
  const panel = (
    <OutcomePanel lead={lead} rest={rest} isSlim={isSlim}>
      {summary && engagement.releasedAt && <EngagementReviewShare summary={summary} />}
      {!isSlim && plan.data && (
        <OutcomeSteps
          label={auditT("plan.title")}
          steps={planOutcomeSteps(plan.data, engagement, targetOf)}
          action={canEditDates && plan.data.open
            ? <EditPlanDates access={access} engagement={engagement} plan={plan.data} onAuthFailure={onAuthFailure} />
            : undefined}
        />
      )}
    </OutcomePanel>
  );
  if (isSlim) return panel;
  return (
    <>
      {panel}
      {!plan.data && <PageFailure kind="load" title={auditT("plan.couldNotLoad")} onRetry={() => void plan.refetch()} />}
      {points.length > 0 && <OutcomeBody>
        <OutcomeSection title={auditT("outcome.stillOpen")}>
          <Rows aria-label={auditT("outcome.stillOpen")}>
            {/* One anatomy for every open point: what it is, its state at the end of the title line, why under it. */}
            {points.map(({ id, form, label, detail, section }) => (
              <ListRow
                key={id}
                title={label}
                status={<StatusMark form={form} label={auditT(form === "attention" ? "needsAttention" : "inProgress")} />}
                meta={detail && <Text type="supporting" color="secondary">{detail}</Text>}
                href={section ? hrefOf(section) : undefined}
                onActivate={section ? () => onSelectSection(section) : undefined}
              />
            ))}
          </Rows>
        </OutcomeSection>
      </OutcomeBody>}
    </>
  );
}

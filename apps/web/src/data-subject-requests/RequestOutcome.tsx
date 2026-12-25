import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { inOrderOfEvents } from "../ui/layout/outcomeStepOrder";
import { personName, type PersonRecord } from "../ui/Person";
import { SegmentedBar } from "../ui/SegmentedBar";
import { hasDeadlineRecord } from "./DsrDetailDeadlineSection";
import { isDsrClosed, openSystemTaskCount, requiresSystemTasks, verificationStatusLabel } from "./format";
import { requestOpening } from "./openingSentence";
import { DSR_SECTION_IDS } from "./sections";
import type { DataSubjectRequestDetail } from "./types";

/**
 * Where a data subject request stands, first on its record page: its deadline and what it needs next, how many of its
 * system tasks are closed, and the steps from its receipt to its answer.
 */
export function RequestOutcome({ request }: { request: DataSubjectRequestDetail }) {
  const { t } = useTranslation("privacy");
  const { strong, calm } = requestOpening(request);
  const isClosed = isDsrClosed(request);
  const isLate = request.queueState === "overdue";
  const tasks = request.affectedSystems.filter((system) => system.remediationTask != null).length;
  const openTasks = openSystemTaskCount(request);
  const by = (person: PersonRecord | null | undefined) => person ? personName(person) : undefined;
  const identity = request.identityVerificationStatus;
  const isIdentityDone = identity === "verified" || identity === "not_needed";
  const needsAcceptance = requiresSystemTasks(request.requestTypes);
  const needsAnswer = isIdentityDone && (!needsAcceptance || Boolean(request.acceptedAt)) && openTasks === 0;

  const steps: OutcomeStep[] = [
    {
      key: "received", label: t("dsr.received"), state: "done", date: request.receivedOn,
      target: hasDeadlineRecord(request) ? { sectionId: DSR_SECTION_IDS.deadline } : undefined,
    },
    {
      key: "identity", label: t("dsr.opening.identityStep"), target: { sectionId: DSR_SECTION_IDS.requester },
      ...(identity === "verified"
        ? { state: "done" as const, date: request.identityVerifiedOn }
        : { state: identity === "not_needed" ? "done" as const : isClosed ? "todo" as const : "now" as const, note: verificationStatusLabel(identity) }),
    },
    ...(needsAcceptance && (request.acceptedAt || !isClosed) ? [{
      key: "accepted", label: t("dsr.opening.acceptedStep"), target: { sectionId: DSR_SECTION_IDS.workflow },
      ...(request.acceptedAt
        ? { state: "done" as const, date: request.acceptedAt, note: by(request.acceptedBy) }
        : { state: isIdentityDone ? "now" as const : "todo" as const, note: isIdentityDone ? t("dsr.opening.stepNotAccepted") : undefined }),
    }] : []),
    {
      key: "response", label: t("dsr.opening.responseStep"), target: request.outcome ? { sectionId: DSR_SECTION_IDS.outcome } : undefined,
      ...(isClosed
        ? { state: "done" as const, date: request.respondedOn, note: request.respondedOn ? by(request.closedBy) : t("dsr.notRecorded") }
        : {
          state: isLate ? "late" as const : needsAnswer ? "now" as const : "todo" as const,
          date: request.effectiveDueOn, isDue: true, note: isLate ? t("dsr.overdue") : undefined,
        }),
    },
  ];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      {openTasks > 0 && openTasks < tasks && (
        <SegmentedBar
          isLead
          tone="solid"
          total={tasks}
          segments={[
            { label: t("dsr.opening.tasksClosed"), count: tasks - openTasks, variant: "success" },
            { label: t("dsr.opening.tasksOpen"), count: openTasks, variant: "info" },
          ]}
        />
      )}
      <OutcomeSteps label={t("dsr.opening.steps")} steps={inOrderOfEvents(steps)} />
    </OutcomePanel>
  );
}

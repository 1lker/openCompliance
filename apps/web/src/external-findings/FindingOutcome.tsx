import { useTranslation } from "react-i18next";
import { formatDate, translate } from "../i18n/incidents-actions-registers";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/personName";
import type { FindingStatus } from "./helpers";
import type { Report } from "./transport";
import type { FindingRemediation } from "./useFindingRemediation";

const say = (key: string, date?: string) => translate(`findingOpening.${key}`, date ? { date: formatDate(date) } : {});

/** What the fix of a finding still needs; nothing where its remediation is not read or still loading. */
function remediationSentences(
  { state, task, needsTask, isResolved, sentBackAt }: FindingRemediation,
  latestReport: Report | undefined,
): string[] {
  if (state.kind === "error") return [say("unknown")];
  if (state.kind !== "ready") return [];
  if (!task) return isResolved ? [] : [say("notAssigned")];
  if (needsTask && !isResolved) return [say("notAssignedAgain")];
  if (task.status === "fixed") {
    // A recorded fix is overdue only when it came after its due date.
    return [say("fixed"), ...(task.overdue && task.dueOn ? [say("fixedLate", task.dueOn)] : [])];
  }
  if (task.status === "verified") {
    if (!task.verifiedAt) return [];
    const needsRetest = latestReport && !isResolved && Date.parse(latestReport.recordedAt) <= Date.parse(task.verifiedAt);
    return [say("verified", task.verifiedAt), ...(needsRetest ? [say("noRetest")] : [])];
  }
  const owner = task.unowned ? [say(task.owner ? "needsOwner" : "noOwner")] : [];
  if (sentBackAt) {
    return [say("sentBack", sentBackAt), ...(task.dueOn ? [say(task.overdue ? "wasDue" : "due", task.dueOn)] : []), ...owner];
  }
  return [...owner, task.dueOn ? say(task.overdue ? "late" : "due", task.dueOn) : say("noFix")];
}

/** Whether the report was made after a step of the fix: by its day, and by when it was recorded on the same day. */
function isReportAfter(report: Report, stepAt: string): boolean {
  const day = stepAt.slice(0, report.assessedOn.length);
  return report.assessedOn === day ? Date.parse(report.recordedAt) > Date.parse(stepAt) : report.assessedOn > day;
}

/**
 * The newest report and the fix, in the order they happened. A resolved finding whose fix was not recorded here has no
 * steps: they would read as work still to start. Without a report the steps are those of its task.
 */
function remediationSteps({ state, task, needsTask, isResolved }: FindingRemediation, report: Report | undefined): OutcomeStep[] {
  if (state.kind !== "ready" || (isResolved && task?.status !== "verified") || (!report && !task)) return [];
  const current = needsTask ? null : task;
  const isFixed = current?.status === "fixed" || current?.status === "verified";
  const isVerified = current?.status === "verified";
  const steps: OutcomeStep[] = [
    {
      key: "fix", label: translate("findingOpening.stepFix"),
      state: isFixed ? "done" : !current ? "todo" : current.overdue ? "late" : "now",
      date: isFixed ? current?.fixedAt : current?.dueOn, isDue: !isFixed,
      note: isFixed && current?.fixedBy ? personName(current.fixedBy) : undefined,
    },
    {
      key: "verified", label: translate("findingOpening.stepVerified"),
      state: isVerified ? "done" : isFixed ? "now" : "todo", date: current?.verifiedAt,
      note: current?.verifiedBy ? personName(current.verifiedBy) : undefined,
    },
  ];
  if (!report) return steps;
  const before = [current?.fixedAt, current?.verifiedAt]
    .filter((at, index) => at && steps[index]?.state === "done" && isReportAfter(report, at)).length;
  const reported: OutcomeStep = {
    key: "report", label: translate("findingOpening.stepReport"), state: "done", date: report.assessedOn,
  };
  return [...steps.slice(0, before), reported, ...steps.slice(before)];
}

/**
 * Where an external finding stands, first on its record page: what its fix needs, then what the newest report said. A
 * resolved finding leads with that report, and one without a report or a task leads with the missing report.
 */
export function FindingOutcome({ status, isTester, waitsForRetest, latestReport, remediation }: {
  status: FindingStatus;
  /** The reader tests this finding: the panel leads with the report it waits for, in the words of their My work. */
  isTester: boolean;
  /** The server's word that the finding waits for a retest: a tester does not read its remediation. */
  waitsForRetest: boolean;
  latestReport: Report | undefined;
  remediation: FindingRemediation;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const isAwaiting = status === "awaiting_report";
  if (!latestReport && !isAwaiting) return null;
  const report = isAwaiting || !latestReport ? say("noReport") : say(status, latestReport.assessedOn);
  const fix = remediationSentences(remediation, latestReport);
  if (isTester && (isAwaiting || waitsForRetest)) {
    return <OutcomePanel lead={say(isAwaiting ? "yourReport" : "yourRetest")} rest={isAwaiting ? undefined : report} />;
  }
  const leadsWithReport = status === "resolved" || (isAwaiting && !remediation.task);
  const [lead = report, ...rest] = leadsWithReport ? [report, ...fix] : [...fix, report];
  const steps = remediationSteps(remediation, latestReport);
  return (
    <OutcomePanel lead={lead} rest={rest.join(" ") || undefined}>
      {steps.length > 0 && <OutcomeSteps label={t("findingOpening.steps")} steps={steps} />}
    </OutcomePanel>
  );
}

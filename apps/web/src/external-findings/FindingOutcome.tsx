import { useTranslation } from "react-i18next";
import { formatDate, translate } from "../i18n/incidents-actions-registers";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/personName";
import type { FindingStatus } from "./helpers";
import type { Report } from "./transport";
import type { FindingRemediation } from "./useFindingRemediation";

const say = (key: string, date?: string) => translate(`findingOpening.${key}`, date ? { date: formatDate(date) } : {});

/** What the fix of a finding still needs, or null where its remediation is not read, still loading or has nothing to say. */
function remediationSentences({ state, task, needsTask, isResolved }: FindingRemediation, latestReport: Report): string[] {
  if (state.kind === "error") return [say("unknown")];
  if (state.kind !== "ready") return [];
  if (!task) return isResolved ? [] : [say("notAssigned")];
  if (needsTask && !isResolved) return [say("notAssignedAgain")];
  switch (task.status) {
    case "fixed": return [say("fixed")];
    case "closed_without_proof": return [say("withoutProof")];
    case "verified": {
      if (!task.verifiedAt) return [];
      const isRetested = Date.parse(latestReport.recordedAt) > Date.parse(task.verifiedAt);
      return [say("verified", task.verifiedAt), ...(isRetested || isResolved ? [] : [say("noRetest")])];
    }
    default: return [
      ...(task.unowned ? [say("noOwner")] : []),
      task.dueOn ? say(task.overdue ? "late" : "due", task.dueOn) : say("noFix"),
    ];
  }
}

/** A resolved finding whose fix was not recorded here has no steps: they would read as work still to start. */
function remediationSteps({ state, task, needsTask, isResolved }: FindingRemediation, report: Report): OutcomeStep[] {
  if (state.kind !== "ready" || task?.status === "closed_without_proof" || (isResolved && task?.status !== "verified")) return [];
  const current = needsTask ? null : task;
  const isFixed = current?.status === "fixed" || current?.status === "verified";
  const isVerified = current?.status === "verified";
  return [
    { key: "report", label: translate("findingOpening.stepReport"), state: "done", date: report.assessedOn },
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
}

/**
 * Where an external finding stands, first on its record page: what its fix needs, then what the newest report said. A
 * resolved finding leads with that report.
 */
export function FindingOutcome({ status, latestReport, remediation }: {
  status: FindingStatus;
  latestReport: Report | undefined;
  remediation: FindingRemediation;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  if (status === "awaiting_report") return <OutcomePanel lead={t("findingOpening.noReport")} />;
  if (!latestReport) return null;
  const report = say(status, latestReport.assessedOn);
  const fix = remediationSentences(remediation, latestReport);
  const [lead = report, ...rest] = status === "resolved" ? [report, ...fix] : [...fix, report];
  const steps = remediationSteps(remediation, latestReport);
  return (
    <OutcomePanel lead={lead} rest={rest.join(" ") || undefined}>
      {steps.length > 0 && <OutcomeSteps label={t("findingOpening.steps")} steps={steps} />}
    </OutcomePanel>
  );
}

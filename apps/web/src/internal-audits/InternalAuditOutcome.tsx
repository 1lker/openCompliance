import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/personName";
import { internalAuditOpening } from "./openingSentence";
import type { InternalAudit, InternalAuditFinding } from "./types";

/** Where an internal audit stands, first on its record page: one sentence, then the plan, the audit and its completion. */
export function InternalAuditOutcome({ audit, findings, seesActions, isPinned, onOpenFindings }: {
  audit: InternalAudit;
  findings: readonly InternalAuditFinding[];
  seesActions: boolean;
  isPinned: boolean;
  onOpenFindings: () => void;
}) {
  const { t } = useTranslation("audit-review");
  const { strong, calm } = internalAuditOpening(audit, findings, { seesActions, isPinned });
  const isLate = audit.overdue && !isPinned;
  const { status } = audit;
  const steps: OutcomeStep[] = [
    {
      key: "planned", label: t("opening.stepPlanned"), date: audit.plannedDate,
      state: status !== "planned" ? "done" : isLate ? "late" : "now",
    },
    {
      key: "audited", label: t("opening.stepAudit"), date: audit.auditDate,
      state: status === "planned" ? "todo" : status === "completed" || audit.auditDate ? "done" : "now",
      note: status !== "planned" && !audit.auditDate ? t("notRecorded") : undefined,
      target: status !== "planned" ? { onSelect: onOpenFindings } : undefined,
    },
    status === "completed"
      ? {
        key: "completed", label: t("completed"), state: "done", date: audit.completedAt,
        note: audit.completedBy ? personName(audit.completedBy) : undefined,
      }
      : {
        key: "completed", label: t("completed"),
        state: status === "planned" ? "todo" : isLate ? "late" : audit.auditDate ? "now" : "todo",
        note: status === "planned" ? undefined : t("opening.stepNotCompleted"),
      },
  ];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      <OutcomeSteps label={t("opening.auditSteps")} steps={steps} />
    </OutcomePanel>
  );
}

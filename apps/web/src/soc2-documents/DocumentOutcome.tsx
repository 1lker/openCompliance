import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { formatCount } from "../ui/format";
import { OutcomeDetails, OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/personName";
import type { Soc2Document } from "./transport";

/**
 * What the newest revision of a SOC 2 document still needs, first on its page: its gaps, then sections whose records
 * changed, its approval and the signed copy. `changedSections` is 0 for a reader who can act on none of them.
 */
export function DocumentOutcome({ document, changedSections, canManage }: {
  document: Soc2Document;
  changedSections: number;
  canManage: boolean;
}) {
  const { t } = useTranslation("soc2-documents");
  const { kind, state, gapCount, approvableFrom, approval } = document;
  const isDraft = state === "draft";
  // A missing report detail counts as a gap.
  const isTextOpen = gapCount > 0;
  // A system description has no signature block, so no signed copy of it is waited for.
  const hasSignature = kind !== "system_description" || state === "signed";
  const changed = changedSections > 0
    ? t("opening.changed", { count: changedSections, value: formatCount(changedSections) }) : null;
  const gaps = isTextOpen ? t("opening.gaps", { count: gapCount, value: formatCount(gapCount) }) : null;
  const waits = isTextOpen || changed ? null
    : approvableFrom ? t("opening.approvableFrom", { date: formatInlineDate(approvableFrom) }) : t("opening.notApproved");
  const [lead = "", ...rest] = (isDraft
    ? [gaps, changed, gaps || changed ? null : t("opening.noGaps"), waits]
    : [
      hasSignature && t(state === "signed" ? "opening.signedCopy" : "opening.noSignedCopy"),
      approval && t("opening.approvedOn", { date: formatInlineDate(approval.approvedAt) }),
      changed,
    ]).filter((sentence) => typeof sentence === "string");

  const steps: OutcomeStep[] = [
    { key: "text", label: t("opening.stepText"), state: isDraft && (isTextOpen || changed) ? "now" : "done" },
    {
      key: "approved", label: t("opening.stepApproved"),
      state: !isDraft ? "done" : isTextOpen || changed || approvableFrom ? "todo" : "now",
      date: approval?.approvedAt, note: approval ? personName(approval.approvedBy) : undefined,
    },
    ...(hasSignature
      ? [{ key: "signed", label: t("opening.stepSigned"), state: state === "signed" ? "done" as const : isDraft ? "todo" as const : "now" as const }]
      : []),
  ];
  const hint = changed ? t(canManage ? "section.changedHint" : "section.changedApprover")
    : isDraft && approvableFrom ? t("approve.periodOpenHint") : undefined;
  return (
    <OutcomePanel lead={lead} rest={rest.join(" ") || undefined}>
      <OutcomeSteps label={t("opening.steps")} steps={steps} />
      {hint && <OutcomeDetails><Text type="supporting" color="secondary">{hint}</Text></OutcomeDetails>}
    </OutcomePanel>
  );
}

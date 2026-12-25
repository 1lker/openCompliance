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
  const { state, gapCount, missingDetails, approvableFrom, approval } = document;
  const isDraft = state === "draft";
  const isTextOpen = gapCount > 0 || missingDetails.length > 0;
  const changed = changedSections > 0
    ? t("opening.changed", { count: changedSections, value: formatCount(changedSections) }) : null;
  const gaps = gapCount > 0 ? t("opening.gaps", { count: gapCount, value: formatCount(gapCount) })
    : missingDetails.length > 0 ? t("opening.detailsMissing") : null;
  const waits = approvableFrom ? t("opening.approvableFrom", { date: formatInlineDate(approvableFrom) })
    : isTextOpen || changed ? null : t("opening.notApproved");
  const [lead = "", ...rest] = (isDraft
    ? [gaps, changed, gaps || changed ? null : t("opening.noGaps"), waits]
    : [
      t(state === "signed" ? "opening.signedCopy" : "opening.noSignedCopy"),
      approval && t("opening.approvedOn", { date: formatInlineDate(approval.approvedAt) }),
      changed,
    ]).filter((sentence) => sentence !== null);

  const steps: OutcomeStep[] = [
    { key: "text", label: t("opening.stepText"), state: isDraft && (isTextOpen || changed) ? "now" : "done" },
    {
      key: "approved", label: t("opening.stepApproved"),
      state: !isDraft ? "done" : isTextOpen || changed || approvableFrom ? "todo" : "now",
      date: approval?.approvedAt, note: approval ? personName(approval.approvedBy) : undefined,
    },
    { key: "signed", label: t("opening.stepSigned"), state: state === "signed" ? "done" : isDraft ? "todo" : "now" },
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

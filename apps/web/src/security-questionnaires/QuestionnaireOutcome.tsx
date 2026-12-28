import { useTranslation } from "react-i18next";
import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { formatInlineCount, translate } from "../i18n/privacy";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar } from "../ui/SegmentedBar";
import type { SecurityQuestionnaire } from "./transport";

const counted = (key: string, count: number) =>
  translate(`questionnaires.opening.${key}`, { count, value: formatInlineCount(count) });

/** How far a questionnaire is, first on its record page: late answers first, then what waits for review or has no answer. */
export function QuestionnaireOutcome({ questionnaire, toReview, unanswered }: {
  questionnaire: SecurityQuestionnaire;
  toReview: number;
  unanswered: number;
}) {
  const { t } = useTranslation("privacy");
  const { questionCount, approvedCount, dueOn, completedAt } = questionnaire;
  if (questionCount === 0) return null;
  const isOpen = questionnaire.status === "open";
  const [lead, ...rest] = [
    isOpen && questionnaire.overdue && dueOn ? t("questionnaires.opening.late", { date: formatInlineDate(dueOn) }) : null,
    toReview > 0 ? counted("toReview", toReview) : null,
    unanswered > 0 ? counted("unanswered", unanswered) : null,
    approvedCount === questionCount ? t("questionnaires.opening.allApproved") : null,
    isOpen && approvedCount === questionCount ? t("questionnaires.opening.notComplete") : null,
    !isOpen && completedAt ? t("questionnaires.opening.completedOn", { date: formatInlineDate(completedAt) }) : null,
  ].filter((sentence) => sentence !== null);
  if (!lead) return null;
  return (
    <OutcomePanel isSlim lead={lead} rest={rest.join(" ") || undefined}>
      {isOpen && (
        <SegmentedBar isLead tone="solid" total={questionCount} segments={[
          { label: t("questionnaires.approved"), count: approvedCount, variant: "success" },
          { label: t("questionnaires.toReview"), count: toReview, variant: "info" },
          { label: t("questionnaires.unanswered"), count: unanswered, variant: "open" },
        ]} />
      )}
    </OutcomePanel>
  );
}

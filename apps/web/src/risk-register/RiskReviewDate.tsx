import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { todayUtc } from "../shared/reviewDates";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { DueText } from "../ui/status/DueText";
import type { Risk } from "./transport";

/** Where a risk's next review stands today; `none` also covers a closed risk, on which nothing is due. */
export function riskReviewTiming(risk: Risk): "none" | "planned" | "due_today" | "overdue" {
  const dueOn = risk.review?.dueOn;
  if (!dueOn || risk.closure) return "none";
  const today = todayUtc();
  if (dueOn > today) return "planned";
  return dueOn === today ? "due_today" : "overdue";
}

/** Whether an approved acceptance sets the review date, so the risk is reviewed by deciding on its acceptance again. */
export function isReviewedByAcceptance(risk: Risk): boolean {
  return risk.acceptance?.riskRevision === risk.revision
    && (risk.acceptance.state === "approved" || risk.acceptance.state === "review_due");
}

/** A risk's next review as a fact of its record, or a quiet "No review date". */
export function RiskReviewDate({ risk }: { risk: Risk }) {
  const { t } = useTranslation("policies-risks-checks");
  const timing = riskReviewTiming(risk);
  return (
    <DueText
      date={risk.review?.dueOn ?? null}
      state={timing === "planned" ? "none" : timing}
      noDateText={t("risks.noReviewDate")}
    />
  );
}

/** The next review in a register row: a late one in the red of every late date. Its column's header already names it. */
export function RiskReviewFact({ risk, inColumn = false }: { risk: Risk; inColumn?: boolean }) {
  const { t } = useTranslation("policies-risks-checks");
  const dueOn = risk.review?.dueOn;
  if (!dueOn) return <>{t("risks.noReviewDate")}</>;
  const date = <DateText value={dueOn} />;
  const timing = riskReviewTiming(risk);
  if (timing === "overdue") return <LateFact>{!inColumn && <>{t("risks.reviewOverdue")} </>}{date}</LateFact>;
  if (timing === "due_today") {
    return <Text type="supporting" color="primary">{!inColumn && <>{t("risks.reviewDue")} </>}{date}</Text>;
  }
  return date;
}

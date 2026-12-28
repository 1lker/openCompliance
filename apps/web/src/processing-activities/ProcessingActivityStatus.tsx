import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { DueText, type TimeState } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import {
  dpiaDecisionKeys,
  dpiaScreeningOutcomeKeys,
  dpiaStatusKeys,
  type DpiaDecision,
  type DpiaScreeningOutcome,
  type DpiaStatus,
  type ProcessingActivity,
  type ProcessingActivityStatus,
  type ReviewState,
} from "./types";

/** Record lifecycle state using the shared `LifecycleText` family (Active / Retired). */
export function ActivityLifecycleText({ status }: { status: ProcessingActivityStatus }) {
  return <LifecycleText kind="processing_activity" state={status} />;
}

/**
 * DPIA workflow status using DESIGN.md 2.1 forms (never a Badge):
 * - `completed` -> Done
 * - `required` or stale screening -> Attention
 * - `not_required` / `unscreened` -> Plain
 */
export function DpiaStatusText({ status, stale = false }: { status: DpiaStatus; stale?: boolean }) {
  const { t } = useTranslation("privacy");
  if (stale) {
    return <StatusMark form="attention" label={t("processing.rescreen")} detail={t(dpiaStatusKeys[status])} />;
  }
  switch (status) {
    case "completed":
      return <StatusMark form="done" label={t(dpiaStatusKeys.completed)} />;
    case "required":
      return <StatusMark form="attention" label={t(dpiaStatusKeys.required)} />;
    case "not_required":
      return <StatusMark form="plain" icon="oc:notApplicable" label={t(dpiaStatusKeys.not_required)} />;
    case "unscreened":
      return <StatusMark form="plain" label={t(dpiaStatusKeys.unscreened)} />;
  }
}

/**
 * Historical DPIA screening outcome shown in the DPIA screening section.
 * Keeps the attention warning while a DPIA is still required or screening is stale,
 * and clears it to plain neutral text only once a matching current DPIA is approved
 * (`approved` or `approved_with_measures`).
 */
export function DpiaScreeningOutcomeText({
  outcome,
  approved = false,
  stale = false,
}: {
  outcome: DpiaScreeningOutcome;
  approved?: boolean;
  stale?: boolean;
}) {
  const { t } = useTranslation("privacy");
  if (stale) {
    return <StatusMark form="attention" label={t("processing.rescreen")} detail={t(dpiaScreeningOutcomeKeys[outcome])} />;
  }
  if (outcome === "required" && !approved) {
    return <StatusMark form="attention" label={t(dpiaScreeningOutcomeKeys.required)} />;
  }
  return <StatusMark form="plain" label={t(dpiaScreeningOutcomeKeys[outcome])} />;
}

/** Controller processing activity missing a legal basis (shown as an attention gap). */
export function MissingLegalBasisText({ size = "body" }: { size?: StatusTextSize }) {
  const { t } = useTranslation("privacy");
  return <StatusMark form="attention" size={size} label={t("processing.noLegalBasis")} />;
}

/** DPIA decision outcome using DESIGN.md 2.1 forms (no Badge). */
export function DpiaDecisionText({ decision }: { decision: DpiaDecision }) {
  const { t } = useTranslation("privacy");
  switch (decision) {
    case "approved":
    case "approved_with_measures":
      return <StatusMark form="done" label={t(dpiaDecisionKeys[decision])} />;
    case "consult_authority":
      return <StatusMark form="attention" label={t(dpiaDecisionKeys.consult_authority)} />;
    case "rejected":
      return <StatusMark form="plain" label={t(dpiaDecisionKeys.rejected)} />;
  }
}

function reviewTimeState(reviewState: ReviewState): TimeState {
  switch (reviewState) {
    case "overdue":
      return "overdue";
    case "due_soon":
      return "due_soon";
    case "upcoming":
    case "not_scheduled":
      return "none";
  }
}

/** Review due date and overdue state via the shared `DueText` family, surfacing unreviewed activities. */
export function ActivityReviewText({
  activity,
  prefix,
}: {
  activity: Pick<ProcessingActivity, "nextReviewDueOn" | "reviewState" | "lastReviewedOn">;
  prefix?: string;
}) {
  const { t } = useTranslation("privacy");
  if (activity.lastReviewedOn === null && activity.nextReviewDueOn) {
    if (activity.reviewState === "overdue") {
      return (
        <StatusMark
          form="attention"
          label={t("processing.review.overdue")}
          detail={(
            <Trans
              ns="privacy"
              i18nKey="processing.neverReviewedDue"
              components={{ date: <DateText value={activity.nextReviewDueOn} /> }}
            />
          )}
        />
      );
    }
    return (
      <StatusMark
        form="plain"
        label={t("processing.neverReviewed")}
        detail={(
          <Trans
            ns="privacy"
            i18nKey="processing.due"
            components={{ date: <DateText value={activity.nextReviewDueOn} />, prefix: <>{prefix ?? t("processing.dueLabel")}</> }}
          />
        )}
      />
    );
  }
  return (
    <DueText
      date={activity.nextReviewDueOn}
      state={reviewTimeState(activity.reviewState)}
      prefix={prefix}
      noDateText={t("processing.noReviewDate")}
    />
  );
}

/**
 * The next review as a row's date fact, the wording and ink of the vendor register's `ReviewFact`: primary ink only
 * while the server's review state is due soon or overdue, muted otherwise. The peek keeps `ActivityReviewText`.
 */
export function ActivityReviewFact({
  activity,
  inColumn = false,
}: {
  /** The column already names the review, so a date that needs no other word stands alone. */
  inColumn?: boolean;
  activity: Pick<ProcessingActivity, "nextReviewDueOn" | "reviewState" | "lastReviewedOn">;
}) {
  const { t } = useTranslation("privacy");
  const date = activity.nextReviewDueOn;
  if (!date) return <>{t("processing.noReviewDate")}</>;
  const never = activity.lastReviewedOn === null;
  const overdue = activity.reviewState === "overdue";
  const dueSoon = activity.reviewState === "due_soon";
  const key = overdue
    ? (never ? "processing.neverOverdue" : "processing.reviewOverdue")
    : never ? "processing.neverDue" : dueSoon ? "processing.reviewDue" : "processing.reviewLabel";
  const fact = <Trans ns="privacy" i18nKey={key} components={{ date: <DateText value={date} /> }} />;
  if (inColumn && key === "processing.reviewLabel") return <DateText value={date} />;
  if (overdue) return <LateFact>{fact}</LateFact>;
  return dueSoon ? <Text type="supporting" color="primary">{fact}</Text> : fact;
}

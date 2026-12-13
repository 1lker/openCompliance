import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { DueText, type TimeState } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import {
  dpiaDecisionLabels,
  dpiaScreeningOutcomeLabels,
  dpiaStatusLabels,
  type DpiaDecision,
  type DpiaScreeningOutcome,
  type DpiaStatus,
  type ProcessingActivity,
  type ProcessingActivityStatus,
  type ReviewState,
} from "./types";

/** Record lifecycle state using the shared `LifecycleText` family (Active / Retired). */
export function ActivityLifecycleText({ status }: { status: ProcessingActivityStatus }) {
  return <LifecycleText kind="record" state={status} />;
}

/**
 * DPIA workflow status using DESIGN.md 2.1 forms (never a Badge):
 * - `completed` -> Done
 * - `required` or stale screening -> Attention
 * - `not_required` / `unscreened` -> Plain
 */
export function DpiaStatusText({ status, stale = false }: { status: DpiaStatus; stale?: boolean }) {
  if (stale) {
    return <StatusMark form="attention" label="Re-screening needed" detail={dpiaStatusLabels[status]} />;
  }
  switch (status) {
    case "completed":
      return <StatusMark form="done" label={dpiaStatusLabels.completed} />;
    case "required":
      return <StatusMark form="attention" label={dpiaStatusLabels.required} />;
    case "not_required":
      return <StatusMark form="plain" label={dpiaStatusLabels.not_required} />;
    case "unscreened":
      return <StatusMark form="plain" label={dpiaStatusLabels.unscreened} />;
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
  if (stale) {
    return <StatusMark form="attention" label="Re-screening needed" detail={dpiaScreeningOutcomeLabels[outcome]} />;
  }
  if (outcome === "required" && !approved) {
    return <StatusMark form="attention" label={dpiaScreeningOutcomeLabels.required} />;
  }
  return <StatusMark form="plain" label={dpiaScreeningOutcomeLabels[outcome]} />;
}

/** Controller processing activity missing a legal basis (shown as an attention gap). */
export function MissingLegalBasisText({ size = "body" }: { size?: StatusTextSize }) {
  return <StatusMark form="attention" size={size} label="No legal basis" />;
}

/** DPIA decision outcome using DESIGN.md 2.1 forms (no Badge). */
export function DpiaDecisionText({ decision }: { decision: DpiaDecision }) {
  switch (decision) {
    case "approved":
    case "approved_with_measures":
      return <StatusMark form="done" label={dpiaDecisionLabels[decision]} />;
    case "consult_authority":
      return <StatusMark form="attention" label={dpiaDecisionLabels.consult_authority} />;
    case "rejected":
      return <StatusMark form="plain" label={dpiaDecisionLabels.rejected} />;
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
  if (activity.lastReviewedOn === null && activity.nextReviewDueOn) {
    if (activity.reviewState === "overdue") {
      return (
        <StatusMark
          form="attention"
          label="Overdue"
          detail={<>never reviewed · due <DateText value={activity.nextReviewDueOn} /></>}
        />
      );
    }
    return (
      <StatusMark
        form="plain"
        label="Never reviewed"
        detail={<>{prefix ? `${prefix} ` : "due "}<DateText value={activity.nextReviewDueOn} /></>}
      />
    );
  }
  return (
    <DueText
      date={activity.nextReviewDueOn}
      state={reviewTimeState(activity.reviewState)}
      prefix={prefix}
      noDateText="No review date"
    />
  );
}

/**
 * The next review as a row's date fact, the wording and ink of the vendor register's `ReviewFact`: primary ink only
 * while the server's review state is due soon or overdue, muted otherwise. The peek keeps `ActivityReviewText`.
 */
export function ActivityReviewFact({
  activity,
}: {
  activity: Pick<ProcessingActivity, "nextReviewDueOn" | "reviewState" | "lastReviewedOn">;
}) {
  const date = activity.nextReviewDueOn;
  if (!date) return <>No review date</>;
  const never = activity.lastReviewedOn === null;
  if (activity.reviewState === "overdue") {
    return (
      <Text type="supporting" color="primary">
        {never ? "Never reviewed, overdue " : "Review overdue, "}<DateText value={date} />
      </Text>
    );
  }
  if (activity.reviewState === "due_soon") {
    return (
      <Text type="supporting" color="primary">
        {never ? "Never reviewed, due " : "Review due "}<DateText value={date} />
      </Text>
    );
  }
  return <>{never ? "Never reviewed, due " : "Review "}<DateText value={date} /></>;
}

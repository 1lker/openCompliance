import { DueText, type TimeState } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import {
  dpiaDecisionLabels,
  dpiaStatusLabels,
  type DpiaDecision,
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

/** Review due date and overdue state via the shared `DueText` family. */
export function ActivityReviewText({
  activity,
  prefix,
}: {
  activity: Pick<ProcessingActivity, "nextReviewDueOn" | "reviewState">;
  prefix?: string;
}) {
  return (
    <DueText
      date={activity.nextReviewDueOn}
      state={reviewTimeState(activity.reviewState)}
      prefix={prefix}
      noDateText="No review date"
    />
  );
}

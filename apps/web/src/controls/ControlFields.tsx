import { Text } from "@astryxdesign/core/Text";
import { DueText } from "../ui/status/DueText";
import { FreshnessText } from "../ui/status/FreshnessText";
import type { Control } from "./transport";

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

/**
 * The next review a control reads: the day its schedule gives, none when its latest review left the date empty,
 * and the date the control stores where the server sends no schedule. Its overdue or due-soon state comes from
 * the server's clock (`control.reviewState`) and is never recomputed in the browser.
 */
export function NextReview({ control }: { control: Control }) {
  const date = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
  const state = control.reviewState === "overdue"
    ? "overdue"
    : control.reviewState === "due_soon"
      ? "due_soon"
      : "none";
  return <DueText date={date} state={state} noDateText="No review date" />;
}

/** Whether the control has current evidence, from the server's freshness calculation. */
export function ControlEvidenceState({ control }: { control: Control }) {
  if (!control.freshness) {
    return <Text type="body" color="secondary">Not available</Text>;
  }
  return <FreshnessText state={control.freshness.state} date={control.freshness.date} />;
}

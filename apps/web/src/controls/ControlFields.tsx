import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { DateText } from "../ui/DateText";
import { DueText } from "../ui/status/DueText";
import { FRESHNESS_LABELS, FreshnessText } from "../ui/status/FreshnessText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import type { Control } from "./transport";

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

/**
 * The next review date a control carries: the day its schedule gives, null when its latest review
 * left the date empty, or the control's stored review date when the server sends no schedule.
 */
export function nextReviewDate(control: Control): string | null {
  return control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
}

/**
 * The next review a control reads. Its overdue or due-soon state comes from the server's clock
 * (`control.reviewState`) and is never recomputed in the browser. In compact register cells an
 * overdue date carries the warning mark and primary tone on one line without separate prefix words.
 */
export function NextReview({
  control,
  compact = false,
  size = "body",
}: {
  control: Control;
  compact?: boolean;
  size?: StatusTextSize;
}) {
  const date = nextReviewDate(control);
  const state = control.reviewState === "overdue"
    ? "overdue"
    : control.reviewState === "due_soon"
      ? "due_soon"
      : "none";
  if (compact && date && state === "overdue") {
    return (
      <StatusMark
        form="attention"
        label={(
          <>
            <VisuallyHidden>Overdue, </VisuallyHidden>
            <DateText value={date} />
          </>
        )}
        size={size}
      />
    );
  }
  return <DueText date={date} state={state} noDateText="No review date" size={size} />;
}

/**
 * Whether the control has current evidence, from the server's freshness calculation. Register cells
 * pass `compact` to show the short state without its collection date; the peek keeps the date.
 */
export function ControlEvidenceState({
  control,
  compact = false,
  size = "body",
}: {
  control: Control;
  compact?: boolean;
  size?: StatusTextSize;
}) {
  if (!control.freshness) {
    return <Text type={size} color="secondary">Not available</Text>;
  }
  if (compact) {
    const { state } = control.freshness;
    const label = FRESHNESS_LABELS[state];
    if (state === "current") return <StatusMark form="done" label={label} size={size} />;
    if (state === "stale") return <StatusMark form="attention" label={label} size={size} />;
    return <StatusMark form="plain" icon={state === "due_soon" ? "clock" : "oc:evidenceNeverProvided"} label={label} size={size} />;
  }
  return <FreshnessText state={control.freshness.state} date={control.freshness.date} size={size} />;
}

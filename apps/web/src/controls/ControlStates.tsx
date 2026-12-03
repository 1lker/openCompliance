import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { CalendarDate } from "../WorkspaceOverview";
import type { Control } from "./transport";

/** The governing date, paired with the server-computed overdue state. */
export function ReviewDate({ control }: { control: Control }) {
  if (!control.reviewOverdue) return <CalendarDate value={control.nextReviewOn} />;
  return (
    <Text as="span" type="inherit" color="inherit" className="control-state control-state-attention">
      <Icon icon="clock" size="sm" color="warning" /> Overdue · due <CalendarDate value={control.nextReviewOn} />
    </Text>
  );
}

/** Whether evidence is recorded on the control's current revision; excluded controls need none. */
export function EvidenceState({ control }: { control: Control }) {
  if (control.applicability === "excluded") {
    return <Text as="span" type="inherit" color="inherit" className="control-state"><Icon icon="info" size="sm" /> Not required</Text>;
  }
  if (control.hasEvidence) {
    return <Text as="span" type="inherit" color="inherit" className="control-state"><Icon icon="copy" size="sm" /> Evidence recorded</Text>;
  }
  return (
    <Text as="span" type="inherit" color="inherit" className="control-state control-state-attention">
      <Icon icon="warning" size="sm" color="warning" /> No evidence
    </Text>
  );
}

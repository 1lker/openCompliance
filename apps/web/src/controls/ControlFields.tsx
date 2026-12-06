import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { MemberPerson } from "../people/useMemberPeople";
import { DueText } from "../ui/status/DueText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { WrittenText } from "../ui/WrittenText";
import { evidenceLabel } from "./evidenceType";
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

export function ControlFields({ control }: { control: Control }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Objective"><WrittenText as="span">{control.objective}</WrittenText></MetadataListItem>
      <MetadataListItem label="Scope"><WrittenText as="span">{control.scope}</WrittenText></MetadataListItem>
      <MetadataListItem label="Owner"><MemberPerson person={control.owner} operator={control.ownerActive} /></MetadataListItem>
      <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
      {control.applicabilityRationale && (
        <MetadataListItem label="Applicability rationale">
          <WrittenText as="span">{control.applicabilityRationale}</WrittenText>
        </MetadataListItem>
      )}
      <MetadataListItem label="Next review"><NextReview control={control} /></MetadataListItem>
      <MetadataListItem label="Evidence type">{evidenceLabel(control)}</MetadataListItem>
      {control.externalCode && (
        <MetadataListItem label="External code">
          <Text as="span" className="oc-machine-text">{control.externalCode}</Text>
        </MetadataListItem>
      )}
    </MetadataList>
  );
}

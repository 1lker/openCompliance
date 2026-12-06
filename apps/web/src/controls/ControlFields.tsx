import { MemberPerson } from "../people/useMemberPeople";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { evidenceLabel } from "./evidenceType";
import type { Control } from "./transport";

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

/**
 * The next review a control reads: the day its schedule gives, none when its latest review left the date empty,
 * and the date the control stores where the server sends no schedule.
 */
export function NextReview({ control }: { control: Control }) {
  const date = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
  return date ? <DateText value={date} /> : <Text as="span" color="secondary">No review date</Text>;
}

export function ControlFields({ control }: { control: Control }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Objective"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.objective}</Text></MetadataListItem>
      <MetadataListItem label="Scope"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.scope}</Text></MetadataListItem>
      <MetadataListItem label="Owner"><MemberPerson person={control.owner} operator={control.ownerActive} /></MetadataListItem>
      <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
      {control.applicabilityRationale && (
        <MetadataListItem label="Applicability rationale">
          <Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.applicabilityRationale}</Text>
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

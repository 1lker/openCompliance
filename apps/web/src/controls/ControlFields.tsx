import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { CalendarDate } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";
import type { Control } from "./transport";

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

export function ControlOwner({ control }: { control: Control }) {
  return <MemberName memberId={control.ownerMemberId} active={control.ownerActive} />;
}

export function ControlFields({ control, fields = "all" }: { control: Control; fields?: "all" | "definition" }) {
  const all = fields === "all";
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Objective"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.objective}</Text></MetadataListItem>
      <MetadataListItem label="Scope"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.scope}</Text></MetadataListItem>
      {all && <MetadataListItem label="Owner"><ControlOwner control={control} /></MetadataListItem>}
      {all && <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>}
      {control.applicabilityRationale && (
        <MetadataListItem label="Applicability rationale">
          <Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.applicabilityRationale}</Text>
        </MetadataListItem>
      )}
      {all && <MetadataListItem label="Next review"><CalendarDate value={control.nextReviewOn} /></MetadataListItem>}
    </MetadataList>
  );
}

import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import type { ReactNode } from "react";
import { Region } from "../Region";
import { Facts } from "./Facts";
import { FoldedRows } from "./Rows";
import { ContentStack, ProseMeasure } from "./TextHelpers";
import { translate as commonText } from "../../i18n/common";

/**
 * One headed part of a record's Details tab: an `h2` region whose text keeps to the reading measure, so a sentence never
 * runs across the whole 960 column. A record's Details reads as a few of these, in the order a person needs them (what
 * decides the result, how to fix it, what it reads), never as one long stack of labelled paragraphs.
 */
export function DetailRegion({ title, headingId, children }: { title: string; headingId?: string; children?: ReactNode }) {
  return (
    <Region level={2} title={title} headingId={headingId}>
      <ProseMeasure>
        <ContentStack>{children}</ContentStack>
      </ProseMeasure>
    </Region>
  );
}

export type TechnicalFact = {
  label: string;
  value: ReactNode;
};

/**
 * Machine values a person needs only to grant access or to file a support request (provider scope strings, rule and
 * record identifiers), folded closed at the end of a Details region under one quiet "Technical details" trigger. Nothing
 * is dropped: every value stays one click away. Facts without a value are left out, and with none left nothing is drawn.
 */
export function TechnicalDetails({ facts }: { facts: readonly TechnicalFact[] }) {
  const shown = facts.filter((fact) => fact.value !== null && fact.value !== undefined && fact.value !== false);
  if (shown.length === 0) return null;
  return (
    <FoldedRows label={commonText("record.technicalDetails")}>
      <Facts placement="stack">
        {shown.map((fact) => <MetadataListItem key={fact.label} label={fact.label}>{fact.value}</MetadataListItem>)}
      </Facts>
    </FoldedRows>
  );
}

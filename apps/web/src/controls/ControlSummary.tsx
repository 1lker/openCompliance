import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { CheckStatus } from "../api";
import { CheckResult } from "../WorkspaceOverview";
import { applicabilityLabel, ControlOwner } from "./ControlFields";
import { EvidenceState, ReviewDate } from "./ControlStates";
import { frameworkLabels } from "./frameworkReferenceTransport";
import type { Control } from "./transport";
import type { ControlSummary as Summary, SummaryPart } from "./useControlSummary";

const statusOrder: CheckStatus[] = ["failed", "insufficient_evidence", "passed"];

function Part<T>({ part, label, children }: { part: SummaryPart<T>; label: string; children: (items: T[], hasMore: boolean) => ReactNode }) {
  if (part.kind === "loading") return <Skeleton width="min(100%, 12rem)" height="var(--spacing-4)" radius={1} aria-label={`Loading ${label}`} />;
  if (part.kind === "error") return <Text as="span" color="secondary">Could not load {label}.</Text>;
  if (part.kind !== "ready") return null;
  return <>{children(part.items, part.hasMore)}</>;
}

function count(value: number, hasMore: boolean) {
  return hasMore ? `${value}+` : String(value);
}

function EvidenceBreakdown({ control, summary }: { control: Control; summary: Summary }) {
  const { revision } = control;
  return (
    <HStack gap={3} wrap="wrap" vAlign="center">
      <Part part={summary.links} label="linked check outcomes">
        {(links, hasMore) => {
          const current = links.filter((link) => link.controlRevision === revision);
          if (!current.length) return null;
          return (
            <HStack as="span" gap={2} wrap="wrap" vAlign="center">
              <Text as="span">{count(current.length, hasMore)} linked check {current.length === 1 && !hasMore ? "outcome" : "outcomes"}</Text>
              {statusOrder.map((status) => {
                const matching = current.filter((link) => link.result === status).length;
                return matching ? (
                  <HStack as="span" key={status} gap={1} vAlign="center">
                    <CheckResult status={status} />
                    <Text as="span" color="secondary">{matching}</Text>
                  </HStack>
                ) : null;
              })}
            </HStack>
          );
        }}
      </Part>
      <Part part={summary.manual} label="manual evidence">
        {(evidence, hasMore) => {
          const current = evidence.filter((item) => item.controlRevision === revision).length;
          return current ? (
            <Text as="span">{count(current, hasMore)} manual evidence {current === 1 && !hasMore ? "record" : "records"}</Text>
          ) : null;
        }}
      </Part>
    </HStack>
  );
}

/** Facts users act on, shown between the header and the tabs. */
export default function ControlSummary({ control, summary }: { control: Control; summary: Summary }) {
  const { revision } = control;
  return (
    <MetadataList columns="multi" label={{ position: "top" }} aria-label="Control summary" className="controls-summary">
      <MetadataListItem label="Owner"><ControlOwner control={control} /></MetadataListItem>
      <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
      <MetadataListItem label="Next review"><ReviewDate control={control} /></MetadataListItem>
      <MetadataListItem label={`Evidence for revision ${revision}`} className="controls-summary-wide">
        <HStack gap={3} wrap="wrap" vAlign="center">
          <EvidenceState control={control} />
          {control.hasEvidence && <EvidenceBreakdown control={control} summary={summary} />}
        </HStack>
      </MetadataListItem>
      {control.applicabilityRationale && (
        <MetadataListItem label="Applicability rationale" className="controls-summary-wide">
          <Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.applicabilityRationale}</Text>
        </MetadataListItem>
      )}
      <MetadataListItem label="Scope"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.scope}</Text></MetadataListItem>
      {summary.references.kind !== "ready" || summary.references.items.some((reference) => reference.controlRevision === revision) ? (
        <MetadataListItem label="Framework references">
          <Part part={summary.references} label="framework references">
            {(references, hasMore) => (
              <HStack as="span" gap={2} wrap="wrap">
                {references.filter((reference) => reference.controlRevision === revision).map((reference) => (
                  <Text as="span" key={reference.id}>
                    {frameworkLabels[reference.framework]} <Code>{reference.referenceCode}</Code>
                  </Text>
                ))}
                {hasMore && <Text as="span" color="secondary">and more</Text>}
              </HStack>
            )}
          </Part>
        </MetadataListItem>
      ) : null}
    </MetadataList>
  );
}

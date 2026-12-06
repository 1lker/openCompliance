import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import { ScopeRecordTime } from "./ScopeRecords";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates, ScopeDay, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeDetail, type ScopeRevision } from "./transport";
import { useRecordTitle } from "../ui/documentTitle";

export type DetailState =
  | { status: "loading" }
  | { status: "error" }
  | { status: "missing" }
  | { status: "ready"; detail: ScopeDetail; revisions: ScopeRevision[] };

/** Selected entry: lifecycle, in-scope periods and revision history. */
export default function ScopeEntryDetail({ state, headingRef, onBack, onEdit, onRetire, onRetry }: {
  state: DetailState;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEdit: () => void;
  onRetire: () => void;
  onRetry: () => void;
}) {
  return (
    <VStack as="section" id="scope-entry-detail" gap={4} className="scope-detail" aria-busy={state.status === "loading"}>
      <HStack hAlign="start" className="scope-back">
        <Button label="Back to program scope" variant="ghost" size="sm" icon={<Icon icon="chevronLeft" />} onClick={onBack} />
      </HStack>
      {state.status === "loading" && (
        <VStack gap={3} role="status" aria-label="Loading scope entry">
          <Skeleton width="60%" height={28} />
          <Skeleton width="40%" height={16} />
          <Skeleton width="100%" height={96} />
        </VStack>
      )}
      {state.status === "error" && (
        <Banner status="error" role="alert" title="Could not load this scope entry."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      )}
      {state.status === "missing" && (
        <EmptyState headingLevel={2} title="Scope entry not found"
          description="It does not exist in this workspace. Choose an entry from the register." />
      )}
      {state.status === "ready" && <Loaded state={state} headingRef={headingRef} onEdit={onEdit} onRetire={onRetire} />}
    </VStack>
  );
}

/** The newest period that held a day in scope, or that none did; the periods below list every one. */
function InScope({ entry, periods }: ScopeDetail) {
  const [held] = heldPeriods(periods);
  if (held) return <ScopeDates from={held.inScopeFrom} retiredOn={held.retiredOn} />;
  const never = neverInScopeRetiredOn(entry.inScopeFrom, entry.retiredOn);
  return never ? <NeverInScope retiredOn={never} /> : <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />;
}

function Loaded({ state: { detail: { entry, periods }, revisions }, headingRef, onEdit, onRetire }: {
  state: Extract<DetailState, { status: "ready" }>;
  headingRef: Ref<HTMLHeadingElement>;
  onEdit: () => void;
  onRetire: () => void;
}) {
  const canRetire = entry.status === "active";
  useRecordTitle(entry.name);
  return (
    <>
      <HStack gap={2} vAlign="start" hAlign="between" wrap="wrap">
        <VStack gap={1}>
          <Heading level={2} id="scope-entry-heading" tabIndex={-1} ref={headingRef}>{entry.name}</Heading>
          <ScopeLifecycle entry={entry} />
        </VStack>
        <HStack gap={2} vAlign="center">
          <Button label="Edit" variant="secondary" onClick={onEdit} />
          <MoreMenu label={`More actions for ${entry.name}`} alignment="end" items={[
            {
              id: "retire", label: "Retire entry", variant: "destructive", onClick: onRetire, isDisabled: !canRetire,
              description: canRetire ? undefined : "Only an entry in scope with no retirement date can be retired.",
            },
          ]} />
        </HStack>
      </HStack>
      <Text as="p">{entry.description}</Text>
      <MetadataList>
        <MetadataListItem label="Type">{scopeKinds[entry.kind]}</MetadataListItem>
        <MetadataListItem label="In scope"><InScope entry={entry} periods={periods} /></MetadataListItem>
        <MetadataListItem label="Linked">
          {entry.linkedControls} {entry.linkedControls === 1 ? "control" : "controls"} · {entry.linkedRisks}{" "}
          {entry.linkedRisks === 1 ? "risk" : "risks"} (current revisions)
        </MetadataListItem>
        <MetadataListItem label="Current revision">
          <ScopeRecordTime member={entry.revisedBy ?? entry.revisedByMemberId} timestamp={entry.revisedAt} label={`Revision ${entry.revision}, recorded by`} />
        </MetadataListItem>
      </MetadataList>
      <VStack as="section" gap={2} aria-labelledby="scope-periods-heading">
        <Heading level={3} id="scope-periods-heading">In-scope periods</Heading>
        <List aria-labelledby="scope-periods-heading" hasDividers>
          {periods.map((period) => (
            <ListItem key={period.id} label={<Text type="label"><ScopeDates from={period.inScopeFrom} retiredOn={period.retiredOn} /></Text>}
              description={(
                <VStack gap={1}>
                  <ScopeRecordTime member={period.enteredBy ?? period.enteredByMemberId} timestamp={period.enteredAt} label="Entered by" />
                  {period.entryReason && <Text type="supporting">Reason: {period.entryReason}</Text>}
                  {period.retiredOn && period.retiredAt && period.retiredByMemberId && (
                    <>
                      <Text type="supporting">Out of scope from <ScopeDay value={period.retiredOn} /></Text>
                      <ScopeRecordTime member={period.retiredBy ?? period.retiredByMemberId} timestamp={period.retiredAt} label="Retired by" />
                    </>
                  )}
                  {period.retirementReason && <Text type="supporting">Reason: {period.retirementReason}</Text>}
                </VStack>
              )} />
          ))}
        </List>
      </VStack>
      <VStack as="section" gap={2} aria-labelledby="scope-history-heading">
        <Heading level={3} id="scope-history-heading">History</Heading>
        <List aria-labelledby="scope-history-heading" hasDividers>
          {revisions.map((revision) => (
            <ListItem key={revision.revision} label={`Revision ${revision.revision} · ${revision.name}`}
              description={(
                <VStack gap={1}>
                  <Text type="supporting">{revision.description}</Text>
                  <ScopeRecordTime member={revision.revisedBy ?? revision.revisedByMemberId} timestamp={revision.revisedAt} label="Recorded by" />
                </VStack>
              )} />
          ))}
        </List>
      </VStack>
    </>
  );
}

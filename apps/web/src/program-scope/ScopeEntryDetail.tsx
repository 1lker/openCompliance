import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import { CheckTimestamp } from "../WorkspaceOverview";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { personInSentence } from "./ScopeRecords";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates, ScopeDay, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeDetail, type ScopePeriod, type ScopeRegisterEntry, type ScopeRevision } from "./transport";

export type DetailState =
  | { status: "loading" }
  | { status: "error" }
  | { status: "missing" }
  | { status: "ready"; detail: ScopeDetail; revisions: ScopeRevision[] };

/** The newest period that held a day in scope, or that none did; the periods below list every one. */
function InScope({ entry, periods }: ScopeDetail) {
  const [held] = heldPeriods(periods);
  if (held) return <ScopeDates from={held.inScopeFrom} retiredOn={held.retiredOn} />;
  const never = neverInScopeRetiredOn(entry.inScopeFrom, entry.retiredOn);
  return never ? <NeverInScope retiredOn={never} /> : <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />;
}

/** One in-scope period: date range, supporting provenance line, and optional reason (at most three layers). */
function PeriodItem({ period }: { period: ScopePeriod }) {
  const retired = Boolean(period.retiredOn && period.retiredAt && period.retiredByMemberId);
  const reason = period.entryReason && period.retirementReason
    ? `Entry: ${period.entryReason} Retirement: ${period.retirementReason}`
    : period.retirementReason ?? period.entryReason;

  return (
    <ListItem
      label={<ScopeDates from={period.inScopeFrom} retiredOn={period.retiredOn} />}
      description={(
        <VStack gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>
              Entered by <bdi>{personInSentence(period.enteredBy ?? period.enteredByMemberId)}</bdi> on{" "}
              <CheckTimestamp value={period.enteredAt} />
            </Fact>
            {retired && period.retiredOn && (
              <Fact>Out of scope from <ScopeDay value={period.retiredOn} /></Fact>
            )}
            {retired && period.retiredAt && period.retiredByMemberId && (
              <Fact>
                Retired by <bdi>{personInSentence(period.retiredBy ?? period.retiredByMemberId)}</bdi> on{" "}
                <CheckTimestamp value={period.retiredAt} />
              </Fact>
            )}
          </Text>
          {reason && <Text type="body" color="primary">{reason}</Text>}
        </VStack>
      )}
    />
  );
}

function Loaded({ state: { detail: { entry, periods }, revisions } }: {
  state: Extract<DetailState, { status: "ready" }>;
}) {
  useRecordTitle(entry.name);
  return (
    <VStack gap={5} className="oc-whole-times">
      <VStack gap={3}>
        <ScopeLifecycle entry={entry} />
        <Text as="p">{entry.description}</Text>
        <MetadataList orientation="horizontal" label={{ position: "top" }}>
          <MetadataListItem label="In scope">
            <InScope entry={entry} periods={periods} />
          </MetadataListItem>
          <MetadataListItem label="Linked">
            {entry.linkedControls} {entry.linkedControls === 1 ? "control" : "controls"} · {entry.linkedRisks}{" "}
            {entry.linkedRisks === 1 ? "risk" : "risks"} (current revisions)
          </MetadataListItem>
          <MetadataListItem label="Current revision">
            Revision {entry.revision} · <bdi>{personInSentence(entry.revisedBy ?? entry.revisedByMemberId)}</bdi> ·{" "}
            <CheckTimestamp value={entry.revisedAt} />
          </MetadataListItem>
        </MetadataList>
      </VStack>
      <Divider />
      <VStack as="section" gap={2} aria-labelledby="scope-periods-heading">
        <Heading level={3} accessibilityLevel={2} id="scope-periods-heading">In-scope periods</Heading>
        <List aria-labelledby="scope-periods-heading" hasDividers edge="flush">
          {periods.map((period) => <PeriodItem key={period.id} period={period} />)}
        </List>
      </VStack>
      <Divider />
      <VStack as="section" gap={2} aria-labelledby="scope-history-heading">
        <Heading level={3} accessibilityLevel={2} id="scope-history-heading">History</Heading>
        <List aria-labelledby="scope-history-heading" hasDividers edge="flush">
          {revisions.map((revision) => (
            <ListItem
              key={revision.revision}
              label={revision.name}
              description={(
                <VStack gap={1}>
                  <Text type="supporting" color="secondary" className="oc-facts-line">
                    <Fact><bdi>{personInSentence(revision.revisedBy ?? revision.revisedByMemberId)}</bdi></Fact>
                    <Fact><CheckTimestamp value={revision.revisedAt} /></Fact>
                    <Fact>Revision {revision.revision}</Fact>
                  </Text>
                  <Text type="body" color="primary">{revision.description}</Text>
                </VStack>
              )}
            />
          ))}
        </List>
      </VStack>
    </VStack>
  );
}

/** Light-record peek holding the entire scope entry: lifecycle, facts, in-scope periods, history and actions. */
export default function ScopeEntryDetail({ isOpen, state, preview, busy, onClose, onEdit, onRetire, onRetry }: {
  isOpen: boolean;
  state: DetailState;
  preview?: ScopeRegisterEntry;
  busy: boolean;
  onClose: () => void;
  onEdit: () => void;
  onRetire: () => void;
  onRetry: () => void;
}) {
  const ready = state.status === "ready" ? state : undefined;
  const entry = ready?.detail.entry ?? preview;
  const currentHeader = state.status === "missing"
    ? { title: "Scope entry", subtitle: undefined }
    : { title: entry?.name ?? "Scope entry", subtitle: entry ? scopeKinds[entry.kind] : undefined };
  // Keep the entry's header text while the drawer finishes its closing transition.
  const [lastHeader, setLastHeader] = useState<{ title: string; subtitle?: string }>(currentHeader);
  if (isOpen && (lastHeader.title !== currentHeader.title || lastHeader.subtitle !== currentHeader.subtitle)) {
    setLastHeader(currentHeader);
  }
  const header = isOpen ? currentHeader : lastHeader;
  const canRetire = ready?.detail.entry.status === "active";

  return (
    <InfoDrawer
      title={header.title}
      subtitle={header.subtitle}
      isOpen={isOpen}
      isBusy={busy}
      onClose={onClose}
      footer={ready ? (
        <>
          <MoreMenu
            label={`More actions for ${ready.detail.entry.name}`}
            alignment="end"
            items={[
              {
                id: "retire",
                label: "Retire entry",
                variant: "destructive",
                onClick: onRetire,
                isDisabled: !canRetire,
                description: canRetire ? undefined : "Only an entry in scope with no retirement date can be retired.",
              },
            ]}
          />
          <Button label="Edit" variant="primary" onClick={onEdit} />
        </>
      ) : undefined}
    >
      {isOpen && state.status === "loading" && (
        <VStack gap={4} role="status" aria-label="Loading scope entry" aria-busy="true">
          <Skeleton width="40%" height="var(--spacing-5)" />
          <VStack gap={1.5}>
            <Skeleton width="100%" height="var(--spacing-4)" />
            <Skeleton width="75%" height="var(--spacing-4)" />
          </VStack>
          <VStack gap={2}>
            <Skeleton width="50%" height="var(--spacing-4)" />
            <Skeleton width="80%" height="var(--spacing-4)" />
          </VStack>
          <Divider />
          <Skeleton width="45%" height="var(--spacing-5)" />
          <Skeleton width="100%" height="var(--spacing-10)" />
        </VStack>
      )}
      {isOpen && state.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3} accessibilityLevel={2}>Could not load this scope entry.</Heading>}
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      )}
      {isOpen && state.status === "missing" && (
        <EmptyState
          isCompact
          headingLevel={2}
          title="Scope entry not found"
          description="It does not exist in this workspace. Choose an entry from the register."
        />
      )}
      {isOpen && ready && <Loaded state={ready} />}
    </InfoDrawer>
  );
}

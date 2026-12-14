import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { Check } from "../api";
import { SelfReportedSubject, sourceNoun } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems } from "../evidence/observationIdentifiers";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DispositionText } from "../ui/status/DispositionText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { DispositionRevision, ReviewedEvidenceReceipt, SnapshotState } from "./types";

function SnapshotSource({ evidence }: { evidence: Check }) {
  if (evidence.selfReported) {
    return <SelfReportedSubject subject={evidence.repository} source={evidence.selfReported} />;
  }
  const noun = sourceNoun(evidence.source);
  return (
    <MetadataListItem label={noun.label}>
      {noun.identifier
        ? <Code size="inherit">{evidence.repository}</Code>
        : <Text>{evidence.source?.targetName ?? evidence.repository}</Text>}
    </MetadataListItem>
  );
}

/** The retained check's own facts, in reading order: its recorded outcome, its source and when it was checked. */
export function snapshotFacts(evidence: Check) {
  return (
    <>
      <MetadataListItem label="Recorded outcome">
        <CheckResultBadge result={evidence.status} />
      </MetadataListItem>
      <SnapshotSource evidence={evidence} />
      <MetadataListItem label="Checked">
        <CheckTimestamp value={evidence.checkedAt} />
      </MetadataListItem>
    </>
  );
}

/** The fingerprints of a retained check and the identifiers its observations name, for its Details. */
export function snapshotDetailFacts(receipt: ReviewedEvidenceReceipt) {
  return (
    <>
      <MetadataListItem label="Revision fingerprint">
        <Identifier value={receipt.evidenceRevisionDigest} label="revision fingerprint" />
      </MetadataListItem>
      {receipt.captureDigest && (
        <MetadataListItem label="Capture fingerprint">
          <Identifier value={receipt.captureDigest} label="capture fingerprint" />
        </MetadataListItem>
      )}
      {observationIdentifierItems(receipt.evidence.observations)}
    </>
  );
}

/** The retained check's rule and observations as they were reviewed. */
export function SnapshotRegions({ evidence, headingLevel = 3 }: { evidence: Check; headingLevel?: 2 | 3 }) {
  return (
    <>
      <Region title="Rule at review time" level={headingLevel}>
        <Text as="p">{evidence.rule}</Text>
      </Region>

      <Region title="Observations in snapshot" level={headingLevel} meta={String(evidence.observations.length)}>
        {evidence.observations.length > 0 ? (
          <Rows listStyle="decimal">
            {evidence.observations.map((observation) => (
              <ListItem
                key={observation.id}
                align="start"
                label={<Text as="span" type="label" weight="semibold">{observation.label}</Text>}
                description={
                  <TightStack as="span">
                    <Text type="supporting" color="secondary"><bdi>{observation.source}</bdi></Text>
                    <Text type="supporting" color="secondary" hasTabularNumbers>
                      <CheckTimestamp value={observation.recordedAt} />
                    </Text>
                    <WrittenText as="span">
                      {observationDetail(observation.detail)}
                    </WrittenText>
                  </TightStack>
                }
              />
            ))}
          </Rows>
        ) : (
          <Text as="p" color="secondary">No observations were recorded in this snapshot.</Text>
        )}
      </Region>
    </>
  );
}

/** The retained check as it was reviewed: its outcome, rule, observations and fingerprints. */
export function HistoricalSnapshotBody({
  receipt,
  headingLevel = 3,
}: {
  receipt: ReviewedEvidenceReceipt;
  headingLevel?: 2 | 3;
}) {
  const { evidence } = receipt;
  return (
    <ContentStack>
      <Facts placement="page">{snapshotFacts(evidence)}</Facts>
      <SnapshotRegions evidence={evidence} headingLevel={headingLevel} />
      <Collapsible
        defaultIsOpen={false}
        trigger={<Text as="span" type="label" weight="semibold">Details</Text>}
      >
        <Facts placement="page">{snapshotDetailFacts(receipt)}</Facts>
      </Collapsible>
    </ContentStack>
  );
}

/** `supplement` is a section of its own, following the snapshot inside the same layout stack. */
export function HistoricalSnapshotPanel({
  snapshot,
  supplement,
  onClose,
  onRetry,
}: {
  snapshot: SnapshotState;
  supplement?: ReactNode;
  onClose?: () => void;
  onRetry: (digest: string) => void;
}) {
  return (
    <>
      <Region
        title="Historical evidence snapshot"
        level={3}
        headingId="historical-snapshot-heading"
        aria-busy={snapshot.kind === "loading"}
        actions={onClose ? <Button label="Close snapshot" variant="secondary" onClick={onClose} /> : undefined}
      >
        {snapshot.kind === "loading" && (
          <RegionSkeleton label="Loading historical evidence snapshot" rows={3} />
        )}

        {snapshot.kind === "error" && (
          <PageFailure
            kind="load"
            title="Could not load historical evidence snapshot"
            description={snapshot.message}
            onRetry={() => onRetry(snapshot.digest)}
          />
        )}

        {snapshot.kind === "ready" && <HistoricalSnapshotBody receipt={snapshot.receipt} />}
      </Region>
      {snapshot.kind === "ready" && supplement}
    </>
  );
}

export function RevisionHistorySection({
  viewer,
  history,
  snapshot,
  snapshotSupplement,
  inspectedDigest,
  onToggleSnapshot,
  onCloseSnapshot,
  onRetrySnapshot,
}: {
  viewer: MemberViewer;
  history: DispositionRevision[];
  snapshot?: SnapshotState;
  snapshotSupplement?: ReactNode;
  inspectedDigest?: string;
  onToggleSnapshot: (digest: string, trigger: HTMLButtonElement | null) => void;
  onCloseSnapshot: () => void;
  onRetrySnapshot: (digest: string) => void;
}) {
  const people = useMemberPeople(viewer);
  return (
    <>
      {history.length > 0 && (
        <Collapsible
          defaultIsOpen={false}
          trigger={
            <Text as="span" type="label" weight="semibold">
              Disposition history ({history.length}{" "}
              {history.length === 1 ? "revision" : "revisions"})
            </Text>
          }
        >
          <Rows kind="log">
            {history.map((revision) => (
              <ListItem
                key={revision.id}
                align="start"
                label={
                  <InlineRow>
                    <Text as="span" type="label" weight="semibold" hasTabularNumbers>
                      Revision {revision.revisionNumber}
                    </Text>
                    <DispositionText disposition={revision.disposition} />
                    <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                      <CheckTimestamp value={revision.recordedAt} />
                    </Text>
                  </InlineRow>
                }
                endContent={
                  <Button
                    label={
                      inspectedDigest === revision.evidenceRevisionDigest
                        ? "Hide snapshot"
                        : "Inspect snapshot"
                    }
                    aria-expanded={inspectedDigest === revision.evidenceRevisionDigest}
                    variant="ghost"
                    onClick={(event) =>
                      onToggleSnapshot(
                        revision.evidenceRevisionDigest,
                        event.currentTarget instanceof HTMLButtonElement ? event.currentTarget : null,
                      )
                    }
                  />
                }
                description={
                  <TightStack as="span">
                    <WrittenText as="span" color="primary">
                      {revision.rationale}
                    </WrittenText>
                    <InlineRow as="span">
                      <Text as="span" type="supporting" color="secondary">Reviewer</Text>
                      {people(revision.reviewer)}
                    </InlineRow>
                  </TightStack>
                }
              />
            ))}
          </Rows>
        </Collapsible>
      )}

      {snapshot && (
        <HistoricalSnapshotPanel
          snapshot={snapshot}
          supplement={snapshotSupplement}
          onClose={onCloseSnapshot}
          onRetry={onRetrySnapshot}
        />
      )}
    </>
  );
}

import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { Check } from "../api";
import { SelfReportedSubject, sourceNoun } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { ObservationIdentifiers } from "../evidence/observationIdentifiers";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineRow, Rows, TightStack } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DispositionText } from "../ui/status/DispositionText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { DispositionRevision, SnapshotState } from "./types";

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
    <ContentStack as="section" aria-labelledby="historical-snapshot-heading">
      <InlineRow justify="between">
        <TightStack>
          <Text as="span" type="supporting" color="secondary" weight="semibold">Retained receipt</Text>
          <Heading level={4} id="historical-snapshot-heading">Historical evidence snapshot</Heading>
        </TightStack>
        {onClose && <Button label="Close snapshot" variant="ghost" size="sm" onClick={onClose} />}
      </InlineRow>

      {snapshot.kind === "loading" && (
        <Spinner label="Loading historical evidence snapshot" />
      )}

      {snapshot.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load historical evidence snapshot"
          description={snapshot.message}
          endContent={
            <Button
              label="Retry"
              variant="secondary"
              size="sm"
              onClick={() => onRetry(snapshot.digest)}
            />
          }
        />
      )}

      {snapshot.kind === "ready" && (
        <ContentStack>
          <Facts placement="stack">
            <MetadataListItem label="Revision fingerprint">
              <Identifier value={snapshot.receipt.evidenceRevisionDigest} label="revision fingerprint" />
            </MetadataListItem>
            <MetadataListItem label="Recorded outcome">
              <CheckResultBadge result={snapshot.receipt.evidence.status} />
            </MetadataListItem>
            <SnapshotSource evidence={snapshot.receipt.evidence} />
            <MetadataListItem label="Checked">
              <CheckTimestamp value={snapshot.receipt.evidence.checkedAt} />
            </MetadataListItem>
            {snapshot.receipt.captureDigest && (
              <MetadataListItem label="Capture fingerprint">
                <Identifier value={snapshot.receipt.captureDigest} label="capture fingerprint" />
              </MetadataListItem>
            )}
          </Facts>

          <TightStack>
            <Text as="span" type="supporting" color="secondary" weight="semibold">Rule at review time</Text>
            <Text as="p">{snapshot.receipt.evidence.rule}</Text>
          </TightStack>

          <TightStack>
            <Text as="span" type="supporting" color="secondary" weight="semibold">
              Observations in snapshot ({snapshot.receipt.evidence.observations.length})
            </Text>
            {snapshot.receipt.evidence.observations.length > 0 ? (
              <Rows kind="log" listStyle="decimal">
                {snapshot.receipt.evidence.observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    align="start"
                    label={<Text as="span" type="label" weight="semibold">{observation.label}</Text>}
                    description={
                      <TightStack as="span">
                        <WrittenText as="span" color="secondary">
                          {observationDetail(observation.detail)}
                        </WrittenText>
                        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                          <CheckTimestamp value={observation.recordedAt} /> · Source <bdi>{observation.source}</bdi>
                        </Text>
                      </TightStack>
                    }
                  />
                ))}
              </Rows>
            ) : (
              <Text as="p" color="secondary">No observations were recorded in this snapshot.</Text>
            )}
          </TightStack>
          <ObservationIdentifiers
            observations={snapshot.receipt.evidence.observations}
            title={<Text as="span" type="supporting" color="secondary" weight="semibold">Details</Text>}
          />
          {supplement}
        </ContentStack>
      )}
    </ContentStack>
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
                    size="sm"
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

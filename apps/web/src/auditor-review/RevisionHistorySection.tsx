import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { CheckTimestamp } from "../WorkspaceOverview";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { observationDetail } from "../evidence/observationDetail";
import { ObservationIdentifiers } from "../evidence/observationIdentifiers";
import { SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { DispositionText } from "../ui/status/DispositionText";
import type { DispositionRevision, SnapshotState } from "./types";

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
    <section aria-labelledby="historical-snapshot-heading" className="auditor-snapshot-panel">
      <VStack gap={3}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <VStack gap={0.5}>
            <Text as="span" className="auditor-review-eyebrow">Retained receipt</Text>
            <Heading level={4} id="historical-snapshot-heading">Historical evidence snapshot</Heading>
          </VStack>
          {onClose && <Button label="Close snapshot" variant="ghost" size="sm" onClick={onClose} />}
        </HStack>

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
          <VStack gap={3}>
            <MetadataList label={{ position: "top" }} orientation="horizontal">
              <MetadataListItem label="Revision fingerprint">
                <Identifier value={snapshot.receipt.evidenceRevisionDigest} label="revision fingerprint" />
              </MetadataListItem>
              <MetadataListItem label="Recorded outcome">
                <CheckResultBadge result={snapshot.receipt.evidence.status} />
              </MetadataListItem>
              {snapshot.receipt.evidence.selfReported ? (
                <SelfReportedSubject subject={snapshot.receipt.evidence.repository} source={snapshot.receipt.evidence.selfReported} />
              ) : (
                <MetadataListItem label="Repository">
                  <Code size="inherit">{snapshot.receipt.evidence.repository}</Code>
                </MetadataListItem>
              )}
              <MetadataListItem label="Checked">
                <CheckTimestamp value={snapshot.receipt.evidence.checkedAt} />
              </MetadataListItem>
              {snapshot.receipt.captureDigest && (
                <MetadataListItem label="Capture fingerprint">
                  <Identifier value={snapshot.receipt.captureDigest} label="capture fingerprint" />
                </MetadataListItem>
              )}
            </MetadataList>

            <VStack gap={1}>
              <Text as="span" type="supporting" color="secondary" weight="semibold">Rule at review time</Text>
              <Text as="p">{snapshot.receipt.evidence.rule}</Text>
            </VStack>

            <VStack gap={1.5}>
              <Text as="span" type="supporting" color="secondary" weight="semibold">
                Observations in snapshot ({snapshot.receipt.evidence.observations.length})
              </Text>
              {snapshot.receipt.evidence.observations.length > 0 ? (
                <List density="compact" hasDividers edge="flush" listStyle="decimal">
                  {snapshot.receipt.evidence.observations.map((observation) => (
                    <ListItem
                      key={observation.id}
                      align="start"
                      label={<Text as="span" type="label" weight="semibold">{observation.label}</Text>}
                      description={
                        <VStack as="span" gap={1}>
                          <Text as="span" color="secondary" className="auditor-prose">
                            {observationDetail(observation.detail)}
                          </Text>
                          <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                            <CheckTimestamp value={observation.recordedAt} /> · Source <bdi>{observation.source}</bdi>
                          </Text>
                        </VStack>
                      }
                    />
                  ))}
                </List>
              ) : (
                <Text as="p" color="secondary">No observations were recorded in this snapshot.</Text>
              )}
            </VStack>
            <ObservationIdentifiers
              observations={snapshot.receipt.evidence.observations}
              title={<Text as="span" type="supporting" color="secondary" weight="semibold">Details</Text>}
            />
            {supplement}
          </VStack>
        )}
      </VStack>
    </section>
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
        <div className="auditor-history-collapsible">
          <Collapsible
            defaultIsOpen={false}
            trigger={
              <Text as="span" type="label" weight="semibold">
                Disposition history ({history.length}{" "}
                {history.length === 1 ? "revision" : "revisions"})
              </Text>
            }
          >
            <List density="compact" hasDividers edge="flush">
              {history.map((revision) => (
                <ListItem
                  key={revision.id}
                  align="start"
                  label={
                    <HStack as="span" gap={2} wrap="wrap" vAlign="center" className="auditor-history-meta">
                      <Text as="span" type="label" weight="semibold" hasTabularNumbers>
                        Revision {revision.revisionNumber}
                      </Text>
                      <DispositionText disposition={revision.disposition} />
                      <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                        <CheckTimestamp value={revision.recordedAt} />
                      </Text>
                    </HStack>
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
                    <VStack as="span" gap={1}>
                      <Text as="span" color="primary" className="auditor-prose">
                        {revision.rationale}
                      </Text>
                      <HStack as="span" gap={1.5} wrap="wrap" vAlign="center">
                        <Text as="span" type="supporting" color="secondary">Reviewer</Text>
                        {people(revision.reviewer)}
                      </HStack>
                    </VStack>
                  }
                />
              ))}
            </List>
          </Collapsible>
        </div>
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

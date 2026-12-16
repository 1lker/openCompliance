import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { Check } from "../api";
import { SelfReportedSubject, sourceNoun } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems } from "../evidence/observationIdentifiers";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { ContentStack, DividerRows, Facts, FoldedRows, InlineRow, MachineText, PageFailure, Region, TimelineEntry } from "../ui/layout";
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
        ? <MachineText as="span">{evidence.repository}</MachineText>
        : <Text>{evidence.source?.targetName ?? evidence.repository}</Text>}
    </MetadataListItem>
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
  const { t } = useTranslation("audit-review");
  const { evidence } = receipt;
  return (
    <ContentStack>
      <Facts placement="page">
        <MetadataListItem label={t("recordedOutcome")}>
          <CheckResultBadge result={evidence.status} />
        </MetadataListItem>
        <SnapshotSource evidence={evidence} />
        <MetadataListItem label={t("checked")}>
          <CheckTimestamp value={evidence.checkedAt} />
        </MetadataListItem>
      </Facts>

      <Region title={t("ruleAtReviewTime")} level={headingLevel}>
        <Text as="p">{evidence.rule}</Text>
      </Region>

      <Region title={t("observationsInSnapshot")} level={headingLevel} meta={formatCount(evidence.observations.length)}>
        {evidence.observations.length > 0 ? (
          <DividerRows kind="log" aria-label={t("observationsInSnapshot")}>
            {evidence.observations.map((observation, index) => (
              <TimelineEntry
                key={observation.id}
                title={t("numberedTitle", { number: formatCount(index + 1), title: observation.label })}
                meta={[
                  <bdi key="source">{observation.source}</bdi>,
                  <CheckTimestamp key="at" value={observation.recordedAt} />,
                ]}
              >
                <WrittenText as="p">{observationDetail(observation.detail)}</WrittenText>
              </TimelineEntry>
            ))}
          </DividerRows>
        ) : (
          <Text as="p" color="secondary">{t("noObservationsWereRecordedInThisSnapshot")}</Text>
        )}
      </Region>

      <FoldedRows label={t("details")}>
        <Facts placement="page">
          <MetadataListItem label={t("revisionFingerprint")}>
            <Identifier value={receipt.evidenceRevisionDigest} label={t("revisionFingerprintLabel")} />
          </MetadataListItem>
          {receipt.captureDigest && (
            <MetadataListItem label={t("captureFingerprint")}>
              <Identifier value={receipt.captureDigest} label={t("captureFingerprintLabel")} />
            </MetadataListItem>
          )}
          {observationIdentifierItems(evidence.observations)}
        </Facts>
      </FoldedRows>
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
  const { t } = useTranslation("audit-review");
  return (
    <>
      <Region
        title={t("historicalEvidenceSnapshot")}
        level={3}
        headingId="historical-snapshot-heading"
        aria-busy={snapshot.kind === "loading"}
        actions={onClose ? <Button label={t("closeSnapshot")} variant="secondary" onClick={onClose} /> : undefined}
      >
        {snapshot.kind === "loading" && (
          <RegionSkeleton label={t("loadingHistoricalEvidenceSnapshot")} rows={3} />
        )}

        {snapshot.kind === "error" && (
          <PageFailure
            kind="load"
            title={t("couldNotLoadHistoricalEvidenceSnapshot")}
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
  const { t } = useTranslation("audit-review");
  const people = useMemberPeople(viewer);
  return (
    <>
      {history.length > 0 && (
        <FoldedRows label={t("historyCount", { count: history.length, total: formatCount(history.length) })}>
          <DividerRows kind="log" aria-label={t("dispositionHistory")}>
            {history.map((revision) => (
              <TimelineEntry
                key={revision.id}
                title={t("revisionNumber", { revision: formatCount(revision.revisionNumber) })}
                status={<DispositionText disposition={revision.disposition} />}
                actions={
                  <Button
                    label={
                      inspectedDigest === revision.evidenceRevisionDigest
                        ? t("hideSnapshot")
                        : t("inspectSnapshot")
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
                meta={[
                  <InlineRow key="by" as="span">
                    <Text as="span" type="supporting" color="secondary">{t("reviewer")}</Text>
                    {people(revision.reviewer)}
                  </InlineRow>,
                  <CheckTimestamp key="at" value={revision.recordedAt} />,
                ]}
              >
                <WrittenText as="p">{revision.rationale}</WrittenText>
              </TimelineEntry>
            ))}
          </DividerRows>
        </FoldedRows>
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

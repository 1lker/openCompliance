import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Facts, PageFailure } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import {
  DATABASE_STATE_LABELS,
  formatDrillDuration,
  PRIVATE_EVIDENCE_LABELS,
  TRANSIENT_SIGN_IN_LABELS,
} from "./format";
import type { RestoreDrill } from "./transport";

/**
 * Non-modal side peek for a recorded restore drill showing who ran it, when, source backup digest,
 * `verify-recovery` result, time taken, notes, and the primary action to attach it as control evidence.
 */
export function RestoreDrillPeek({
  peekId,
  drill,
  loading,
  notFound,
  failed,
  onRetry,
  selfMemberId,
  canAttach,
  onAttach,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  peekId: string | null;
  drill: RestoreDrill | null;
  loading: boolean;
  notFound: boolean;
  failed: boolean;
  onRetry: () => void;
  selfMemberId: string;
  canAttach: boolean;
  onAttach: (drill: RestoreDrill) => void;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  const active = peekId !== null ? { peekId, drill, loading, notFound, failed } : null;
  return (
    <OverlayPresence value={active}>
      {(current) => (
        <RestoreDrillPeekBody
          peekId={current.peekId}
          drill={current.drill}
          loading={current.loading}
          notFound={current.notFound}
          failed={current.failed}
          onRetry={onRetry}
          selfMemberId={selfMemberId}
          canAttach={canAttach}
          onAttach={onAttach}
          onClose={onClose}
          onPrevious={onPrevious}
          onNext={onNext}
          hasNavigation={hasNavigation}
        />
      )}
    </OverlayPresence>
  );
}

function RestoreDrillPeekBody({
  peekId,
  drill,
  loading,
  notFound,
  failed,
  onRetry,
  selfMemberId,
  canAttach,
  onAttach,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  peekId: string;
  drill: RestoreDrill | null;
  loading: boolean;
  notFound: boolean;
  failed: boolean;
  onRetry: () => void;
  selfMemberId: string;
  canAttach: boolean;
  onAttach: (drill: RestoreDrill) => void;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  if (drill === null) {
    return (
      <PeekPanel
        isOpen
        title="Restore drill"
        onClose={onClose}
        focusKey={`drill-${peekId}`}
      >
        {loading ? (
          <RegionSkeleton label="Loading restore drill" rows={3} />
        ) : failed ? (
          <PageFailure
            kind="load"
            headingLevel={3}
            title="Could not load restore drill"
            onRetry={onRetry}
          />
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title={notFound ? "Restore drill unavailable" : "This restore drill is not on this page"}
            description="The drill may belong to another workspace or no longer exist."
          />
        )}
      </PeekPanel>
    );
  }

  const notes = drill.notes?.trim();

  return (
    <PeekPanel
      isOpen
      wholeTimes
      title="Restore drill"
      subtitle={(
        <>
          <DateText value={drill.performedAt} withTime />
          {" · "}
          {formatDrillDuration(drill.durationSeconds)}
        </>
      )}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={drill.id}
      footer={canAttach ? (
        <Button
          label="Attach as evidence"
          variant="primary"
          onClick={() => onAttach(drill)}
        />
      ) : undefined}
    >
      <PeekBlock title="Details">
        <Facts placement="peek">
          <MetadataListItem label="Verification">
            <LifecycleText
              kind="restore_drill"
              state={drill.verifyRecoveryPassed ? "passed" : "failed"}
            />
          </MetadataListItem>
          <MetadataListItem label="Performed">
            <Text hasTabularNumbers>
              <DateText value={drill.performedAt} withTime />
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Performed by">
            <Person
              person={drill.performedBy}
              secondary={drill.performedBy.id === selfMemberId ? "You" : undefined}
              inline
            />
          </MetadataListItem>
          <MetadataListItem label="Time taken">
            <Text hasTabularNumbers>{formatDrillDuration(drill.durationSeconds)}</Text>
          </MetadataListItem>
          <MetadataListItem label="Source backup digest">
            <Identifier value={drill.sourceBackupDigest} label="source backup digest" />
          </MetadataListItem>
          <MetadataListItem label="Recorded">
            <Text hasTabularNumbers>
              <DateText value={drill.recordedAt} withTime />
            </Text>
          </MetadataListItem>
        </Facts>
      </PeekBlock>
      <PeekBlock title="Verify-recovery checks">
        <Facts placement="peek">
          <MetadataListItem label="Database">
            <Text>{DATABASE_STATE_LABELS[drill.verifyRecoveryReport.database]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Transient sign-in">
            <Text>{TRANSIENT_SIGN_IN_LABELS[drill.verifyRecoveryReport.transientSignIn]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Private evidence">
            <Text>{PRIVATE_EVIDENCE_LABELS[drill.verifyRecoveryReport.privateEvidence]}</Text>
          </MetadataListItem>
        </Facts>
      </PeekBlock>
      {notes && (
        <PeekBlock title="Notes">
          <WrittenText>{notes}</WrittenText>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}

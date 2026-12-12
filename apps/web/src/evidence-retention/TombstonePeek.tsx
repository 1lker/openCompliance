import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Facts } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import {
  DELETION_TRIGGER_LABELS,
  EVIDENCE_CLASS_LABELS,
  SYSTEM_RETENTION_ACTOR,
  SYSTEM_RETENTION_ACTOR_LABEL,
  type RetentionTombstone,
} from "./types";

export const TOMBSTONE_PEEK_PREFIX = "tombstone:";

export function formatTombstonePeekParam(tombstoneId: string): string {
  return `${TOMBSTONE_PEEK_PREFIX}${tombstoneId}`;
}

export function parseTombstonePeekParam(value: string | null): string | null {
  if (!value || !value.startsWith(TOMBSTONE_PEEK_PREFIX)) return null;
  const id = value.slice(TOMBSTONE_PEEK_PREFIX.length).trim();
  return id.length > 0 ? id : null;
}

/**
 * Non-modal side peek for an immutable digest tombstone, showing copyable identifiers in its
 * Details block alongside full lifecycle timestamps and reason.
 */
export function TombstonePeek({
  peekId,
  tombstone,
  isSettled,
  selfMemberId,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  peekId: string | null;
  tombstone: RetentionTombstone | null;
  isSettled: boolean;
  selfMemberId: string;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  const active = peekId !== null && (tombstone !== null || isSettled)
    ? { peekId, tombstone }
    : null;
  return (
    <OverlayPresence value={active}>
      {(current) => (
        <TombstonePeekBody
          peekId={current.peekId}
          tombstone={current.tombstone}
          selfMemberId={selfMemberId}
          onClose={onClose}
          onPrevious={onPrevious}
          onNext={onNext}
          hasNavigation={hasNavigation}
        />
      )}
    </OverlayPresence>
  );
}

function TombstonePeekBody({
  peekId,
  tombstone,
  selfMemberId,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  peekId: string;
  tombstone: RetentionTombstone | null;
  selfMemberId: string;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  if (tombstone === null) {
    return (
      <PeekPanel
        isOpen
        title="Deletion receipt"
        onClose={onClose}
        focusKey={`missing-${peekId}`}
      >
        <EmptyState
          isCompact
          headingLevel={3}
          title="This deletion receipt is not on this page"
          description="The receipt may be on another page or outside the current evidence class filter."
        />
      </PeekPanel>
    );
  }

  return (
    <PeekPanel
      isOpen
      wholeTimes
      title={EVIDENCE_CLASS_LABELS[tombstone.evidenceClass]}
      subtitle={(
        <>
          {DELETION_TRIGGER_LABELS[tombstone.deletionTrigger]}
          {" · Deleted "}
          <DateText value={tombstone.deletedAt} withTime />
        </>
      )}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={tombstone.id}
    >
      <PeekBlock title="Details">
        <Facts placement="peek">
          <MetadataListItem label="Status">
            <LifecycleText kind="retention" state="tombstoned" />
          </MetadataListItem>
          <MetadataListItem label="Evidence class">
            <Text>{EVIDENCE_CLASS_LABELS[tombstone.evidenceClass]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Record ID">
            <Identifier value={tombstone.recordId} label="record ID" />
          </MetadataListItem>
          <MetadataListItem label="Original digest">
            <Identifier value={tombstone.originalDigest} label="original digest" />
          </MetadataListItem>
          <MetadataListItem label="Trigger">
            <Text>{DELETION_TRIGGER_LABELS[tombstone.deletionTrigger]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Deleted by">
            {tombstone.deletedBy.id === SYSTEM_RETENTION_ACTOR ? (
              <Text color="secondary">{SYSTEM_RETENTION_ACTOR_LABEL}</Text>
            ) : (
              <Person
                person={tombstone.deletedBy}
                markers={tombstone.deletedBy.id === selfMemberId ? "You" : undefined}
                inline
              />
            )}
          </MetadataListItem>
          <MetadataListItem label="Recorded">
            <Text hasTabularNumbers>
              <DateText value={tombstone.recordedAt} withTime />
            </Text>
          </MetadataListItem>
          {tombstone.retentionDueAt && (
            <MetadataListItem label="Retention due">
              <Text hasTabularNumbers>
                <DateText value={tombstone.retentionDueAt} withTime />
              </Text>
            </MetadataListItem>
          )}
          <MetadataListItem label="Deleted">
            <Text hasTabularNumbers>
              <DateText value={tombstone.deletedAt} withTime />
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Reason">
            <WrittenText>{tombstone.deletionReason}</WrittenText>
          </MetadataListItem>
          {tombstone.dsrRequestId && (
            <MetadataListItem label="Data subject request">
              <Link
                href={workspaceHref("data-subject-requests", { request: tombstone.dsrRequestId })}
                hasUnderline
              >
                View DSR #{tombstone.dsrRequestId}
              </Link>
            </MetadataListItem>
          )}
        </Facts>
      </PeekBlock>
    </PeekPanel>
  );
}

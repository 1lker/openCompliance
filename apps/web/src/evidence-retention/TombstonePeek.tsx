import { Trans, useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { EmptyState, Facts } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import {
  SYSTEM_RETENTION_ACTOR,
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
  const { t } = useTranslation("workspace-admin");
  if (tombstone === null) {
    return (
      <PeekPanel
        isOpen
        title={t("retention.deletionReceipt")}
        onClose={onClose}
        focusKey={`missing-${peekId}`}
      >
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("retention.deletions.missingHint")}
        >
          {t("retention.deletions.missing")}
        </EmptyState>
      </PeekPanel>
    );
  }

  return (
    <PeekPanel
      isOpen
      wholeTimes
      title={t(`retention.classes.${tombstone.evidenceClass}`)}
      subtitle={(
        <Trans ns="workspace-admin" i18nKey="retention.deletions.subtitle"
          values={{ trigger: t(`retention.trigger.${tombstone.deletionTrigger}`) }}
          components={{ date: <DateText value={tombstone.deletedAt} withTime /> }}
        />
      )}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={tombstone.id}
    >
      <PeekBlock title={t("retention.deletions.details")}>
        <Facts placement="peek">
          <MetadataListItem label={t("retention.recordId")}>
            <Identifier value={tombstone.recordId} label={t("retention.deletions.recordId")} />
          </MetadataListItem>
          <MetadataListItem label={t("retention.originalDigest")}>
            <Identifier value={tombstone.originalDigest} label={t("retention.deletions.digest")} />
          </MetadataListItem>
          <MetadataListItem label={t("retention.deletions.deletedBy")}>
            {tombstone.deletedBy.id === SYSTEM_RETENTION_ACTOR ? (
              <Text color="secondary">{t("retention.scheduler")}</Text>
            ) : (
              <Person
                person={tombstone.deletedBy}
                markers={tombstone.deletedBy.id === selfMemberId ? t("retention.you") : undefined}
                inline
              />
            )}
          </MetadataListItem>
          <MetadataListItem label={t("retention.recorded")}>
            <Text hasTabularNumbers>
              <DateText value={tombstone.recordedAt} withTime />
            </Text>
          </MetadataListItem>
          {tombstone.retentionDueAt && (
            <MetadataListItem label={t("retention.retentionDue")}>
              <Text hasTabularNumbers>
                <DateText value={tombstone.retentionDueAt} withTime />
              </Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("retention.reason")}>
            <WrittenText>{tombstone.deletionReason}</WrittenText>
          </MetadataListItem>
          {tombstone.dsrRequestId && (
            <MetadataListItem label={t("retention.deletions.dsr")}>
              <Link
                href={workspaceHref("data-subject-requests", { request: tombstone.dsrRequestId })}
              >
                {t("retention.dsr", { id: tombstone.dsrRequestId })}
              </Link>
            </MetadataListItem>
          )}
        </Facts>
      </PeekBlock>
    </PeekPanel>
  );
}

import { useTranslation } from "react-i18next";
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
  DATABASE_STATE_KEYS,
  ENCRYPTION_SECRET_KEYS,
  formatDrillDuration,
  PRIVATE_EVIDENCE_KEYS,
  TRANSIENT_SIGN_IN_KEYS,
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
  const { t } = useTranslation("workspace-admin");
  if (drill === null) {
    return (
      <PeekPanel
        isOpen
        title={t("recovery.drill")}
        onClose={onClose}
        focusKey={`drill-${peekId}`}
      >
        {loading ? (
          <RegionSkeleton label={t("recovery.loading")} rows={3} />
        ) : failed ? (
          <PageFailure
            kind="load"
            headingLevel={3}
            title={t("recovery.loadFailed")}
            onRetry={onRetry}
          />
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title={notFound ? t("recovery.unavailable") : t("recovery.notOnPage")}
            description={t("recovery.notFound")}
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
      title={t("recovery.drill")}
      subtitle={<DateText value={drill.performedAt} withTime />}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={drill.id}
      footer={canAttach ? (
        <Button
          label={t("recovery.attach")}
          variant="primary"
          onClick={() => onAttach(drill)}
        />
      ) : undefined}
    >
      <PeekBlock title={t("recovery.details")}>
        <Facts placement="peek">
          <MetadataListItem label={t("recovery.verification")}>
            <LifecycleText
              kind="restore_drill"
              state={drill.verifyRecoveryPassed ? "passed" : "failed"}
            />
          </MetadataListItem>
          <MetadataListItem label={t("recovery.performedBy")}>
            <Person
              person={drill.performedBy}
              markers={drill.performedBy.id === selfMemberId ? t("recovery.you") : undefined}
              inline
            />
          </MetadataListItem>
          <MetadataListItem label={t("recovery.duration")}>
            <Text hasTabularNumbers>{formatDrillDuration(drill.durationSeconds)}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("recovery.digest")}>
            <Identifier value={drill.sourceBackupDigest} label={t("recovery.digestLabel")} />
          </MetadataListItem>
          <MetadataListItem label={t("recovery.recorded")}>
            <Text hasTabularNumbers>
              <DateText value={drill.recordedAt} withTime />
            </Text>
          </MetadataListItem>
        </Facts>
      </PeekBlock>
      <PeekBlock title={t("recovery.checks")}>
        <Facts placement="peek">
          <MetadataListItem label={t("recovery.database")}>
            <Text>{t(DATABASE_STATE_KEYS[drill.verifyRecoveryReport.database])}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("recovery.signIn")}>
            <Text>{t(TRANSIENT_SIGN_IN_KEYS[drill.verifyRecoveryReport.transientSignIn])}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("recovery.evidence")}>
            <Text>{t(PRIVATE_EVIDENCE_KEYS[drill.verifyRecoveryReport.privateEvidence])}</Text>
          </MetadataListItem>
          {drill.verifyRecoveryReport.encryptionSecret && (
            <MetadataListItem label={t("recovery.encryption")}>
              <Text>{t(ENCRYPTION_SECRET_KEYS[drill.verifyRecoveryReport.encryptionSecret])}</Text>
            </MetadataListItem>
          )}
        </Facts>
      </PeekBlock>
      {notes && (
        <PeekBlock title={t("recovery.notes")}>
          <WrittenText>{notes}</WrittenText>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}

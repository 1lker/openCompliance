import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Facts, MachineText } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { ActivityIdsCopyable, ActivityRecordDetails, type InlinePersonRenderer } from "./ActivityRecordCell";
import {
  actionLabel,
  eventActor,
  formatThrottleWindow,
  isSystemActor,
  settingStateText,
} from "./eventLabels";
import {
  activityRecordTypePlural,
  activityRecordTypeSingular,
  type ActivityRecordType,
} from "./filters";
import { primaryRecordFilterTarget, primaryRecordOpenLink } from "./recordLinks";
import type { ActivityEvent } from "./transport";

export function ActivityEventPeek({
  peekId,
  event,
  isSettled,
  onClose,
  onPrevious,
  onNext,
  renderPerson,
  onFilterActor,
  onFilterRecord,
}: {
  peekId: string | null;
  event: ActivityEvent | null;
  isSettled: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  renderPerson: InlinePersonRenderer;
  onFilterActor: (actorId: string) => void;
  onFilterRecord: (recordType: ActivityRecordType, recordId: string | null) => void;
}) {
  const active = peekId !== null && (event !== null || isSettled)
    ? { peekId, event }
    : null;
  return (
    <OverlayPresence value={active}>
      {(current) => (
        <ActivityEventPeekBody
          peekId={current.peekId}
          event={current.event}
          onClose={onClose}
          onPrevious={onPrevious}
          onNext={onNext}
          renderPerson={renderPerson}
          onFilterActor={onFilterActor}
          onFilterRecord={onFilterRecord}
        />
      )}
    </OverlayPresence>
  );
}

function ActivityEventPeekBody({
  peekId,
  event,
  onClose,
  onPrevious,
  onNext,
  renderPerson,
  onFilterActor,
  onFilterRecord,
}: {
  peekId: string;
  event: ActivityEvent | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  renderPerson: InlinePersonRenderer;
  onFilterActor: (actorId: string) => void;
  onFilterRecord: (recordType: ActivityRecordType, recordId: string | null) => void;
}) {
  if (event === null) {
    return (
      <PeekPanel
        isOpen
        size="default"
        title="Activity event"
        onClose={onClose}
        focusKey={`missing-${peekId}`}
      >
        <EmptyState
          isCompact
          title="This event is not on this page"
          description="The event may be on another page or outside the current filters."
          headingLevel={3}
        />
      </PeekPanel>
    );
  }

  const actor = eventActor(event);
  const actorId = typeof actor === "string" ? actor : actor.id;
  const recordTarget = primaryRecordFilterTarget(event);
  const primaryLink = primaryRecordOpenLink(event);
  const filterItems = [
    { label: "Filter by this actor", onClick: () => onFilterActor(actorId) },
    ...(recordTarget ? [{
      label: recordTarget.recordId !== null
        ? `Filter by this ${activityRecordTypeSingular(recordTarget.recordType)}`
        : `Filter by ${activityRecordTypePlural(recordTarget.recordType)}`,
      onClick: () => onFilterRecord(recordTarget.recordType, recordTarget.recordId),
    }] : []),
    ...(event.auditEngagementId !== null && recordTarget?.recordType !== "engagement" ? [{
      label: "Filter by this audit engagement",
      onClick: () => onFilterRecord("engagement", event.auditEngagementId),
    }] : []),
  ];

  return (
    <PeekPanel
      isOpen
      // An event is a few facts, not a record: the standard width leaves the log beside it readable.
      size="default"
      title={actionLabel(event)}
      subtitle={(
        <Tooltip content={event.recordedAt}>
          <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
            <DateText value={event.recordedAt} withTime />
          </Text>
        </Tooltip>
      )}
      headerEndContent={(
        <MoreMenu
          label="Filter the log"
          alignment="end"
          items={filterItems}
        />
      )}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      focusKey={event.id}
      footer={primaryLink ? (
        <Button label={primaryLink.label} variant="secondary" href={primaryLink.href} />
      ) : undefined}
    >
      <PeekBlock title="Event">
        <Facts placement="peek">
          <MetadataListItem label="Actor">
            {isSystemActor(actor) ? <Text>System</Text> : renderPerson(actor)}
          </MetadataListItem>
        </Facts>
      </PeekBlock>

      <PeekBlock title="Record and details">
        <ActivityIdsCopyable.Provider value>
          <ActivityRecordDetails
            event={event}
            renderPerson={renderPerson}
            empty={<Text color="secondary">Workspace</Text>}
            showExpandableDetails={false}
            omitLinkHref={primaryLink?.href ?? null}
          />
        </ActivityIdsCopyable.Provider>
      </PeekBlock>

      {event.signInThrottle !== null && (
        <PeekBlock title="Sign-in throttling">
          <Facts placement="peek">
            <MetadataListItem label="Scope">
              <Text>{event.signInThrottle.scope === "member" ? "Member" : "Source"}</Text>
            </MetadataListItem>
            <MetadataListItem label="Failed attempts">
              <Text hasTabularNumbers>{event.signInThrottle.attempts}</Text>
            </MetadataListItem>
            <MetadataListItem label="Window">
              <Text>{formatThrottleWindow(event.signInThrottle.windowSeconds)}</Text>
            </MetadataListItem>
            {event.signInThrottle.source && (
              <MetadataListItem label="Source">
                <MachineText>{event.signInThrottle.source}</MachineText>
              </MetadataListItem>
            )}
          </Facts>
        </PeekBlock>
      )}

      {event.testSettingBefore !== null && event.testSettingAfter !== null && (
        <PeekBlock title="Changed setting">
          <Facts placement="peek">
            {event.testTitle && (
              <MetadataListItem label="Test">
                <Text>{event.testTitle}</Text>
              </MetadataListItem>
            )}
            {event.testSettingLabel && (
              <MetadataListItem label="Setting">
                <Text>{event.testSettingLabel}</Text>
              </MetadataListItem>
            )}
            <MetadataListItem label="Before">
              <Text>{settingStateText(event.testSettingBefore)}</Text>
            </MetadataListItem>
            <MetadataListItem label="After">
              <Text>{settingStateText(event.testSettingAfter)}</Text>
            </MetadataListItem>
          </Facts>
        </PeekBlock>
      )}

      {event.restoreDrill !== null && (
        <PeekBlock title="Restore drill">
          <Facts placement="peek">
            <MetadataListItem label="Performed">
              <DateText value={event.restoreDrill.performedAt} withTime />
            </MetadataListItem>
            <MetadataListItem label="Verification">
              <Text>{event.restoreDrill.verifyRecoveryPassed ? "Passed" : "Failed"}</Text>
            </MetadataListItem>
            <MetadataListItem label="Duration">
              <Text hasTabularNumbers>
                {event.restoreDrill.durationSeconds} {event.restoreDrill.durationSeconds === 1 ? "second" : "seconds"}
              </Text>
            </MetadataListItem>
            <MetadataListItem label="Backup digest">
              <Identifier value={event.restoreDrill.sourceBackupDigest} label="backup digest" />
            </MetadataListItem>
            {event.restoreDrill.notes && (
              <MetadataListItem label="Notes">
                <Text>{event.restoreDrill.notes}</Text>
              </MetadataListItem>
            )}
          </Facts>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}

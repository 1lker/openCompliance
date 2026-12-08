import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, Facts, MachineText, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ActivityRecordDetails, type InlinePersonRenderer } from "./ActivityRecordCell";
import {
  actionLabel,
  eventActor,
  formatThrottleWindow,
  isSystemActor,
  settingStateText,
} from "./eventLabels";
import type { ActivityRecordType } from "./filters";
import { primaryRecordFilterTarget } from "./recordLinks";
import type { ActivityEvent } from "./transport";

export function ActivityEventPeek({
  event,
  onClose,
  onPrevious,
  onNext,
  renderPerson,
  onFilterActor,
  onFilterRecord,
}: {
  event: ActivityEvent | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  renderPerson: InlinePersonRenderer;
  onFilterActor: (actorId: string) => void;
  onFilterRecord: (recordType: ActivityRecordType, recordId: string | null) => void;
}) {
  if (!event) return null;

  const actor = eventActor(event);
  const actorId = typeof actor === "string" ? actor : actor.id;
  const recordTarget = primaryRecordFilterTarget(event);
  const primaryLink = recordTarget
    ? (recordTarget.recordType === "control" && event.controlTitle !== null && event.controlId !== null
      ? { href: `/controls/${encodeURIComponent(event.controlId)}`, label: "Open control" }
      : null)
    : null;

  return (
    <PeekPanel
      isOpen
      title={actionLabel(event)}
      subtitle={<CheckTimestamp value={event.recordedAt} />}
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
          <MetadataListItem label="Recorded">
            <TightStack>
              <DateText value={event.recordedAt} withTime />
              <MachineText type="supporting" color="secondary">{event.recordedAt}</MachineText>
            </TightStack>
          </MetadataListItem>
          <MetadataListItem label="Actor">
            {isSystemActor(actor) ? <Text>System</Text> : renderPerson(actor)}
          </MetadataListItem>
          <MetadataListItem label="Event ID">
            <Identifier value={event.id} label="event ID" />
          </MetadataListItem>
          <MetadataListItem label="Event type">
            <Code size="inherit">{event.kind}</Code>
          </MetadataListItem>
        </Facts>
      </PeekBlock>

      <PeekBlock title="Record and details">
        <ActivityRecordDetails
          event={event}
          renderPerson={renderPerson}
          empty={<Text color="secondary">Workspace</Text>}
        />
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
                <Code size="inherit">{event.signInThrottle.source}</Code>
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
              <Text hasTabularNumbers>{event.restoreDrill.durationSeconds} seconds</Text>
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

      <PeekBlock title="Filter log">
        <Actions>
          <Button
            label="Filter by this actor"
            variant="secondary"
            onClick={() => onFilterActor(actorId)}
          />
          {recordTarget && (
            <Button
              label={`Filter by this ${recordTarget.recordType.replace(/_/g, " ")}`}
              variant="secondary"
              onClick={() => onFilterRecord(recordTarget.recordType, recordTarget.recordId)}
            />
          )}
        </Actions>
        {event.kind.startsWith("trust_center_") && (
          <Link href="/trust-center" hasUnderline>Open Trust Center</Link>
        )}
      </PeekBlock>
    </PeekPanel>
  );
}

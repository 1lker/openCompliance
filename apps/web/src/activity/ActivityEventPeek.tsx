import { formatCount } from "../ui/format";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Facts, MachineText, PageFailure } from "../ui/layout";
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
import { PeekNotFound } from "../ui/states";

type PeekReadFailure = { isRetrying: boolean; onRetry: () => void };

export function ActivityEventPeek({
  peekId,
  event,
  isSettled,
  failure = null,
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
  /** Why the event could not be read, when it is not on the page of the list. */
  failure?: PeekReadFailure | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  renderPerson: InlinePersonRenderer;
  onFilterActor: (actorId: string) => void;
  onFilterRecord: (recordType: ActivityRecordType, recordId: string | null) => void;
}) {
  const active = peekId !== null && (event !== null || isSettled)
    ? { peekId, event, failure }
    : null;
  return (
    <OverlayPresence value={active}>
      {(current) => (
        <ActivityEventPeekBody
          peekId={current.peekId}
          event={current.event}
          failure={current.failure}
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
  failure,
  onClose,
  onPrevious,
  onNext,
  renderPerson,
  onFilterActor,
  onFilterRecord,
}: {
  peekId: string;
  event: ActivityEvent | null;
  failure: PeekReadFailure | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  renderPerson: InlinePersonRenderer;
  onFilterActor: (actorId: string) => void;
  onFilterRecord: (recordType: ActivityRecordType, recordId: string | null) => void;
}) {
  const { t } = useTranslation("activity-tokens");
  if (event === null) {
    return (
      <PeekPanel
        isOpen
        size="default"
        title={t("activityEvent")}
        onClose={onClose}
        focusKey={`missing-${peekId}`}
      >
        {failure === null
          ? <PeekNotFound title={t("missingEvent")} description={t("missingEventHint")} />
          : <PageFailure kind="load" title={t("eventLoadFailure")} isRetrying={failure.isRetrying} onRetry={failure.onRetry} />}
      </PeekPanel>
    );
  }

  const actor = eventActor(event);
  const actorId = typeof actor === "string" ? actor : actor.id;
  const recordTarget = primaryRecordFilterTarget(event);
  const primaryLink = primaryRecordOpenLink(event);
  const filterItems = [
    { label: t("filterByThisActor"), onClick: () => onFilterActor(actorId) },
    ...(recordTarget ? [{
      label: recordTarget.recordId !== null
        ? t("filterRecord", { record: activityRecordTypeSingular(recordTarget.recordType) })
        : t("filterRecords", { records: activityRecordTypePlural(recordTarget.recordType) }),
      onClick: () => onFilterRecord(recordTarget.recordType, recordTarget.recordId),
    }] : []),
    ...(event.auditEngagementId !== null && recordTarget?.recordType !== "engagement" ? [{
      label: t("filterEngagement"),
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
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          <DateText value={event.recordedAt} withTime showsRecordedValue />
          </Text>
      )}
      headerEndContent={(
        <MoreMenu
          label={t("filterTheLog")}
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
      <PeekBlock title={t("event")}>
        <Facts placement="peek">
          <MetadataListItem label={t("actor")}>
            {isSystemActor(actor) ? <Text>{t("system")}</Text> : renderPerson(actor)}
          </MetadataListItem>
        </Facts>
      </PeekBlock>

      <PeekBlock title={t("recordAndDetails")}>
        <ActivityIdsCopyable.Provider value>
          <ActivityRecordDetails
            event={event}
            renderPerson={renderPerson}
            empty={<Text color="secondary">{t("workspace")}</Text>}
            showExpandableDetails={false}
            omitLinkHref={primaryLink?.href ?? null}
          />
        </ActivityIdsCopyable.Provider>
      </PeekBlock>

      {event.signInThrottle !== null && (
        <PeekBlock title={t("signInThrottling")}>
          <Facts placement="peek">
            <MetadataListItem label={t("scope")}>
              <Text>{event.signInThrottle.scope === "member" ? t("member") : t("source")}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("failedAttempts")}>
              <Text hasTabularNumbers>{formatCount(event.signInThrottle.attempts)}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("window")}>
              <Text>{formatThrottleWindow(event.signInThrottle.windowSeconds)}</Text>
            </MetadataListItem>
            {event.signInThrottle.source && (
              <MetadataListItem label={t("source")}>
                <MachineText>{event.signInThrottle.source}</MachineText>
              </MetadataListItem>
            )}
          </Facts>
        </PeekBlock>
      )}

      {event.testSettingBefore !== null && event.testSettingAfter !== null && (
        <PeekBlock title={t("changedSetting")}>
          <Facts placement="peek">
            {event.testTitle && (
              <MetadataListItem label={t("test")}>
                <Text>{testTitle(event.testTitle)}</Text>
              </MetadataListItem>
            )}
            {event.testSettingLabel && (
              <MetadataListItem label={t("setting")}>
                <Text>{event.testSettingLabel}</Text>
              </MetadataListItem>
            )}
            <MetadataListItem label={t("before")}>
              <Text>{settingStateText(event.testSettingBefore)}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("after")}>
              <Text>{settingStateText(event.testSettingAfter)}</Text>
            </MetadataListItem>
          </Facts>
        </PeekBlock>
      )}

      {event.restoreDrill !== null && (
        <PeekBlock title={t("restoreDrill")}>
          <Facts placement="peek">
            <MetadataListItem label={t("performed")}>
              <DateText value={event.restoreDrill.performedAt} withTime />
            </MetadataListItem>
            <MetadataListItem label={t("verification")}>
              <Text>{event.restoreDrill.verifyRecoveryPassed ? t("passed") : t("failed")}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("duration")}>
              <Text hasTabularNumbers>
                {t("seconds", { count: event.restoreDrill.durationSeconds, total: formatCount(event.restoreDrill.durationSeconds) })}
              </Text>
            </MetadataListItem>
            <MetadataListItem label={t("backupDigest")}>
              <Identifier value={event.restoreDrill.sourceBackupDigest} label={t("backupDigestLower")} />
            </MetadataListItem>
            {event.restoreDrill.notes && (
              <MetadataListItem label={t("notes")}>
                <Text>{event.restoreDrill.notes}</Text>
              </MetadataListItem>
            )}
          </Facts>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}

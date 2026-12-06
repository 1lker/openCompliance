import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { formatDate } from "../ui/format";
import { Panel } from "../ui/Panel";
import { personName } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { isDsrClosed } from "./format";
import type { DataSubjectRequestDetail, DsrClockPause } from "./types";

const ISO_DATE_IN_TEXT = /\b(\d{4}-\d{2}-\d{2})\b/g;

function formatDatesInSentence(text: string): string {
  return text.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso));
}

function pauseSummaryText(request: DataSubjectRequestDetail): string {
  if (request.clockPaused) {
    return request.totalPausedDays > 0
      ? `Paused now · ${request.totalPausedDays} prior ${request.totalPausedDays === 1 ? "day" : "days"}`
      : "Paused now";
  }
  if (request.totalPausedDays === 0) return "None";
  return request.totalPausedDays === 1 ? "1 day paused" : `${request.totalPausedDays} days paused`;
}

function PauseEntry({ pause }: { pause: DsrClockPause }) {
  const isActive = pause.resumedOn === null;
  const duration = isActive
    ? "Active pause"
    : pause.pausedDays === 1
      ? "1 day"
      : `${pause.pausedDays} days`;

  return (
    <ListItem
      label={(
        <StatusMark
          form={isActive ? "progress" : "done"}
          label="Identity-verification wait"
          detail={duration}
        />
      )}
      description={(
        <VStack gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>
              Paused <DateText value={pause.pausedOn} />
            </Fact>
            <Fact>
              {pause.resumedOn ? <>Resumed <DateText value={pause.resumedOn} /></> : "Not resumed yet"}
            </Fact>
            {pause.pausedBy && <Fact>{personName(pause.pausedBy)}</Fact>}
          </Text>
          {pause.note && <WrittenText type="body">{pause.note}</WrittenText>}
        </VStack>
      )}
    />
  );
}

export type DsrDetailDeadlineSectionProps = {
  request: DataSubjectRequestDetail;
  canManage: boolean;
  narrow: boolean;
  onPauseClock: () => void;
  onResumeClock: () => void;
  onExtendDeadline: () => void;
};

/**
 * Deadline & statutory clock section on the DSR record page.
 * Shows receipt date, initial and effective due dates, calendar rule summary,
 * Art. 12(3) extension record, identity-verification pause log, and permanent late mark.
 */
export function DsrDetailDeadlineSection({
  request,
  canManage,
  narrow,
  onPauseClock,
  onResumeClock,
  onExtendDeadline,
}: DsrDetailDeadlineSectionProps) {
  const closed = isDsrClosed(request);
  const dueDateForDisplay = closed && request.effectiveDueOnAtClose
    ? request.effectiveDueOnAtClose
    : request.effectiveDueOn;

  const meta = request.answeredLate
    ? "Answered after deadline"
    : request.clockPaused
      ? "Clock paused for verification"
      : request.extensionApplied
        ? `Extended +${request.extensionMonths} ${request.extensionMonths === 1 ? "month" : "months"}`
        : "One-month statutory clock";

  const actions = canManage && !closed ? (
    <>
      {request.clockPaused ? (
        <Button label="Resume clock" variant="secondary" onClick={onResumeClock} />
      ) : (
        <Button label="Pause for ID wait" variant="secondary" onClick={onPauseClock} />
      )}
      {!request.extensionApplied && (
        <Button label="Extend deadline" variant="secondary" onClick={onExtendDeadline} />
      )}
    </>
  ) : undefined;

  return (
    <ActionRegion title="Deadline and statutory clock" meta={meta} actions={actions}>
      <Panel>
        <VStack gap={4}>
          {request.answeredLate && (
            <StatusMark
              form="attention"
              label="Permanently marked late"
              detail={request.respondedOn
                ? <>Responded <DateText value={request.respondedOn} /> after due date <DateText value={dueDateForDisplay} /></>
                : "Response recorded after the statutory deadline"}
            />
          )}

          <MetadataList
            orientation={narrow ? "vertical" : "horizontal"}
            columns={narrow ? undefined : "multi"}
            label={narrow ? { position: "top" } : undefined}
          >
            <MetadataListItem label="Received on">
              <DateText value={request.receivedOn} />
            </MetadataListItem>
            <MetadataListItem label="Initial due date">
              <DateText value={request.initialDueOn} />
            </MetadataListItem>
            <MetadataListItem label="Effective due date">
              <DateText value={dueDateForDisplay} />
            </MetadataListItem>
            <MetadataListItem label="Extension">
              {request.extensionApplied
                ? `+${request.extensionMonths} ${request.extensionMonths === 1 ? "month" : "months"}`
                : "Not extended"}
            </MetadataListItem>
            <MetadataListItem label="Verification pauses">
              {pauseSummaryText(request)}
            </MetadataListItem>
          </MetadataList>

          {request.deadlineRuleSummary && (
            <Text type="supporting" color="secondary">
              {formatDatesInSentence(request.deadlineRuleSummary)}
            </Text>
          )}

          {request.extensionApplied && (
            <>
              <Divider />
              <VStack gap={2}>
                <Heading level={3}>Extension record</Heading>
                <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
                  <MetadataListItem label="Additional period">
                    {request.extensionMonths === 1 ? "1 calendar month" : `${request.extensionMonths} calendar months`}
                  </MetadataListItem>
                  {request.extensionNotifiedOn && (
                    <MetadataListItem label="Requester notified on">
                      <DateText value={request.extensionNotifiedOn} />
                    </MetadataListItem>
                  )}
                  {request.extendedDueOn && (
                    <MetadataListItem label="Extended due date">
                      <DateText value={request.extendedDueOn} />
                    </MetadataListItem>
                  )}
                  {request.extensionReason && (
                    <MetadataListItem label="Reason">
                      <WrittenText type="body">{request.extensionReason}</WrittenText>
                    </MetadataListItem>
                  )}
                </MetadataList>
              </VStack>
            </>
          )}

          {request.pauses.length > 0 && (
            <>
              <Divider />
              <VStack gap={2}>
                <Heading level={3}>Identity-verification pause log</Heading>
                <List aria-label="Identity-verification pauses" hasDividers>
                  {request.pauses.map((pause) => (
                    <PauseEntry key={pause.id} pause={pause} />
                  ))}
                </List>
              </VStack>
            </>
          )}
        </VStack>
      </Panel>
    </ActionRegion>
  );
}

import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { personName } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { isDsrClosed } from "./format";
import type { DataSubjectRequestDetail, DsrClockPause } from "./types";

function pauseSummaryText(request: DataSubjectRequestDetail): string {
  const totalPauses = request.pauses.length;
  if (request.clockPaused) {
    const completedPauses = request.pauses.filter((pause) => pause.resumedOn !== null).length;
    if (request.totalPausedDays > 0) {
      return `Paused now · ${request.totalPausedDays} prior ${request.totalPausedDays === 1 ? "day" : "days"}`;
    }
    if (completedPauses > 0) {
      return `Paused now · ${completedPauses} prior ${completedPauses === 1 ? "pause" : "pauses"} (0 days)`;
    }
    return "Paused now";
  }
  if (totalPauses === 0) return "None";
  if (request.totalPausedDays === 0) {
    return totalPauses === 1 ? "1 pause (0 days)" : `${totalPauses} pauses (0 days)`;
  }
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
        <ItemLines>
          <InlineFacts>
            <InlineFact>
              Paused <DateText value={pause.pausedOn} />
            </InlineFact>
            <InlineFact>
              {pause.resumedOn ? <>Resumed <DateText value={pause.resumedOn} /></> : "Not resumed yet"}
            </InlineFact>
            {pause.pausedBy && <InlineFact>{personName(pause.pausedBy)}</InlineFact>}
          </InlineFacts>
          {pause.note && <WrittenText>{pause.note}</WrittenText>}
        </ItemLines>
      )}
    />
  );
}

export type DsrDetailDeadlineSectionProps = {
  request: DataSubjectRequestDetail;
  canManage: boolean;
  onPauseClock: () => void;
  onResumeClock: () => void;
  onExtendDeadline: () => void;
};

/**
 * Deadline & statutory clock section on the DSR record page (unframed, aligned on the content line).
 * Shows receipt date, initial due date, calendar rule summary, Art. 12(3) extension record,
 * identity-verification pause log, and permanent late mark.
 */
export function DsrDetailDeadlineSection({
  request,
  canManage,
  onPauseClock,
  onResumeClock,
  onExtendDeadline,
}: DsrDetailDeadlineSectionProps) {
  const closed = isDsrClosed(request);
  const dueDateForDisplay = closed && request.effectiveDueOnAtClose
    ? request.effectiveDueOnAtClose
    : request.effectiveDueOn;
  const canPause =
    !request.clockPaused
    && request.identityVerificationStatus !== "verified"
    && request.identityVerificationStatus !== "not_needed";

  const meta = request.answeredLate
    ? "Answered after deadline"
    : request.clockPaused
      ? "Clock paused for verification"
      : request.extensionApplied
        ? `Extended +${request.extensionMonths} ${request.extensionMonths === 1 ? "month" : "months"}`
        : "One-month statutory clock";

  const actions = canManage && !closed && (request.clockPaused || canPause || !request.extensionApplied) ? (
    <>
      {request.clockPaused ? (
        <Button label="Resume clock" variant="secondary" onClick={onResumeClock} />
      ) : canPause ? (
        <Button label="Pause for ID wait" variant="secondary" onClick={onPauseClock} />
      ) : null}
      {!request.extensionApplied && (
        <Button label="Extend deadline" variant="secondary" onClick={onExtendDeadline} />
      )}
    </>
  ) : undefined;

  return (
    <Region title="Deadline and statutory clock" meta={meta} actions={actions}>
      <ContentStack>
        {request.answeredLate && (
          <StatusMark
            form="attention"
            label="Permanently marked late"
            detail={request.respondedOn
              ? <>Responded <DateText value={request.respondedOn} /> after due date <DateText value={dueDateForDisplay} /></>
              : "Response recorded after the statutory deadline"}
          />
        )}

        <Facts placement="page">
          <MetadataListItem label="Received on">
            <DateText value={request.receivedOn} />
          </MetadataListItem>
          <MetadataListItem label="Initial due date">
            <DateText value={request.initialDueOn} />
          </MetadataListItem>
          <MetadataListItem label="Extension">
            {request.extensionApplied
              ? `+${request.extensionMonths} ${request.extensionMonths === 1 ? "month" : "months"}`
              : "Not extended"}
          </MetadataListItem>
          <MetadataListItem label="Verification pauses">
            {pauseSummaryText(request)}
          </MetadataListItem>
          {closed && request.effectiveDueOnAtClose && (
            <MetadataListItem label="Deadline at close">
              <DateText value={request.effectiveDueOnAtClose} />
            </MetadataListItem>
          )}
        </Facts>

        <ItemLines>
          <Text color="secondary">
            Due 1 calendar month after receipt; extendable once by up to 2 months if the requester is notified in the first month, excluding identity-check waits.
          </Text>
          <Text type="supporting" color="secondary">
            GDPR Art. 12(3)
          </Text>
        </ItemLines>

        {request.extensionApplied && (
          <TightStack>
            <Heading level={3}>Extension record</Heading>
            <Facts placement="page">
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
                  <WrittenText>{request.extensionReason}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          </TightStack>
        )}

        {request.pauses.length > 0 && (
          <TightStack>
            <Heading level={3}>Identity-verification pause log</Heading>
            <Rows kind="log" aria-label="Identity-verification pauses">
              {request.pauses.map((pause) => (
                <PauseEntry key={pause.id} pause={pause} />
              ))}
            </Rows>
          </TightStack>
        )}
      </ContentStack>
    </Region>
  );
}

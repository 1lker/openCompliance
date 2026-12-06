import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceReasons } from "../risk-register/acceptance";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import type { PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { dueDateChanged } from "./controlEventLabels";
import {
  eventPerson,
  exceptionDecisionRule,
  idTargets,
  namedTargets,
  numberedTargets,
  riskDecisionRule,
  settingStateText,
  withNumber,
} from "./eventLabels";
import { reviewerEventKinds, type ActivityEvent } from "./transport";

export type InlinePersonRenderer = (member: PersonRecord | string, relationship?: string) => ReactNode;

function ActivityId({ label, value }: { label: string; value: string }) {
  return (
    <HStack gap={1} vAlign="center">
      <Text type="supporting" color="secondary">{label}</Text>
      <Identifier value={value} label={label.toLowerCase()} />
    </HStack>
  );
}

/** A line of recorded text, wrapping cleanly inside narrow cells without overflowing. */
function ActivityText({ label, value, supporting = false }: { label: string; value: string; supporting?: boolean }) {
  return (
    <WrittenText type={supporting ? "supporting" : "body"} color={supporting ? "secondary" : undefined}>
      {label}: <bdi>{value}</bdi>
    </WrittenText>
  );
}

/** A test setting change on one line: the test, the setting, and its value before and after. */
function SettingChange({ event }: { event: ActivityEvent }) {
  if (event.testSettingBefore === null || event.testSettingAfter === null) return null;
  const parts = [
    event.testTitle,
    event.testSettingLabel,
    `${settingStateText(event.testSettingBefore)} → ${settingStateText(event.testSettingAfter)}`,
  ].filter((part): part is string => part !== null);
  return (
    <Text type="body" className="oc-facts-line">
      {parts.map((part, index) => <Fact key={index}><bdi>{part}</bdi></Fact>)}
    </Text>
  );
}

function DueDateChangeDetails({ event, empty }: { event: ActivityEvent; empty: ReactNode }) {
  const hasDates = event.previousDueOn !== null && event.dueOn !== null;
  const hasControl = event.controlTitle !== null;
  if (event.evidenceRequestPrompt === null && !hasDates && !hasControl && event.dueChangeReason === null) {
    return <>{empty}</>;
  }
  return (
    <VStack gap={0.5}>
      {event.evidenceRequestPrompt !== null && (
        <WrittenText type="body"><bdi>{event.evidenceRequestPrompt}</bdi></WrittenText>
      )}
      {(hasDates || hasControl) && (
        <Text type="supporting" color="secondary" className="oc-facts-line">
          {hasDates && (
            <Fact>
              Due <DateText value={event.previousDueOn!} />, now <DateText value={event.dueOn!} />
            </Fact>
          )}
          {hasControl && (
            <Fact>
              <bdi>{withNumber(event.controlTitle!, "revision", event.controlRevision)}</bdi>
            </Fact>
          )}
        </Text>
      )}
      {event.dueChangeReason !== null && (
        <WrittenText type="supporting" color="secondary"><bdi>{event.dueChangeReason}</bdi></WrittenText>
      )}
    </VStack>
  );
}

/**
 * The record and supporting details an activity event concerns. Renders `empty` when an event applies
 * to the workspace as a whole and carries no narrower record or detail, so the wide table can show
 * a quiet placeholder while a stacked mobile row omits the extra layer.
 */
export function ActivityRecordDetails({
  event,
  renderPerson,
  empty = null,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
  empty?: ReactNode;
}) {
  if (event.kind === dueDateChanged) return <DueDateChangeDetails event={event} empty={empty} />;

  const named = namedTargets(event);
  const ids = idTargets(event);
  const hasSetting = event.testSettingBefore !== null && event.testSettingAfter !== null;
  const hasReviewer = event.auditItemId !== null && reviewerEventKinds.has(event.kind);
  const hasContent = named.length > 0
    || ids.length > 0
    || hasSetting
    || event.actorMemberId !== null
    || event.previousMemberId !== null
    || hasReviewer
    || event.githubRepositoryName !== null
    || event.exceptionDecision !== null
    || event.riskAcceptance !== null
    || event.accessEndsOn !== null
    || event.accessChangeReason !== null;

  if (!hasContent) return <>{empty}</>;

  return (
    <VStack gap={0.5}>
      <SettingChange event={event} />
      {named.map(({ label, value, supporting }, index) => (
        <ActivityText key={`${label}-${index}`} label={label} value={value} supporting={supporting} />
      ))}
      {event.githubRepositoryName !== null && (
        <Text type="body">
          Repository:{" "}
          <Code size="inherit" className="oc-break-at-separators">
            <bdi><BreakAtSeparators value={event.githubRepositoryName} /></bdi>
          </Code>
        </Text>
      )}
      {event.actorMemberId !== null && renderPerson(eventPerson(event.member, event.memberId), "Member")}
      {event.previousMemberId !== null && renderPerson(eventPerson(event.previousMember, event.previousMemberId), "Switched from")}
      {hasReviewer && renderPerson(eventPerson(event.reviewer, event.auditItemId!), "Reviewer")}
      {event.exceptionDecision !== null && (
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>Proposed by <bdi>{personInSentence(event.exceptionDecision.proposedBy)}</bdi></Fact>
          <Fact>{exceptionDecisionRule(event.exceptionDecision)}</Fact>
        </Text>
      )}
      {event.riskAcceptance !== null && (
        <Text type="supporting" color="secondary" className="oc-facts-line">
          {event.kind === "risk_acceptance_proposed" && (
            <Fact>Reason: <bdi>{riskAcceptanceReasons[event.riskAcceptance.reasonCode].label}</bdi></Fact>
          )}
          {event.kind !== "risk_acceptance_proposed" && (
            <>
              <Fact>Proposed by <bdi>{personInSentence(event.riskAcceptance.proposedBy)}</bdi></Fact>
              <Fact>{riskDecisionRule(event.kind, event.riskAcceptance.singleOperator)}</Fact>
            </>
          )}
          {event.kind === "risk_acceptance_proposed" && (
            <Fact>Requested review on <DateText value={event.riskAcceptance.reviewOn} /></Fact>
          )}
          {event.kind === "risk_acceptance_approved" && (
            <Fact>Review on <DateText value={event.riskAcceptance.reviewOn} /></Fact>
          )}
        </Text>
      )}
      {ids.length > 0 && (
        <HStack gap={3} wrap="wrap" vAlign="center">
          {ids.map(({ field, label, value }) => numberedTargets.has(field)
            ? <ActivityText key={field} label={label} value={value} supporting />
            : <ActivityId key={field} label={label} value={value} />)}
        </HStack>
      )}
      {event.accessEndsOn !== null && (
        <Text type="supporting" color="secondary">
          {isOpenEnded(event.accessEndsOn) ? NO_END_DATE : <>Access until <DateText value={event.accessEndsOn} /></>}
        </Text>
      )}
      {event.accessChangeReason !== null && (
        <ActivityText label="Reason" value={event.accessChangeReason} supporting />
      )}
    </VStack>
  );
}

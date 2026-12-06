import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import { SIGNED_IN_PERSON_LABEL } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceReasons } from "../risk-register/acceptance";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { personName, personStatus, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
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

type InlineFact = { key: string; content: ReactNode; supporting?: boolean };

/**
 * Revision, version and sequential numeric audit item references read as numbers rather than
 * copyable machine identifiers, avoiding oversized copy buttons beside short numbers in list rows.
 */
function isNumberedId(field: string, value: string): boolean {
  return numberedTargets.has(field) || (field === "auditItemId" && /^\d+$/.test(value));
}

function numberedIdContent(field: string, label: string, value: string): ReactNode {
  return numberedTargets.has(field)
    ? <>{label}: <bdi>{value}</bdi></>
    : <>{label} <bdi>{value}</bdi></>;
}

/** Inline phrasing flow for narrow (360 px) rows so multi-detail events stay within the third layer. */
function InlineFacts({ facts }: { facts: readonly InlineFact[] }) {
  return (
    <WrittenText type="body">
      {facts.map(({ key, content, supporting }, index) => (
        <Fragment key={key}>
          {index > 0 && <Text type="supporting" color="secondary">{" · "}</Text>}
          {supporting
            ? <Text type="supporting" color="secondary">{content}</Text>
            : <span>{content}</span>}
        </Fragment>
      ))}
    </WrittenText>
  );
}

/** A person folded into a narrow row's third layer alongside another record detail. */
function InlinePersonSummary({
  member,
  relationship,
  selfMemberId,
}: {
  member: PersonRecord | string;
  relationship: string;
  selfMemberId?: string;
}) {
  if (typeof member === "string") {
    const supporting = [relationship, member === selfMemberId ? SIGNED_IN_PERSON_LABEL : undefined]
      .filter(Boolean);
    return (
      <>
        <bdi>{UNKNOWN_MEMBER_LABEL}</bdi>
        {supporting.length > 0 && (
          <Text type="supporting" color="secondary">{" · "}{supporting.join(" · ")}</Text>
        )}
      </>
    );
  }
  const displayName = member.displayName.trim();
  const supporting = [
    relationship,
    member.id === selfMemberId ? SIGNED_IN_PERSON_LABEL : undefined,
    personStatus(member),
    !displayName ? member.id : null,
  ].filter(Boolean);
  return (
    <>
      <bdi>{personName(member)}</bdi>
      {supporting.length > 0 && (
        <Text type="supporting" color="secondary">{" · "}{supporting.join(" · ")}</Text>
      )}
    </>
  );
}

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

function settingParts(event: ActivityEvent): string[] | null {
  if (event.testSettingBefore === null || event.testSettingAfter === null) return null;
  return [
    event.testTitle,
    event.testSettingLabel,
    `${settingStateText(event.testSettingBefore)} → ${settingStateText(event.testSettingAfter)}`,
  ].filter((part): part is string => part !== null);
}

/** A test setting change on one line: the test, the setting, and its value before and after. */
function SettingChange({ event }: { event: ActivityEvent }) {
  const parts = settingParts(event);
  if (!parts) return null;
  return (
    <Text type="body" className="oc-facts-line">
      {parts.map((part, index) => <Fact key={index}><bdi>{part}</bdi></Fact>)}
    </Text>
  );
}

function DueDateChangeDetails({
  event,
  empty,
  compact,
}: {
  event: ActivityEvent;
  empty: ReactNode;
  compact: boolean;
}) {
  const hasDates = event.previousDueOn !== null && event.dueOn !== null;
  const hasControl = event.controlTitle !== null;
  if (event.evidenceRequestPrompt === null && !hasDates && !hasControl && event.dueChangeReason === null) {
    return <>{empty}</>;
  }
  if (compact) {
    const facts: InlineFact[] = [];
    if (event.evidenceRequestPrompt !== null) {
      facts.push({ key: "prompt", content: <bdi>{event.evidenceRequestPrompt}</bdi> });
    }
    if (hasDates) {
      facts.push({
        key: "dates",
        content: <>Due <DateText value={event.previousDueOn!} />, now <DateText value={event.dueOn!} /></>,
        supporting: true,
      });
    }
    if (hasControl) {
      facts.push({
        key: "control",
        content: <bdi>{withNumber(event.controlTitle!, "revision", event.controlRevision)}</bdi>,
        supporting: true,
      });
    }
    if (event.dueChangeReason !== null) {
      facts.push({ key: "reason", content: <bdi>{event.dueChangeReason}</bdi>, supporting: true });
    }
    return <InlineFacts facts={facts} />;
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
 * a quiet placeholder while a stacked mobile row omits the extra layer. In `compact` mode (360 px
 * stacked rows), all record details stay within a single third layer per DESIGN-GATE.md Check #5.
 */
export function ActivityRecordDetails({
  event,
  renderPerson,
  empty = null,
  compact = false,
  selfMemberId,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
  empty?: ReactNode;
  compact?: boolean;
  selfMemberId?: string;
}) {
  if (event.kind === dueDateChanged) return <DueDateChangeDetails event={event} empty={empty} compact={compact} />;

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

  if (compact) {
    const primaryFacts: InlineFact[] = [];
    const setting = settingParts(event);
    if (setting) {
      for (const [index, part] of setting.entries()) {
        primaryFacts.push({ key: `setting-${index}`, content: <bdi>{part}</bdi> });
      }
    }
    for (const [index, { label, value, supporting }] of named.entries()) {
      primaryFacts.push({
        key: `named-${index}`,
        content: <>{label}: <bdi>{value}</bdi></>,
        supporting,
      });
    }
    if (event.githubRepositoryName !== null) {
      primaryFacts.push({
        key: "repo",
        content: (
          <>
            Repository:{" "}
            <Code size="inherit" className="oc-break-at-separators">
              <bdi><BreakAtSeparators value={event.githubRepositoryName} /></bdi>
            </Code>
          </>
        ),
      });
    }

    const peopleTargets: Array<{ key: string; member: PersonRecord | string; relationship: string }> = [];
    if (event.actorMemberId !== null) {
      peopleTargets.push({ key: "member", member: eventPerson(event.member, event.memberId), relationship: "Member" });
    }
    if (event.previousMemberId !== null) {
      peopleTargets.push({
        key: "previous",
        member: eventPerson(event.previousMember, event.previousMemberId),
        relationship: "Switched from",
      });
    }
    if (hasReviewer) {
      peopleTargets.push({
        key: "reviewer",
        member: eventPerson(event.reviewer, event.auditItemId!),
        relationship: "Reviewer",
      });
    }

    if (event.exceptionDecision !== null) {
      primaryFacts.push({
        key: "exc-proposer",
        content: <>Proposed by <bdi>{personInSentence(event.exceptionDecision.proposedBy)}</bdi></>,
        supporting: true,
      });
      primaryFacts.push({
        key: "exc-rule",
        content: exceptionDecisionRule(event.exceptionDecision),
        supporting: true,
      });
    }
    if (event.riskAcceptance !== null) {
      if (event.kind === "risk_acceptance_proposed") {
        primaryFacts.push({
          key: "risk-reason",
          content: <>Reason: <bdi>{riskAcceptanceReasons[event.riskAcceptance.reasonCode].label}</bdi></>,
          supporting: true,
        });
        primaryFacts.push({
          key: "risk-review",
          content: <>Requested review on <DateText value={event.riskAcceptance.reviewOn} /></>,
          supporting: true,
        });
      } else {
        primaryFacts.push({
          key: "risk-proposer",
          content: <>Proposed by <bdi>{personInSentence(event.riskAcceptance.proposedBy)}</bdi></>,
          supporting: true,
        });
        primaryFacts.push({
          key: "risk-rule",
          content: riskDecisionRule(event.kind, event.riskAcceptance.singleOperator),
          supporting: true,
        });
        if (event.kind === "risk_acceptance_approved") {
          primaryFacts.push({
            key: "risk-review",
            content: <>Review on <DateText value={event.riskAcceptance.reviewOn} /></>,
            supporting: true,
          });
        }
      }
    }

    const numberedIdFacts: InlineFact[] = [];
    const copyableIds: Array<{ field: string; label: string; value: string }> = [];
    for (const target of ids) {
      if (isNumberedId(target.field, target.value)) {
        numberedIdFacts.push({
          key: `id-${target.field}`,
          content: numberedIdContent(target.field, target.label, target.value),
          supporting: true,
        });
      } else {
        copyableIds.push(target);
      }
    }

    const trailingFacts: InlineFact[] = [];
    if (event.accessEndsOn !== null) {
      trailingFacts.push({
        key: "access-ends",
        content: isOpenEnded(event.accessEndsOn)
          ? NO_END_DATE
          : <>Access until <DateText value={event.accessEndsOn} /></>,
        supporting: true,
      });
    }
    if (event.accessChangeReason !== null) {
      trailingFacts.push({
        key: "access-reason",
        content: <>Reason: <bdi>{event.accessChangeReason}</bdi></>,
        supporting: true,
      });
    }

    // When a single person is the sole record detail, render the full Person chip directly as layer 3.
    if (
      primaryFacts.length === 0
      && copyableIds.length === 0
      && numberedIdFacts.length === 0
      && trailingFacts.length === 0
      && peopleTargets.length === 1
    ) {
      const only = peopleTargets[0]!;
      return <>{renderPerson(only.member, only.relationship)}</>;
    }

    for (const { key, member, relationship } of peopleTargets) {
      primaryFacts.push({
        key,
        content: <InlinePersonSummary member={member} relationship={relationship} selfMemberId={selfMemberId} />,
      });
    }

    if (copyableIds.length === 0) {
      return <InlineFacts facts={[...primaryFacts, ...numberedIdFacts, ...trailingFacts]} />;
    }

    const postIdFacts = [...numberedIdFacts, ...trailingFacts];
    return (
      <HStack gap={2} wrap="wrap" vAlign="center">
        {primaryFacts.length > 0 && <InlineFacts facts={primaryFacts} />}
        {copyableIds.map(({ field, label, value }) => (
          <ActivityId key={field} label={label} value={value} />
        ))}
        {postIdFacts.length > 0 && <InlineFacts facts={postIdFacts} />}
      </HStack>
    );
  }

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
          {ids.map(({ field, label, value }) => isNumberedId(field, value)
            ? (
              <WrittenText key={field} type="supporting" color="secondary">
                {numberedIdContent(field, label, value)}
              </WrittenText>
            )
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

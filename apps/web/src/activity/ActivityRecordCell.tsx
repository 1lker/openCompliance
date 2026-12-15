import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { createContext, Fragment, useContext, type ReactNode } from "react";
import { SIGNED_IN_PERSON_LABEL } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceReasons } from "../risk-register/acceptance";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { personName, personStatus, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import { dueDateChanged } from "./controlEventLabels";
import {
  eventPerson,
  exceptionDecisionRule,
  formatThrottleWindow,
  idTargets,
  namedTargets,
  numberedTargets,
  oidcPolicySummary,
  restoreDrillSummary,
  riskDecisionRule,
  settingStateText,
  signInThrottleSummary,
  withNumber,
  type NamedTarget,
} from "./eventLabels";
import { isChangeEventKind, isProcessingEventKind, recordLinkFor } from "./recordLinks";
import {
  reviewerEventKinds,
  scopeFirstDayCorrected,
  timedRosterDecisionLabels,
  type ActivityEvent,
  type TimedRosterDecisionRecord,
} from "./transport";

export type InlinePersonRenderer = (member: PersonRecord | string, relationship?: string) => ReactNode;

type CompactFact = { key: string; content: ReactNode; supporting?: boolean };

type TimedRosterFields = {
  administrator: string | null;
  decision: TimedRosterDecisionRecord | null;
  expiresOn: string | null;
  reason: string | null;
};

function hasTimedRosterFields(fields: TimedRosterFields): boolean {
  return fields.administrator !== null
    || fields.decision !== null
    || fields.expiresOn !== null
    || fields.reason !== null;
}

function pushTimedRosterCompactFacts(
  facts: CompactFact[],
  prefix: "okta" | "entra",
  fields: TimedRosterFields,
) {
  if (fields.administrator !== null) {
    facts.push({
      key: `${prefix}-admin`,
      content: <>Administrator: <bdi>{fields.administrator}</bdi></>,
    });
  }
  if (fields.decision !== null) {
    facts.push({
      key: `${prefix}-decision`,
      content: <>Decision: <bdi>{timedRosterDecisionLabels[fields.decision]}</bdi></>,
      supporting: true,
    });
  }
  if (fields.expiresOn !== null) {
    facts.push({
      key: `${prefix}-expiry`,
      content: <>Excluded until <DateText value={fields.expiresOn} /></>,
      supporting: true,
    });
  }
  if (fields.reason !== null) {
    facts.push({
      key: `${prefix}-reason`,
      content: <>Reason: <bdi>{fields.reason}</bdi></>,
      supporting: true,
    });
  }
}

function TimedRosterDetails({ fields }: { fields: TimedRosterFields }) {
  return (
    <>
      {fields.administrator !== null && (
        <ActivityText label="Administrator" value={fields.administrator} />
      )}
      {(fields.decision !== null || fields.expiresOn !== null) && (
        <InlineFacts
          items={[
            fields.decision !== null && (
              <>Decision: <bdi>{timedRosterDecisionLabels[fields.decision]}</bdi></>
            ),
            fields.expiresOn !== null && (
              <>Excluded until <DateText value={fields.expiresOn} /></>
            ),
          ]}
        />
      )}
      {fields.reason !== null && (
        <ActivityText label="Reason" value={fields.reason} supporting />
      )}
    </>
  );
}

const MISSING_RECORD_TEXT = "No longer exists";

/**
 * Revision, version and sequential numeric audit item references read as numbers rather than
 * copyable machine identifiers, avoiding oversized copy buttons beside short numbers in list rows.
 */
function isNumberedId(field: string, value: string): boolean {
  return numberedTargets.has(field) || (field === "auditItemId" && /^\d+$/.test(value));
}

function numberedIdContent(
  field: string,
  label: string,
  value: string,
  missingRecord = false,
): ReactNode {
  const base = numberedTargets.has(field)
    ? <>{label}: <bdi>{value}</bdi></>
    : <>{label} <bdi>{value}</bdi></>;
  return missingRecord ? <>{base}{` · ${MISSING_RECORD_TEXT}`}</> : base;
}

function registerFallbackLink(event: ActivityEvent): { href: string; label: string } | null {
  if (isChangeEventKind(event.kind)) {
    const link = recordLinkFor("change", null, event);
    return link ? { href: link.href, label: "Change records" } : null;
  }
  if (isProcessingEventKind(event.kind)) {
    const link = recordLinkFor("processing", null, event);
    return link ? { href: link.href, label: "Processing activities" } : null;
  }
  return null;
}

/** Inline phrasing flow for narrow (360 px) rows so multi-detail events stay within the third layer. */
function CompactFacts({ facts }: { facts: readonly CompactFact[] }) {
  return (
    <WrittenText>
      {facts.map(({ key, content, supporting }, index) => (
        <Fragment key={key}>
          {index > 0 && <Text type="supporting" color="secondary">{" · "}</Text>}
          {supporting
            ? <Text type="supporting" color="secondary">{content}</Text>
            : content}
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

/**
 * True inside the event's peek, where a record the server could not name shows its identifier with a copy button
 * (DESIGN.md "Identifiers": a details view). A register row shows the same identifier as plain monospace text.
 */
export const ActivityIdsCopyable = createContext(false);

function ActivityId({ label, value, missingRecord = false }: { label: string; value: string; missingRecord?: boolean }) {
  const copyable = useContext(ActivityIdsCopyable);
  return (
    <InlineRow>
      <Text type="supporting" color="secondary">{label}</Text>
      {copyable
        ? <Identifier value={value} label={label.toLowerCase()} />
        : <MachineText type="supporting" title={value}>{truncateMiddle(value)}</MachineText>}
      {missingRecord && (
        <Text type="supporting" color="secondary">{"· "}{MISSING_RECORD_TEXT}</Text>
      )}
    </InlineRow>
  );
}

function renderNamedTargetValue(target: NamedTarget, omitLinkHref?: string | null): ReactNode {
  const displayValue = target.machine ? truncateMiddle(target.value) : target.value;
  const inner = target.machine ? (
    <MachineText
      as="span"
      type={target.supporting ? "supporting" : undefined}
      color={target.supporting ? "secondary" : undefined}
      title={displayValue !== target.value ? target.value : undefined}
    >
      <bdi>{displayValue}</bdi>
    </MachineText>
  ) : (
    <bdi>{displayValue}</bdi>
  );
  const showLink = target.link != null && target.link.href !== omitLinkHref;
  return showLink ? <Link href={target.link!.href} hasUnderline>{inner}</Link> : inner;
}

/** A line of recorded text, with a link when the target record exists in the workspace. */
function ActivityNamedTarget({ target, omitLinkHref }: { target: NamedTarget; omitLinkHref?: string | null }) {
  const { label, value, supporting = false, link } = target;
  const content = renderNamedTargetValue(target, omitLinkHref);
  if (label === value && link) {
    return (
      <WrittenText type={supporting ? "supporting" : undefined} color={supporting ? "secondary" : undefined}>
        {content}
      </WrittenText>
    );
  }
  return (
    <WrittenText type={supporting ? "supporting" : undefined} color={supporting ? "secondary" : undefined}>
      {label}: {content}
    </WrittenText>
  );
}

/** Three-layer desktop layout for retention, redaction, and withdrawal lifecycle events: primary target, supporting metadata, and reason. */
function LifecycleNamedTargets({
  named,
  retentionDueAt,
  omitLinkHref,
}: {
  named: readonly NamedTarget[];
  retentionDueAt: string | null;
  omitLinkHref?: string | null;
}) {
  const primaryTargets = named.filter((target) => !target.supporting);
  const supportingTargets = named.filter((target) => target.supporting && target.label !== "Reason");
  const reasonTargets = named.filter((target) => target.supporting && target.label === "Reason");
  const supportingItems: ReactNode[] = supportingTargets.map((target, index) => (
    <Fragment key={`sup-${index}`}>
      {target.label}: {renderNamedTargetValue(target, omitLinkHref)}
    </Fragment>
  ));
  if (retentionDueAt !== null) {
    supportingItems.push(
      <Fragment key="retention-due">
        Retention due <DateText value={retentionDueAt} />
      </Fragment>,
    );
  }
  return (
    <>
      {primaryTargets.length === 1 ? (
        <ActivityNamedTarget target={primaryTargets[0]!} omitLinkHref={omitLinkHref} />
      ) : primaryTargets.length > 1 ? (
        <InlineFacts
          tone="body"
          items={primaryTargets.map((target, index) => (
            <Fragment key={`pri-${index}`}>
              {target.label === target.value && target.link
                ? renderNamedTargetValue(target, omitLinkHref)
                : <>{target.label}: {renderNamedTargetValue(target, omitLinkHref)}</>}
            </Fragment>
          ))}
        />
      ) : null}
      {supportingItems.length > 0 && <InlineFacts items={supportingItems} />}
      {reasonTargets.map((target, index) => (
        <ActivityNamedTarget key={`reason-${index}`} target={target} omitLinkHref={omitLinkHref} />
      ))}
    </>
  );
}

/** A line of recorded text, wrapping cleanly inside narrow cells without overflowing. */
function ActivityText({ label, value, supporting = false }: { label: string; value: string; supporting?: boolean }) {
  return (
    <WrittenText type={supporting ? "supporting" : undefined} color={supporting ? "secondary" : undefined}>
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

/** A test setting change on one line: the test (linked), the setting, and its value before and after. */
function SettingChange({ event, omitLinkHref }: { event: ActivityEvent; omitLinkHref?: string | null }) {
  const parts = settingParts(event);
  if (!parts) return null;
  const testLink = event.testRuleId ? recordLinkFor("test", event.testRuleId, event) : null;
  const showTestLink = testLink !== null && testLink.href !== omitLinkHref;
  return (
    <InlineFacts
      tone="body"
      items={parts.map((part, index) => (
        index === 0 && showTestLink && part === event.testTitle
          ? <Link key={index} href={testLink.href} hasUnderline><bdi>{part}</bdi></Link>
          : <bdi key={index}>{part}</bdi>
      ))}
    />
  );
}

/** Expandable structured details shown behind `Collapsible` for events with rich change metadata. */
function ExpandableEventDetails({ event }: { event: ActivityEvent }) {
  const lines: Array<{ key: string; label: string; value: ReactNode }> = [];
  if (event.testSettingBefore !== null && event.testSettingAfter !== null) {
    if (event.testSettingLabel) lines.push({ key: "setting", label: "Setting", value: event.testSettingLabel });
    lines.push({ key: "before", label: "Previous value", value: settingStateText(event.testSettingBefore) });
    lines.push({ key: "after", label: "New value", value: settingStateText(event.testSettingAfter) });
  }
  if (event.signInThrottle !== null) {
    lines.push({
      key: "scope",
      label: "Scope",
      value: event.signInThrottle.scope === "member" ? "Member" : "Source",
    });
    lines.push({ key: "attempts", label: "Failed attempts", value: String(event.signInThrottle.attempts) });
    lines.push({ key: "window", label: "Window", value: formatThrottleWindow(event.signInThrottle.windowSeconds) });
    if (event.signInThrottle.source) {
      lines.push({
        key: "source",
        label: "Source",
        value: <MachineText as="span" type="supporting" color="secondary">{event.signInThrottle.source}</MachineText>,
      });
    }
  }
  if (event.restoreDrill !== null) {
    lines.push({
      key: "drill-verified",
      label: "Verification",
      value: event.restoreDrill.verifyRecoveryPassed ? "Passed" : "Failed",
    });
    const duration = event.restoreDrill.durationSeconds;
    lines.push({
      key: "drill-duration",
      label: "Duration",
      value: `${duration} ${duration === 1 ? "second" : "seconds"}`,
    });
    lines.push({
      key: "drill-digest",
      label: "Backup digest",
      value: <Identifier value={event.restoreDrill.sourceBackupDigest} label="backup digest" />,
    });
    if (event.restoreDrill.notes) {
      lines.push({ key: "drill-notes", label: "Notes", value: event.restoreDrill.notes });
    }
  }
  if (lines.length === 0) return null;
  return (
    <Collapsible defaultIsOpen={false} trigger={<Text as="span" type="supporting">Details</Text>}>
      <TightStack>
        {lines.map(({ key, label, value }) => (
          <WrittenText key={key} type="supporting" color="secondary">
            {label}: {value}
          </WrittenText>
        ))}
      </TightStack>
    </Collapsible>
  );
}

function DueDateChangeDetails({
  event,
  empty,
  compact,
  omitLinkHref,
}: {
  event: ActivityEvent;
  empty: ReactNode;
  compact: boolean;
  omitLinkHref?: string | null;
}) {
  const hasDates = event.previousDueOn !== null && event.dueOn !== null;
  const hasControl = event.controlTitle !== null;
  const missingControlId = event.controlTitle === null ? event.controlId : null;
  const controlLink = hasControl && event.controlId ? recordLinkFor("control", event.controlId, event) : null;
  if (
    event.evidenceRequestPrompt === null
    && !hasDates
    && !hasControl
    && missingControlId === null
    && event.dueChangeReason === null
  ) {
    return <>{empty}</>;
  }
  const controlLabel = hasControl
    ? withNumber(event.controlTitle!, "revision", event.controlRevision)
    : null;
  const showControlLink = controlLink !== null && controlLink.href !== omitLinkHref;
  const controlNode = controlLabel ? (
    showControlLink
      ? <Link href={controlLink.href} hasUnderline><bdi>{controlLabel}</bdi></Link>
      : <bdi>{controlLabel}</bdi>
  ) : null;

  if (compact) {
    const preFacts: CompactFact[] = [];
    if (event.evidenceRequestPrompt !== null) {
      preFacts.push({ key: "prompt", content: <bdi>{event.evidenceRequestPrompt}</bdi> });
    }
    if (hasDates) {
      preFacts.push({
        key: "dates",
        content: <>Due <DateText value={event.previousDueOn!} />, now <DateText value={event.dueOn!} /></>,
        supporting: true,
      });
    }
    if (controlNode) {
      preFacts.push({ key: "control", content: controlNode, supporting: true });
    }
    const postFacts: CompactFact[] = [];
    if (missingControlId !== null && event.controlRevision !== null) {
      postFacts.push({
        key: "control-revision",
        content: numberedIdContent("controlRevision", "Revision", String(event.controlRevision)),
        supporting: true,
      });
    }
    if (event.dueChangeReason !== null) {
      postFacts.push({ key: "reason", content: <bdi>{event.dueChangeReason}</bdi>, supporting: true });
    }
    if (missingControlId === null) {
      return <CompactFacts facts={[...preFacts, ...postFacts]} />;
    }
    return (
      <InlineRow>
        {preFacts.length > 0 && <CompactFacts facts={preFacts} />}
        <ActivityId label="Control" value={missingControlId} missingRecord />
        {postFacts.length > 0 && <CompactFacts facts={postFacts} />}
      </InlineRow>
    );
  }
  return (
    <TightStack>
      {event.evidenceRequestPrompt !== null && (
        <WrittenText><bdi>{event.evidenceRequestPrompt}</bdi></WrittenText>
      )}
      {(hasDates || controlNode) && (
        <InlineFacts
          items={[
            hasDates && <>Due <DateText value={event.previousDueOn!} />, now <DateText value={event.dueOn!} /></>,
            controlNode,
          ]}
        />
      )}
      {missingControlId !== null && (
        <InlineRow>
          <ActivityId label="Control" value={missingControlId} missingRecord />
          {event.controlRevision !== null && (
            <WrittenText type="supporting" color="secondary">
              {numberedIdContent("controlRevision", "Revision", String(event.controlRevision))}
            </WrittenText>
          )}
        </InlineRow>
      )}
      {event.dueChangeReason !== null && (
        <WrittenText type="supporting" color="secondary"><bdi>{event.dueChangeReason}</bdi></WrittenText>
      )}
    </TightStack>
  );
}

function ScopeFirstDayChangeDetails({
  event,
  empty,
  compact,
  omitLinkHref,
}: {
  event: ActivityEvent;
  empty: ReactNode;
  compact: boolean;
  omitLinkHref?: string | null;
}) {
  const hasDates = event.previousInScopeFrom !== null && event.inScopeFrom !== null;
  const hasEntry = event.scopeEntryName !== null;
  const missingEntryId = event.scopeEntryName === null ? event.scopeEntryId : null;
  const entryLink = hasEntry && event.scopeEntryId ? recordLinkFor("scope_entry", event.scopeEntryId, event) : null;
  if (!hasDates && !hasEntry && missingEntryId === null && event.scopeFirstDayReason === null) {
    return <>{empty}</>;
  }
  const showEntryLink = entryLink !== null && entryLink.href !== omitLinkHref;
  const entryNode = hasEntry ? (
    showEntryLink
      ? <Link href={entryLink.href} hasUnderline><bdi>{event.scopeEntryName!}</bdi></Link>
      : <bdi>{event.scopeEntryName!}</bdi>
  ) : null;

  if (compact) {
    const preFacts: CompactFact[] = [];
    if (entryNode) {
      preFacts.push({ key: "entry", content: <>Scope entry: {entryNode}</> });
    }
    if (hasDates) {
      preFacts.push({
        key: "dates",
        content: (
          <>
            In scope from <DateText value={event.previousInScopeFrom!} />, now{" "}
            <DateText value={event.inScopeFrom!} />
          </>
        ),
        supporting: true,
      });
    }
    const postFacts: CompactFact[] = [];
    if (event.scopeFirstDayReason !== null) {
      postFacts.push({ key: "reason", content: <bdi>{event.scopeFirstDayReason}</bdi>, supporting: true });
    }
    if (missingEntryId === null) {
      return <CompactFacts facts={[...preFacts, ...postFacts]} />;
    }
    return (
      <InlineRow>
        {preFacts.length > 0 && <CompactFacts facts={preFacts} />}
        <ActivityId label="Scope entry" value={missingEntryId} missingRecord />
        {postFacts.length > 0 && <CompactFacts facts={postFacts} />}
      </InlineRow>
    );
  }
  return (
    <TightStack>
      {entryNode && <WrittenText>Scope entry: {entryNode}</WrittenText>}
      {missingEntryId !== null && (
        <ActivityId label="Scope entry" value={missingEntryId} missingRecord />
      )}
      {hasDates && (
        <WrittenText type="supporting" color="secondary">
          In scope from <DateText value={event.previousInScopeFrom!} />, now{" "}
          <DateText value={event.inScopeFrom!} />
        </WrittenText>
      )}
      {event.scopeFirstDayReason !== null && (
        <ActivityText label="Reason" value={event.scopeFirstDayReason} supporting />
      )}
    </TightStack>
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
  showExpandableDetails = true,
  omitLinkHref = null,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
  empty?: ReactNode;
  compact?: boolean;
  selfMemberId?: string;
  showExpandableDetails?: boolean;
  /** Suppresses inline links to this URL when an enclosing peek already provides the same link in its footer. */
  omitLinkHref?: string | null;
}) {
  if (event.kind === dueDateChanged) {
    return <DueDateChangeDetails event={event} empty={empty} compact={compact} omitLinkHref={omitLinkHref} />;
  }
  if (event.kind === scopeFirstDayCorrected) {
    return <ScopeFirstDayChangeDetails event={event} empty={empty} compact={compact} omitLinkHref={omitLinkHref} />;
  }

  const named = namedTargets(event);
  const feedbackItemTitle = event.auditFeedbackItemTitle;
  const rawIds = idTargets(event);
  const ids = feedbackItemTitle !== null
    ? rawIds.filter((target) => target.field !== "auditItemId")
    : rawIds;
  const hasSetting = event.testSettingBefore !== null && event.testSettingAfter !== null;
  const hasReviewer = event.auditItemId !== null && reviewerEventKinds.has(event.kind);
  const throttleText = signInThrottleSummary(event);
  const oidcText = oidcPolicySummary(event);
  const drillText = restoreDrillSummary(event);
  const fallbackLink = named.length === 0 && ids.length === 0 && feedbackItemTitle === null ? registerFallbackLink(event) : null;
  const oktaRoster: TimedRosterFields = {
    administrator: event.oktaAdministrator,
    decision: event.oktaRosterDecision,
    expiresOn: event.oktaRosterExpiresOn,
    reason: event.oktaRosterReason,
  };
  const entraRoster: TimedRosterFields = {
    administrator: event.entraAdministrator,
    decision: event.entraRosterDecision,
    expiresOn: event.entraRosterExpiresOn,
    reason: event.entraRosterReason,
  };
  const hasContent = named.length > 0
    || feedbackItemTitle !== null
    || ids.length > 0
    || hasSetting
    || throttleText !== null
    || oidcText !== null
    || drillText !== null
    || event.actorMemberId !== null
    || event.previousMemberId !== null
    || hasReviewer
    || event.githubRepositoryName !== null
    || event.exceptionDecision !== null
    || event.exceptionReasonCode !== null
    || event.exceptionReason !== null
    || hasTimedRosterFields(oktaRoster)
    || hasTimedRosterFields(entraRoster)
    || event.riskAcceptance !== null
    || event.riskLifecycleReason !== null
    || event.accessEndsOn !== null
    || event.accessChangeReason !== null
    || event.retentionDueAt !== null;

  if (!hasContent) {
    if (fallbackLink) {
      return (
        <WrittenText>
          {fallbackLink.href === omitLinkHref
            ? fallbackLink.label
            : <Link href={fallbackLink.href} hasUnderline>{fallbackLink.label}</Link>}
        </WrittenText>
      );
    }
    return <>{empty}</>;
  }

  if (compact) {
    const primaryFacts: CompactFact[] = [];
    if (fallbackLink) {
      primaryFacts.push({
        key: "register-fallback",
        content: fallbackLink.href === omitLinkHref
          ? <bdi>{fallbackLink.label}</bdi>
          : <Link href={fallbackLink.href} hasUnderline>{fallbackLink.label}</Link>,
      });
    }
    const setting = settingParts(event);
    if (setting) {
      const testLink = event.testRuleId ? recordLinkFor("test", event.testRuleId, event) : null;
      const showTestLink = testLink !== null && testLink.href !== omitLinkHref;
      for (const [index, part] of setting.entries()) {
        primaryFacts.push({
          key: `setting-${index}`,
          content: index === 0 && showTestLink && part === event.testTitle
            ? <Link href={testLink.href} hasUnderline><bdi>{part}</bdi></Link>
            : <bdi>{part}</bdi>,
        });
      }
    }
    if (throttleText !== null) {
      primaryFacts.push({ key: "throttle", content: <bdi>{throttleText}</bdi> });
    }
    if (oidcText !== null) {
      primaryFacts.push({ key: "oidc", content: <bdi>{oidcText}</bdi>, supporting: true });
    }
    if (drillText !== null) {
      primaryFacts.push({ key: "drill", content: <bdi>{drillText}</bdi> });
    }
    const orderedNamed = event.lifecycleEvent !== null
      ? [
          ...named.filter((target) => !target.supporting),
          ...named.filter((target) => target.supporting && target.label !== "Reason"),
          ...named.filter((target) => target.supporting && target.label === "Reason"),
        ]
      : [
          ...named.filter((target) => !target.supporting),
          ...named.filter((target) => target.supporting),
        ];
    for (const [index, target] of orderedNamed.entries()) {
      const valueNode = renderNamedTargetValue(target, omitLinkHref);
      primaryFacts.push({
        key: `named-${index}`,
        content: target.label === target.value && target.link ? valueNode : <>{target.label}: {valueNode}</>,
        supporting: target.supporting,
      });
    }
    if (feedbackItemTitle !== null) {
      primaryFacts.push({
        key: "feedback-item",
        content: <bdi>{feedbackItemTitle}</bdi>,
        supporting: true,
      });
    }
    pushTimedRosterCompactFacts(primaryFacts, "okta", oktaRoster);
    pushTimedRosterCompactFacts(primaryFacts, "entra", entraRoster);
    if (event.githubRepositoryName !== null) {
      primaryFacts.push({
        key: "repo",
        content: (
          <>
            Repository:{" "}
            <Code size="inherit">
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
    if (event.exceptionReasonCode !== null) {
      primaryFacts.push({
        key: "exc-reason-code",
        content: <>Reason: <bdi>{riskAcceptanceReasons[event.exceptionReasonCode].label}</bdi></>,
        supporting: true,
      });
    }
    if (event.exceptionReason !== null) {
      primaryFacts.push({
        key: "exc-reason",
        content: event.exceptionReasonCode !== null
          ? <bdi>{event.exceptionReason}</bdi>
          : <>Reason: <bdi>{event.exceptionReason}</bdi></>,
        supporting: true,
      });
    }
    if (event.riskAcceptance !== null) {
      if (event.kind === "risk_acceptance_proposed" || event.kind === "risk_acceptance_withdrawn") {
        primaryFacts.push({
          key: "risk-reason",
          content: <>Reason: <bdi>{riskAcceptanceReasons[event.riskAcceptance.reasonCode].label}</bdi></>,
          supporting: true,
        });
        if (event.kind === "risk_acceptance_proposed") {
          primaryFacts.push({
            key: "risk-review",
            content: <>Requested review on <DateText value={event.riskAcceptance.reviewOn} /></>,
            supporting: true,
          });
        }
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

    const numberedIdFacts: CompactFact[] = [];
    const copyableIds: Array<{ field: string; label: string; value: string; missingRecord: boolean }> = [];
    for (const target of ids) {
      if (isNumberedId(target.field, target.value)) {
        numberedIdFacts.push({
          key: `id-${target.field}`,
          content: numberedIdContent(target.field, target.label, target.value, target.missingRecord),
          supporting: true,
        });
      } else {
        copyableIds.push(target);
      }
    }

    const trailingFacts: CompactFact[] = [];
    if (event.accessEndsOn !== null) {
      trailingFacts.push({
        key: "access-ends",
        content: isOpenEnded(event.accessEndsOn)
          ? NO_END_DATE
          : <>Access until <DateText value={event.accessEndsOn} /></>,
        supporting: true,
      });
    }
    if (event.riskLifecycleReason !== null) {
      trailingFacts.push({
        key: "risk-lifecycle-reason",
        content: <>Reason: <bdi>{event.riskLifecycleReason}</bdi></>,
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
    if (event.retentionDueAt !== null) {
      trailingFacts.push({
        key: "retention-due",
        content: <>Retention due <DateText value={event.retentionDueAt} /></>,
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
      return <CompactFacts facts={[...primaryFacts, ...numberedIdFacts, ...trailingFacts]} />;
    }

    const postIdFacts = [...numberedIdFacts, ...trailingFacts];
    return (
      <InlineRow>
        {primaryFacts.length > 0 && <CompactFacts facts={primaryFacts} />}
        {copyableIds.map(({ field, label, value, missingRecord }) => (
          <ActivityId key={field} label={label} value={value} missingRecord={missingRecord} />
        ))}
        {postIdFacts.length > 0 && <CompactFacts facts={postIdFacts} />}
      </InlineRow>
    );
  }

  return (
    <TightStack>
      <SettingChange event={event} omitLinkHref={omitLinkHref} />
      {throttleText !== null && <WrittenText><bdi>{throttleText}</bdi></WrittenText>}
      {oidcText !== null && <WrittenText color="secondary"><bdi>{oidcText}</bdi></WrittenText>}
      {drillText !== null && <WrittenText><bdi>{drillText}</bdi></WrittenText>}
      {fallbackLink && (
        <WrittenText>
          {fallbackLink.href === omitLinkHref
            ? fallbackLink.label
            : <Link href={fallbackLink.href} hasUnderline>{fallbackLink.label}</Link>}
        </WrittenText>
      )}
      {event.lifecycleEvent !== null ? (
        <LifecycleNamedTargets named={named} retentionDueAt={event.retentionDueAt} omitLinkHref={omitLinkHref} />
      ) : named.map((target, index) => (
        <ActivityNamedTarget key={`${target.label}-${index}`} target={target} omitLinkHref={omitLinkHref} />
      ))}
      {feedbackItemTitle !== null && (
        <WrittenText type="supporting" color="secondary"><bdi>{feedbackItemTitle}</bdi></WrittenText>
      )}
      <TimedRosterDetails fields={oktaRoster} />
      <TimedRosterDetails fields={entraRoster} />
      {event.githubRepositoryName !== null && (
        <Text>
          Repository:{" "}
          <Code size="inherit">
            <bdi><BreakAtSeparators value={event.githubRepositoryName} /></bdi>
          </Code>
        </Text>
      )}
      {event.actorMemberId !== null && renderPerson(eventPerson(event.member, event.memberId), "Member")}
      {event.previousMemberId !== null && renderPerson(eventPerson(event.previousMember, event.previousMemberId), "Switched from")}
      {hasReviewer && renderPerson(eventPerson(event.reviewer, event.auditItemId!), "Reviewer")}
      {event.exceptionDecision !== null && (
        <InlineFacts
          items={[
            <>Proposed by <bdi>{personInSentence(event.exceptionDecision.proposedBy)}</bdi></>,
            exceptionDecisionRule(event.exceptionDecision),
          ]}
        />
      )}
      {event.exceptionReasonCode !== null && (
        <WrittenText type="supporting" color="secondary">
          Reason: <bdi>{riskAcceptanceReasons[event.exceptionReasonCode].label}</bdi>
          {event.exceptionReason !== null && (
            <>{" · "}<bdi>{event.exceptionReason}</bdi></>
          )}
        </WrittenText>
      )}
      {event.exceptionReasonCode === null && event.exceptionReason !== null && (
        <ActivityText label="Reason" value={event.exceptionReason} supporting />
      )}
      {event.riskAcceptance !== null && (
        <InlineFacts
          items={event.kind === "risk_acceptance_proposed" || event.kind === "risk_acceptance_withdrawn" ? [
            <>Reason: <bdi>{riskAcceptanceReasons[event.riskAcceptance.reasonCode].label}</bdi></>,
            event.kind === "risk_acceptance_proposed" && <>Requested review on <DateText value={event.riskAcceptance.reviewOn} /></>,
          ] : [
            <>Proposed by <bdi>{personInSentence(event.riskAcceptance.proposedBy)}</bdi></>,
            riskDecisionRule(event.kind, event.riskAcceptance.singleOperator),
            event.kind === "risk_acceptance_approved" && <>Review on <DateText value={event.riskAcceptance.reviewOn} /></>,
          ]}
        />
      )}
      {ids.length > 0 && (
        <InlineRow>
          {ids.map(({ field, label, value, missingRecord }) => isNumberedId(field, value)
            ? (
              <WrittenText key={field} type="supporting" color="secondary">
                {numberedIdContent(field, label, value, missingRecord)}
              </WrittenText>
            )
            : <ActivityId key={field} label={label} value={value} missingRecord={missingRecord} />)}
        </InlineRow>
      )}
      {event.accessEndsOn !== null && (
        <Text type="supporting" color="secondary">
          {isOpenEnded(event.accessEndsOn) ? NO_END_DATE : <>Access until <DateText value={event.accessEndsOn} /></>}
        </Text>
      )}
      {event.riskLifecycleReason !== null && (
        <ActivityText label="Reason" value={event.riskLifecycleReason} supporting />
      )}
      {event.accessChangeReason !== null && (
        <ActivityText label="Reason" value={event.accessChangeReason} supporting />
      )}
      {event.lifecycleEvent === null && event.retentionDueAt !== null && (
        <Text type="supporting" color="secondary" hasTabularNumbers>
          Retention due <DateText value={event.retentionDueAt} />
        </Text>
      )}
      {showExpandableDetails && <ExpandableEventDetails event={event} />}
    </TightStack>
  );
}

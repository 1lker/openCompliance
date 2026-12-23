import { formatCount } from "../ui/format";
import { translate } from "../i18n/activity-tokens";
import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { createContext, Fragment, useContext, type ReactNode } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceReasons } from "../risk-register/acceptance";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { isOpenEnded } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { FoldedRows, InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import { dueDateChanged } from "./controlEventLabels";
import {
  changedValue,
  eventPerson,
  namesAffectedMember,
  exceptionDecisionRule,
  formatThrottleWindow,
  idTargets,
  namedTargetsOnce,
  numberedTargets,
  oidcPolicySummary,
  restoreDrillSummary,
  personChangeLines,
  responsibilitySummary,
  riskDecisionRule,
  settingStateText,
  signInThrottleSummary,
  withNumber,
  type NamedTarget,
} from "./eventLabels";
import { isChangeEventKind, isProcessingEventKind, recordLinkFor } from "./recordLinks";
import {
  reviewerEventKinds,
  scopeEntryEvents,
  timedRosterDecisionLabels,
  type ActivityEvent,
  type TimedRosterDecisionRecord,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";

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
      content: <>{translate("administratorPrefix")} <bdi>{fields.administrator}</bdi></>,
    });
  }
  if (fields.decision !== null) {
    facts.push({
      key: `${prefix}-decision`,
      content: <>{translate("decisionPrefix")} <bdi>{timedRosterDecisionLabels[fields.decision]}</bdi></>,
      supporting: true,
    });
  }
  if (fields.expiresOn !== null) {
    facts.push({
      key: `${prefix}-expiry`,
      content: <>{translate("excludedUntil")} <DateText value={fields.expiresOn} /></>,
      supporting: true,
    });
  }
  if (fields.reason !== null) {
    facts.push({
      key: `${prefix}-reason`,
      content: <>{translate("reasonPrefix")} <bdi>{fields.reason}</bdi></>,
      supporting: true,
    });
  }
}

function TimedRosterDetails({ fields }: { fields: TimedRosterFields }) {
  return (
    <>
      {fields.administrator !== null && (
        <ActivityText label={translate("administrator")} value={fields.administrator} />
      )}
      {(fields.decision !== null || fields.expiresOn !== null) && (
        <InlineFacts
          items={[
            fields.decision !== null && (
              <>{translate("decisionPrefix")} <bdi>{timedRosterDecisionLabels[fields.decision]}</bdi></>
            ),
            fields.expiresOn !== null && (
              <>{translate("excludedUntil")} <DateText value={fields.expiresOn} /></>
            ),
          ]}
        />
      )}
      {fields.reason !== null && (
        <ActivityText label={translate("reason")} value={fields.reason} supporting />
      )}
    </>
  );
}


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
    ? <>{label}: <bdi>{formatCount(Number(value))}</bdi></>
    : <>{label} <bdi>{value}</bdi></>;
  return missingRecord ? <>{base}{" · "}{translate("noLongerExists")}</> : base;
}

function registerFallbackLink(event: ActivityEvent): { href: string; label: string } | null {
  if (isChangeEventKind(event.kind)) {
    const link = recordLinkFor("change", null, event);
    return link ? { href: link.href, label: translate("changeRecords") } : null;
  }
  if (isProcessingEventKind(event.kind)) {
    const link = recordLinkFor("processing", null, event);
    return link ? { href: link.href, label: translate("processingActivities") } : null;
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
    const supporting = [relationship, member === selfMemberId ? translate("you") : undefined]
      .filter(Boolean);
    return (
      <>
        <bdi>{translate("unknownMember")}</bdi>
        {supporting.length > 0 && (
          <Text type="supporting" color="secondary">{" · "}{supporting.join(" · ")}</Text>
        )}
      </>
    );
  }
  const displayName = member.displayName.trim();
  const supporting = [
    relationship,
    member.id === selfMemberId ? translate("you") : undefined,
    member.active === false ? translate("inactive") : null,
    !displayName ? member.id : null,
  ].filter(Boolean);
  return (
    <>
      <bdi>{displayName || translate("unnamed")}</bdi>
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
        <Text type="supporting" color="secondary">{"· "}{translate("noLongerExists")}</Text>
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
  return showLink ? <TextLink href={target.link!.href}>{inner}</TextLink> : inner;
}

/** A line of recorded text, with a link when the target record exists in the workspace. */
function ActivityNamedTarget({ target, omitLinkHref }: { target: NamedTarget; omitLinkHref?: string | null }) {
  const { label, value, supporting = false, link } = target;
  const content = renderNamedTargetValue(target, omitLinkHref);
  if ((label === value && link) || target.isKindSaid) {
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
  const supportingTargets = named.filter((target) => target.supporting && target.label !== translate("reason"));
  const reasonTargets = named.filter((target) => target.supporting && target.label === translate("reason"));
  const supportingItems: ReactNode[] = supportingTargets.map((target, index) => (
    <Fragment key={`sup-${index}`}>
      {target.label}: {renderNamedTargetValue(target, omitLinkHref)}
    </Fragment>
  ));
  if (retentionDueAt !== null) {
    supportingItems.push(
      <Fragment key="retention-due">
        {translate("retentionDue")} <DateText value={retentionDueAt} />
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
              {(target.label === target.value && target.link) || target.isKindSaid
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
    translate("settingChange", { before: settingStateText(event.testSettingBefore), after: settingStateText(event.testSettingAfter) }),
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
          ? <TextLink key={index} href={testLink.href}><bdi>{part}</bdi></TextLink>
          : <bdi key={index}>{part}</bdi>
      ))}
    />
  );
}

/** Expandable structured details folded behind `FoldedRows` for events with rich change metadata. */
function ExpandableEventDetails({ event }: { event: ActivityEvent }) {
  const lines: Array<{ key: string; label: string; value: ReactNode }> = [];
  if (event.testSettingBefore !== null && event.testSettingAfter !== null) {
    if (event.testSettingLabel) lines.push({ key: "setting", label: translate("setting"), value: event.testSettingLabel });
    lines.push({ key: "before", label: translate("previousValue"), value: settingStateText(event.testSettingBefore) });
    lines.push({ key: "after", label: translate("newValue"), value: settingStateText(event.testSettingAfter) });
  }
  if (event.signInThrottle !== null) {
    lines.push({
      key: "scope",
      label: translate("scope"),
      value: event.signInThrottle.scope === "member" ? translate("member") : translate("source"),
    });
    lines.push({ key: "attempts", label: translate("failedAttempts"), value: formatCount(event.signInThrottle.attempts) });
    lines.push({ key: "window", label: translate("window"), value: formatThrottleWindow(event.signInThrottle.windowSeconds) });
    if (event.signInThrottle.source) {
      lines.push({
        key: "source",
        label: translate("source"),
        value: <MachineText as="span" type="supporting" color="secondary">{event.signInThrottle.source}</MachineText>,
      });
    }
  }
  if (event.restoreDrill !== null) {
    lines.push({
      key: "drill-verified",
      label: translate("verification"),
      value: event.restoreDrill.verifyRecoveryPassed ? translate("passed") : translate("failed"),
    });
    const duration = event.restoreDrill.durationSeconds;
    lines.push({
      key: "drill-duration",
      label: translate("duration"),
      value: translate("seconds", { count: duration, total: formatCount(duration) }),
    });
    lines.push({
      key: "drill-digest",
      label: translate("backupDigest"),
      value: <Identifier value={event.restoreDrill.sourceBackupDigest} label={translate("backupDigestLower")} />,
    });
    if (event.restoreDrill.notes) {
      lines.push({ key: "drill-notes", label: translate("notes"), value: event.restoreDrill.notes });
    }
  }
  if (lines.length === 0) return null;
  return (
    <FoldedRows label={translate("details")}>
      <TightStack>
        {lines.map(({ key, label, value }) => (
          <WrittenText key={key} color="secondary">
            {label}: {value}
          </WrittenText>
        ))}
      </TightStack>
    </FoldedRows>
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
    ? withNumber(event.controlTitle!, translate("revisionLower"), event.controlRevision)
    : null;
  const showControlLink = controlLink !== null && controlLink.href !== omitLinkHref;
  const controlNode = controlLabel ? (
    showControlLink
      ? <TextLink href={controlLink.href}><bdi>{controlLabel}</bdi></TextLink>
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
        content: <Trans ns="activity-tokens" i18nKey="dueChanged" components={{
          previous: <DateText value={event.previousDueOn!} />,
          current: <DateText value={event.dueOn!} />,
        }} />,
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
        content: numberedIdContent("controlRevision", translate("revision"), String(event.controlRevision)),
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
        <ActivityId label={translate("control")} value={missingControlId} missingRecord />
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
            hasDates && <Trans ns="activity-tokens" i18nKey="dueChanged" components={{
              previous: <DateText value={event.previousDueOn!} />,
              current: <DateText value={event.dueOn!} />,
            }} />,
            controlNode,
          ]}
        />
      )}
      {missingControlId !== null && (
        <InlineRow>
          <ActivityId label={translate("control")} value={missingControlId} missingRecord />
          {event.controlRevision !== null && (
            <WrittenText color="secondary">
              {numberedIdContent("controlRevision", translate("revision"), String(event.controlRevision))}
            </WrittenText>
          )}
        </InlineRow>
      )}
      {event.dueChangeReason !== null && (
        <WrittenText color="secondary"><bdi>{event.dueChangeReason}</bdi></WrittenText>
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
      ? <TextLink href={entryLink.href}><bdi>{event.scopeEntryName!}</bdi></TextLink>
      : <bdi>{event.scopeEntryName!}</bdi>
  ) : null;

  if (compact) {
    const preFacts: CompactFact[] = [];
    if (entryNode) {
      preFacts.push({ key: "entry", content: <>{translate("scopeEntryPrefix")} {entryNode}</> });
    }
    if (hasDates) {
      preFacts.push({
        key: "dates",
        content: <Trans ns="activity-tokens" i18nKey="scopeChanged" components={{
          previous: <DateText value={event.previousInScopeFrom!} />,
          current: <DateText value={event.inScopeFrom!} />,
        }} />,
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
        <ActivityId label={translate("scopeEntry")} value={missingEntryId} missingRecord />
        {postFacts.length > 0 && <CompactFacts facts={postFacts} />}
      </InlineRow>
    );
  }
  return (
    <TightStack>
      {entryNode && <WrittenText>{translate("scopeEntryPrefix")} {entryNode}</WrittenText>}
      {missingEntryId !== null && (
        <ActivityId label={translate("scopeEntry")} value={missingEntryId} missingRecord />
      )}
      {hasDates && (
        <WrittenText color="secondary">
          <Trans ns="activity-tokens" i18nKey="scopeChanged" components={{
              previous: <DateText value={event.previousInScopeFrom!} />,
              current: <DateText value={event.inScopeFrom!} />,
            }} />
        </WrittenText>
      )}
      {event.scopeFirstDayReason !== null && (
        <ActivityText label={translate("reason")} value={event.scopeFirstDayReason} supporting />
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
  const { t } = useTranslation("activity-tokens");
  if (event.kind === dueDateChanged) {
    return <DueDateChangeDetails event={event} empty={empty} compact={compact} omitLinkHref={omitLinkHref} />;
  }
  if (scopeEntryEvents.has(event.kind)) {
    return <ScopeFirstDayChangeDetails event={event} empty={empty} compact={compact} omitLinkHref={omitLinkHref} />;
  }

  const phase = event.auditPhaseChange;
  const named = namedTargetsOnce(event);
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
  const responsibilityText = responsibilitySummary(event);
  const personLines = personChangeLines(event);
  const changed = changedValue(event);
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
    || responsibilityText !== null
    || namesAffectedMember(event)
    || personLines.length > 0
    || changed !== null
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
            : <TextLink href={fallbackLink.href}>{fallbackLink.label}</TextLink>}
        </WrittenText>
      );
    }
    return <>{empty}</>;
  }

  // Keep each date comparison on its own line, even in a stacked row.
  if (compact && !phase) {
    const primaryFacts: CompactFact[] = [];
    if (fallbackLink) {
      primaryFacts.push({
        key: "register-fallback",
        content: fallbackLink.href === omitLinkHref
          ? <bdi>{fallbackLink.label}</bdi>
          : <TextLink href={fallbackLink.href}>{fallbackLink.label}</TextLink>,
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
            ? <TextLink href={testLink.href}><bdi>{part}</bdi></TextLink>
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
    if (responsibilityText !== null) {
      primaryFacts.push({ key: "responsibility", content: <bdi>{responsibilityText}</bdi> });
    }
    if (changed !== null) primaryFacts.push({ key: "changed", content: <>{changed.label}: <bdi>{changed.value}</bdi></> });
    for (const line of personLines) primaryFacts.push({ key: `person-${line}`, content: <bdi>{line}</bdi> });
    const orderedNamed = event.lifecycleEvent !== null
      ? [
          ...named.filter((target) => !target.supporting),
          ...named.filter((target) => target.supporting && target.label !== t("reason")),
          ...named.filter((target) => target.supporting && target.label === t("reason")),
        ]
      : [
          ...named.filter((target) => !target.supporting),
          ...named.filter((target) => target.supporting),
        ];
    for (const [index, target] of orderedNamed.entries()) {
      const valueNode = renderNamedTargetValue(target, omitLinkHref);
      primaryFacts.push({
        key: `named-${index}`,
        content: (target.label === target.value && target.link) || target.isKindSaid ? valueNode : <>{target.label}: {valueNode}</>,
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
            {t("repositoryPrefix")}{" "}
            <MachineText as="span">
              <bdi><BreakAtSeparators value={event.githubRepositoryName} /></bdi>
            </MachineText>
          </>
        ),
      });
    }

    const peopleTargets: Array<{ key: string; member: PersonRecord | string; relationship: string }> = [];
    if (namesAffectedMember(event)) {
      peopleTargets.push({ key: "member", member: eventPerson(event.member, event.memberId), relationship: t("member") });
    }
    if (event.previousMemberId !== null) {
      peopleTargets.push({
        key: "previous",
        member: eventPerson(event.previousMember, event.previousMemberId),
        relationship: t("switchedFrom"),
      });
    }
    if (hasReviewer) {
      peopleTargets.push({
        key: "reviewer",
        member: eventPerson(event.reviewer, event.auditItemId!),
        relationship: t("reviewer"),
      });
    }

    if (event.exceptionDecision !== null) {
      primaryFacts.push({
        key: "exc-proposer",
        content: <>{t("proposedBy")} <bdi>{personInSentence(event.exceptionDecision.proposedBy)}</bdi></>,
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
        content: <>{t("reasonPrefix")} <bdi>{riskAcceptanceReasons[event.exceptionReasonCode].label}</bdi></>,
        supporting: true,
      });
    }
    if (event.exceptionReason !== null) {
      primaryFacts.push({
        key: "exc-reason",
        content: event.exceptionReasonCode !== null
          ? <bdi>{event.exceptionReason}</bdi>
          : <>{t("reasonPrefix")} <bdi>{event.exceptionReason}</bdi></>,
        supporting: true,
      });
    }
    if (event.riskAcceptance !== null) {
      if (event.kind === "risk_acceptance_proposed" || event.kind === "risk_acceptance_withdrawn") {
        primaryFacts.push({
          key: "risk-reason",
          content: <>{t("reasonPrefix")} <bdi>{riskAcceptanceReasons[event.riskAcceptance.reasonCode].label}</bdi></>,
          supporting: true,
        });
        if (event.kind === "risk_acceptance_proposed") {
          primaryFacts.push({
            key: "risk-review",
            content: <>{t("requestedReviewOn")} <DateText value={event.riskAcceptance.reviewOn} /></>,
            supporting: true,
          });
        }
      } else {
        primaryFacts.push({
          key: "risk-proposer",
          content: <>{t("proposedBy")} <bdi>{personInSentence(event.riskAcceptance.proposedBy)}</bdi></>,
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
            content: <>{t("reviewOn")} <DateText value={event.riskAcceptance.reviewOn} /></>,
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
          ? t("noEnd")
          : <>{t("accessUntil")} <DateText value={event.accessEndsOn} /></>,
        supporting: true,
      });
    }
    if (event.riskLifecycleReason !== null) {
      trailingFacts.push({
        key: "risk-lifecycle-reason",
        content: <>{t("reasonPrefix")} <bdi>{event.riskLifecycleReason}</bdi></>,
        supporting: true,
      });
    }
    if (event.accessChangeReason !== null) {
      trailingFacts.push({
        key: "access-reason",
        content: <>{t("reasonPrefix")} <bdi>{event.accessChangeReason}</bdi></>,
        supporting: true,
      });
    }
    if (event.retentionDueAt !== null) {
      trailingFacts.push({
        key: "retention-due",
        content: <>{t("retentionDue")} <DateText value={event.retentionDueAt} /></>,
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
      {responsibilityText !== null && <WrittenText><bdi>{responsibilityText}</bdi></WrittenText>}
      {changed !== null && <ActivityText label={changed.label} value={changed.value} />}
      {personLines.map((line) => <WrittenText key={line}><bdi>{line}</bdi></WrittenText>)}
      {fallbackLink && (
        <WrittenText>
          {fallbackLink.href === omitLinkHref
            ? fallbackLink.label
            : <TextLink href={fallbackLink.href}>{fallbackLink.label}</TextLink>}
        </WrittenText>
      )}
      {event.lifecycleEvent !== null ? (
        <LifecycleNamedTargets named={named} retentionDueAt={event.retentionDueAt} omitLinkHref={omitLinkHref} />
      ) : named.map((target, index) => (
        <ActivityNamedTarget key={`${target.label}-${index}`} target={target} omitLinkHref={omitLinkHref} />
      ))}
      {feedbackItemTitle !== null && (
        <WrittenText color="secondary"><bdi>{feedbackItemTitle}</bdi></WrittenText>
      )}
      <TimedRosterDetails fields={oktaRoster} />
      <TimedRosterDetails fields={entraRoster} />
      {event.githubRepositoryName !== null && (
        <Text>
          {t("repositoryPrefix")}{" "}
          <MachineText as="span">
            <bdi><BreakAtSeparators value={event.githubRepositoryName} /></bdi>
          </MachineText>
        </Text>
      )}
      {namesAffectedMember(event) && renderPerson(eventPerson(event.member, event.memberId), t("member"))}
      {event.previousMemberId !== null && renderPerson(eventPerson(event.previousMember, event.previousMemberId), t("switchedFrom"))}
      {hasReviewer && renderPerson(eventPerson(event.reviewer, event.auditItemId!), t("reviewer"))}
      {event.exceptionDecision !== null && (
        <InlineFacts
          items={[
            <>{t("proposedBy")} <bdi>{personInSentence(event.exceptionDecision.proposedBy)}</bdi></>,
            exceptionDecisionRule(event.exceptionDecision),
          ]}
        />
      )}
      {event.exceptionReasonCode !== null && (
        <WrittenText color="secondary">
          {t("reasonPrefix")} <bdi>{riskAcceptanceReasons[event.exceptionReasonCode].label}</bdi>
          {event.exceptionReason !== null && (
            <>{" · "}<bdi>{event.exceptionReason}</bdi></>
          )}
        </WrittenText>
      )}
      {event.exceptionReasonCode === null && event.exceptionReason !== null && (
        <ActivityText label={t("reason")} value={event.exceptionReason} supporting />
      )}
      {event.riskAcceptance !== null && (
        <InlineFacts
          items={event.kind === "risk_acceptance_proposed" || event.kind === "risk_acceptance_withdrawn" ? [
            <>{t("reasonPrefix")} <bdi>{riskAcceptanceReasons[event.riskAcceptance.reasonCode].label}</bdi></>,
            event.kind === "risk_acceptance_proposed" && <>{t("requestedReviewOn")} <DateText value={event.riskAcceptance.reviewOn} /></>,
          ] : [
            <>{t("proposedBy")} <bdi>{personInSentence(event.riskAcceptance.proposedBy)}</bdi></>,
            riskDecisionRule(event.kind, event.riskAcceptance.singleOperator),
            event.kind === "risk_acceptance_approved" && <>{t("reviewOn")} <DateText value={event.riskAcceptance.reviewOn} /></>,
          ]}
        />
      )}
      {ids.length > 0 && (
        <InlineRow>
          {ids.map(({ field, label, value, missingRecord }) => isNumberedId(field, value)
            ? (
              <WrittenText key={field} color="secondary">
                {numberedIdContent(field, label, value, missingRecord)}
              </WrittenText>
            )
            : <ActivityId key={field} label={label} value={value} missingRecord={missingRecord} />)}
        </InlineRow>
      )}
      {phase && phase.previousStartsOn !== phase.startsOn && (
        <Text type="supporting" color="secondary">
          <Trans ns="activity-tokens" i18nKey="phaseStart" components={{
            previous: <DateText value={phase.previousStartsOn} />,
            current: <DateText value={phase.startsOn} />,
          }} />
        </Text>
      )}
      {phase && phase.previousEndsOn !== phase.endsOn && (
        <Text type="supporting" color="secondary">
          <Trans ns="activity-tokens" i18nKey="phaseEnd" components={{
            previous: <DateText value={phase.previousEndsOn} />,
            current: <DateText value={phase.endsOn} />,
          }} />
        </Text>
      )}
      {event.accessEndsOn !== null && (
        <Text type="supporting" color="secondary">
          {isOpenEnded(event.accessEndsOn) ? t("noEnd") : <>{t("accessUntil")} <DateText value={event.accessEndsOn} /></>}
        </Text>
      )}
      {event.riskLifecycleReason !== null && (
        <ActivityText label={t("reason")} value={event.riskLifecycleReason} supporting />
      )}
      {event.accessChangeReason !== null && (
        <ActivityText label={t("reason")} value={event.accessChangeReason} supporting />
      )}
      {event.lifecycleEvent === null && event.retentionDueAt !== null && (
        <Text type="supporting" color="secondary" hasTabularNumbers>
          {t("retentionDue")} <DateText value={event.retentionDueAt} />
        </Text>
      )}
      {showExpandableDetails && <ExpandableEventDetails event={event} />}
    </TightStack>
  );
}

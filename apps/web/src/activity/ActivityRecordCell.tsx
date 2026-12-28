import { formatCount } from "../ui/format";
import { translate } from "../i18n/activity-tokens";
import { testTitle } from "../i18n/testTitles";
import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type ReactNode } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceReasons } from "../risk-register/acceptance";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { isOpenEnded } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import { dueDateChanged } from "./controlEventLabels";
import {
  areasChangeText,
  changedValue,
  eventPerson,
  namesAffectedMember,
  exceptionDecisionRule,
  idTargets,
  namedTargetsOnce,
  numberedTargets,
  oidcPolicySummary,
  restoreDrillSummary,
  personChangeLines,
  linkedEvidenceText,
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
 * copyable machine identifiers, avoiding oversized copy buttons beside short numbers.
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

/** A record the server could not name shows its identifier with a copy button (DESIGN.md "Identifiers"). */
function ActivityId({ label, value, missingRecord = false }: { label: string; value: string; missingRecord?: boolean }) {
  return (
    <InlineRow>
      <Text type="supporting" color="secondary">{label}</Text>
      <Identifier value={value} label={label.toLowerCase()} />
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

/** Three lines for retention, redaction, and withdrawal lifecycle events: primary target, supporting metadata, and reason. */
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

/** A line of recorded text, wrapping without overflowing. */
function ActivityText({ label, value, supporting = false }: { label: string; value: string; supporting?: boolean }) {
  return (
    <WrittenText type={supporting ? "supporting" : undefined} color={supporting ? "secondary" : undefined}>
      {label}: <bdi>{value}</bdi>
    </WrittenText>
  );
}

/** Who had linked the evidence that was unlinked or confirmed, and when. */
export function LinkedEvidenceSource({ event }: { event: ActivityEvent }) {
  if (!event.linkedEvidence?.linkedAt) return null;
  const { linkedAt, linkedBy } = event.linkedEvidence;
  return (
    <Text type="supporting" color="secondary">
      <Trans ns="controls-frameworks" i18nKey="evidenceLinkedOnBy"
        components={{ date: <DateText value={linkedAt} />, person: <bdi>{linkedBy?.displayName.trim() || translate("unnamed")}</bdi> }} />
    </Text>
  );
}

function settingParts(event: ActivityEvent): string[] | null {
  if (event.testSettingBefore === null || event.testSettingAfter === null) return null;
  return [
    event.testTitle === null ? null : testTitle(event.testTitle),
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
        index === 0 && showTestLink && event.testTitle !== null
          ? <TextLink key={index} href={testLink.href}><bdi>{part}</bdi></TextLink>
          : <bdi key={index}>{part}</bdi>
      ))}
    />
  );
}

function DueDateChangeDetails({
  event,
  empty,
  omitLinkHref,
}: {
  event: ActivityEvent;
  empty: ReactNode;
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
  omitLinkHref,
}: {
  event: ActivityEvent;
  empty: ReactNode;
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
 * The record and supporting details an activity event concerns, in the event's peek. Renders `empty` when an event
 * applies to the workspace as a whole and carries no narrower record or detail.
 */
export function ActivityRecordDetails({
  event,
  renderPerson,
  empty = null,
  omitLinkHref = null,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
  empty?: ReactNode;
  /** Suppresses inline links to this URL when an enclosing peek already provides the same link in its footer. */
  omitLinkHref?: string | null;
}) {
  const { t } = useTranslation("activity-tokens");
  if (event.kind === dueDateChanged) {
    return <DueDateChangeDetails event={event} empty={empty} omitLinkHref={omitLinkHref} />;
  }
  if (scopeEntryEvents.has(event.kind)) {
    return <ScopeFirstDayChangeDetails event={event} empty={empty} omitLinkHref={omitLinkHref} />;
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
  const evidenceText = linkedEvidenceText(event);
  const personLines = personChangeLines(event);
  const areasText = areasChangeText(event);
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
    || evidenceText !== null
    || namesAffectedMember(event)
    || personLines.length > 0
    || changed !== null
    || areasText !== null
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

  return (
    <TightStack>
      <SettingChange event={event} omitLinkHref={omitLinkHref} />
      {throttleText !== null && <WrittenText><bdi>{throttleText}</bdi></WrittenText>}
      {oidcText !== null && <WrittenText color="secondary"><bdi>{oidcText}</bdi></WrittenText>}
      {drillText !== null && <WrittenText><bdi>{drillText}</bdi></WrittenText>}
      {responsibilityText !== null && <WrittenText><bdi>{responsibilityText}</bdi></WrittenText>}
      {evidenceText !== null && <WrittenText><bdi>{evidenceText}</bdi></WrittenText>}
      <LinkedEvidenceSource event={event} />
      {changed !== null && <ActivityText label={changed.label} value={changed.value} />}
      {areasText !== null && <WrittenText>{areasText}</WrittenText>}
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
    </TightStack>
  );
}

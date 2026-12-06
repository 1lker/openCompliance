import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceReasons } from "../risk-register/acceptance";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { controlEventLabels, dueDateChanged } from "./controlEventLabels";
import {
  auditStatementRead,
  checkExceptionEventLabels,
  documentEventLabels,
  exampleRoleSwitched,
  policyEventLabels,
  reportFileDownloaded,
  reviewerEventKinds,
  riskAcceptanceEventLabels,
  statementExported,
  type ActivityEvent,
  type ApiTokenRefusal,
  type ExceptionDecisionDetail,
  type GoogleRosterDecisionRecord,
} from "./transport";
import { stateValueText, type SettingState } from "../test-catalog/settings";
import { useMemberPeople } from "../people/useMemberPeople";
import { useWorkspaceActivity } from "./useWorkspaceActivity";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { vendorReadEventLabels } from "./vendorEventLabels";

const labels = new Map([
  ...controlEventLabels,
  ...checkExceptionEventLabels,
  ...riskAcceptanceEventLabels,
  ...policyEventLabels,
  ...documentEventLabels,
  ...vendorReadEventLabels,
  ["access_issued", "Access granted"],
  ["access_revoked", "Access revoked"],
  ["api_token_created", "API token created"],
  ["api_token_revoked", "API token revoked"],
  ["api_token_refused", "API token refused"],
  ["api_token_status_read", "Status read with an API token"],
  ["test_setting_changed", "Test setting changed"],
  ["api_token_result_pushed", "Self-reported result pushed with an API token"],
  ["custom_rule_created", "Custom rule defined"],
  ["aws_schedule_configured", "AWS schedule updated"],
  ["azure_schedule_configured", "Azure schedule updated"],
  ["entra_schedule_configured", "Microsoft Entra ID schedule updated"],
  ["member_added", "Member added"],
  ["member_role_changed", "Member role changed"],
  [statementExported, "Statement exported"],
  [auditStatementRead, "Pinned statement viewed"],
  ["audit_github_window_sample_pinned", "Audit collection window pinned"],
  ["audit_check_read", "Pinned check viewed"],
  ["audit_engagement_created", "Audit engagement created"],
  ["audit_engagement_assurance_set", "Audit type and scope stated"],
  ["audit_engagement_evidence_added", "Evidence added to an audit engagement"],
  ["audit_engagement_read", "Audit engagement viewed"],
  ["audit_engagement_revoked", "Audit engagement revoked"],
  ["audit_reviewer_invited", "Reviewer invited to an audit engagement"],
  ["audit_reviewer_removed", "Reviewer removed from an audit engagement"],
  ["audit_engagement_released", "Audit engagement released to the audit team"],
  ["audit_access_extended", "Audit team access extended"],
  ["audit_engagement_completed", "Audit engagement completed"],
  ["audit_engagement_reopened", "Audit engagement reopened"],
  ["audit_feedback_read", "Audit feedback viewed"],
  ["audit_feedback_recorded", "Audit feedback recorded"],
  ["audit_handoff_exported", "Audit handoff exported"],
  ["handoff_signing_key_created", "Handoff signing key created"],
  ["handoff_signing_key_rotated", "Handoff signing key rotated"],
  ["audit_manual_evidence_read", "Pinned manual evidence viewed"],
  ["audit_report_read", "Pinned external report viewed"],
  ["evidence_exported", "Evidence exported"],
  ["evidence_read", "Evidence viewed"],
  ["external_finding_created", "External finding created"],
  ["external_finding_read", "External finding viewed"],
  ["external_report_recorded", "External report recorded"],
  [reportFileDownloaded, "External report file downloaded"],
  ["email_domain_added", "Email domain added"],
  ["email_domain_removed", "Email domain removed"],
  ["email_domain_schedule_changed", "Email domain schedule updated"],
  ["github_evidence_captured", "GitHub evidence captured"],
  ["github_remediation_assigned", "GitHub remediation assigned"],
  ["github_remediation_verified", "GitHub remediation verified"],
  ["github_repository_out_of_scope", "GitHub repository marked out of scope"],
  ["github_repository_selected", "GitHub repository selected"],
  ["github_schedule_configured", "GitHub schedule updated"],
  ["github_window_collected", "GitHub collection window recorded"],
  ["google_cloud_schedule_configured", "Google Cloud schedule updated"],
  ["google_roster_changed", "Google Workspace roster decision recorded"],
  ["google_schedule_configured", "Google Workspace schedule updated"],
  ["google_workspace_collected", "Google Workspace collection recorded"],
  ["google_workspace_consented", "Google Workspace access approved"],
  ["google_workspace_disconnected", "Google Workspace disconnected"],
  ["oidc_identity_linked", "Identity linked"],
  ["okta_collected", "Okta check run"],
  ["okta_roster_changed", "Okta roster decision recorded"],
  ["okta_schedule_configured", "Okta schedule updated"],
  ["rippling_collected", "Rippling check run"],
  ["rippling_schedule_configured", "Rippling schedule updated"],
  ["review_disposition_recorded", "Review disposition recorded"],
  ["review_follow_up_opened", "Review follow-up opened"],
  ["review_follow_up_responded", "Review follow-up response recorded"],
  ["review_follow_up_resolved", "Review follow-up resolved"],
  ["review_read", "Check review viewed"],
  ["signed_in", "Signed in"],
  ["signed_out", "Signed out"],
  [exampleRoleSwitched, "Example role switched"],
]);

const targets = [
  ["Check", "checkId"],
  ["External finding", "externalFindingId"],
  ["Audit engagement", "auditEngagementId"],
  ["Audit item", "auditItemId"],
  ["Control", "controlId"],
  ["Revision", "controlRevision"],
  ["Statement", "applicabilityStatementId"],
  ["Policy", "policyId"],
  ["Revision", "policyRevision"],
  ["Document", "documentId"],
  ["Version", "documentVersion"],
  ["Report file", "reportFileId"],
] as const;

/** Revision and version numbers are read as numbers, not copied as identifiers. */
const numbered: ReadonlySet<string> = new Set(["controlRevision", "policyRevision", "documentVersion"]);

function ActivityId({ label, value }: { label: string; value: string }) {
  return (
    <HStack gap={1} vAlign="center">
      <Text type="supporting">{label}</Text>
      <Identifier value={value} label={label.toLowerCase()} />
    </HStack>
  );
}

/** Engagement changes whose item is the recorded change; audit team events (`reviewerEventKinds`) name the reviewer, and vendor reads the vendor. */
const changeRecordEvents: ReadonlySet<string> = new Set(["audit_access_extended", "audit_engagement_reopened", "audit_engagement_assurance_set"]);
const rosterDecision = "google_roster_changed";
const rosterDecisionLabels: Record<GoogleRosterDecisionRecord, string> = {
  added: "Added to the roster",
  removed: "Removed from the roster",
  excluded: "Excluded from the checked population",
  returned: "Returned to the roster",
};

const apiTokenRefusalLabels: Record<ApiTokenRefusal, string> = {
  expired: "The token had expired",
  revoked: "The token had been revoked",
  out_of_scope: "The route is outside the token's scopes",
};

/** A line of recorded text, on its own line so a long name or reason wraps. */
function ActivityText({ label, value }: { label: string; value: string }) {
  return <Text type="supporting">{label}: <bdi>{value}</bdi></Text>;
}

/** The records an event is about, by the title or name the server sent. */
function namedTargets(event: ActivityEvent) {
  const named: Array<{ label: string; value: string }> = [];
  if (event.auditEngagementId !== null && event.auditEngagementTitle !== null) {
    named.push({ label: "Audit engagement", value: event.auditEngagementTitle });
  }
  if (vendorReadEventLabels.has(event.kind) && event.vendorName !== null) {
    named.push({ label: "Vendor", value: event.vendorName });
  }
  if (event.kind === rosterDecision && event.googleAdministrator !== null) {
    named.push({ label: "Administrator", value: event.googleAdministrator });
  }
  if (event.kind === rosterDecision && event.googleRosterDecision !== null) {
    named.push({ label: "Decision", value: rosterDecisionLabels[event.googleRosterDecision] });
  }
  if (event.kind === rosterDecision && event.googleRosterReason !== null) {
    named.push({ label: "Reason", value: event.googleRosterReason });
  }
  // A pushed result's check carries its rule's title, so the rule names it once.
  if (event.checkTitle !== null && event.customRuleTitle === null) named.push({ label: "Check", value: event.checkTitle });
  if (event.externalFindingTitle !== null) named.push({ label: "External finding", value: event.externalFindingTitle });
  if (event.riskTitle !== null) named.push({ label: "Risk", value: event.riskTitle });
  if (event.riskAcceptance !== null && event.kind === "risk_acceptance_proposed") {
    named.push({ label: "Reason", value: riskAcceptanceReasons[event.riskAcceptance.reasonCode].label });
  }
  if (event.evidenceRequestPrompt !== null) named.push({ label: "Evidence request", value: event.evidenceRequestPrompt });
  if (event.controlTitle !== null) {
    named.push({ label: "Control", value: withNumber(event.controlTitle, "revision", event.controlRevision) });
  }
  if (event.policyTitle !== null) {
    named.push({ label: "Policy", value: withNumber(event.policyTitle, "revision", event.policyRevision) });
  }
  if (event.documentTitle !== null) {
    named.push({ label: "Document", value: withNumber(event.documentTitle, "version", event.documentVersion) });
  }
  if (event.statementTitle !== null) named.push({ label: "Statement", value: event.statementTitle });
  if (event.customRuleTitle !== null) named.push({ label: "Custom rule", value: event.customRuleTitle });
  if (event.apiTokenName !== null) named.push({ label: "API token", value: event.apiTokenName });
  if (event.apiTokenRefusal !== null) named.push({ label: "Reason", value: apiTokenRefusalLabels[event.apiTokenRefusal] });
  return named;
}

/** A test setting's state as a change names it: the value, marked when it is the published default. */
function settingStateText(state: SettingState): string {
  return state.state === "default" ? `${stateValueText(state)} (default)` : stateValueText(state);
}

/** A test setting change on one line: the test, the setting, and its value before and after. */
function SettingChange({ event }: { event: ActivityEvent }) {
  if (event.testSettingBefore === null || event.testSettingAfter === null) return null;
  const parts = [
    event.testTitle,
    event.testSettingLabel,
    `${settingStateText(event.testSettingBefore)} → ${settingStateText(event.testSettingAfter)}`,
  ].filter((part): part is string => part !== null);
  return <Text type="body">{parts.map((part, index) => <Fragment key={index}>{index > 0 && " · "}<bdi>{part}</bdi></Fragment>)}</Text>;
}

/** The custom rule and the API token of one pushed result read as a single supporting line. */
const scriptLabels: ReadonlySet<string> = new Set(["Custom rule", "API token"]);

function targetLines(named: ReturnType<typeof namedTargets>) {
  const lines: Array<typeof named> = [];
  for (const target of named) {
    const last = lines.at(-1);
    const lastLabel = last?.[0]?.label ?? "";
    const script = scriptLabels.has(target.label) && scriptLabels.has(lastLabel);
    // A risk acceptance proposal's reason reads on the risk's line.
    const proposal = target.label === "Reason" && lastLabel === "Risk";
    if (last !== undefined && (script || proposal)) last.push(target);
    else lines.push([target]);
  }
  return lines;
}

/** "Access control policy, revision 3" */
function withNumber(title: string, word: string, number: number | null): string {
  return number === null ? title : `${title}, ${word} ${number}`;
}

/** The ID of a pinned check revision: the check is named, and the revision fingerprint is not shown in the body. */
const REVISION_FINGERPRINT = /^sha256:[0-9a-f]{64}$/;

/**
 * Targets the server could not name, still shown by ID; the revision and version numbers that
 * belong to a named control, policy or document are part of its name.
 */
function idTargets(event: ActivityEvent) {
  const named = new Set<string>();
  if (event.auditEngagementTitle !== null) named.add("auditEngagementId");
  if (event.checkTitle !== null) named.add("checkId");
  if (event.externalFindingTitle !== null) named.add("externalFindingId");
  if (event.controlTitle !== null) { named.add("controlId"); named.add("controlRevision"); }
  if (event.policyTitle !== null) { named.add("policyId"); named.add("policyRevision"); }
  if (event.documentTitle !== null) { named.add("documentId"); named.add("documentVersion"); }
  if (event.statementTitle !== null) named.add("applicabilityStatementId");
  return targets.flatMap(([label, field]): Array<{ field: string; label: string; value: string }> => {
    const value = event[field];
    if (value === null || named.has(field)) return [];
    if (field === "auditItemId" && changeRecordEvents.has(event.kind)) return [];
    if (field === "auditItemId" && reviewerEventKinds.has(event.kind)) return [];
    if (field === "auditItemId" && vendorReadEventLabels.has(event.kind)) return [];
    if (field === "auditItemId" && event.kind === rosterDecision) return [];
    if (field === "auditItemId" && checkExceptionEventLabels.has(event.kind)) return [];
    if (field === "auditItemId" && riskAcceptanceEventLabels.has(event.kind)) return [];
    if (field === "auditItemId" && REVISION_FINGERPRINT.test(String(value))) return [];
    return [{ field, label, value: String(value) }];
  });
}

/** The rule that let the member decide a check exception. */
function exceptionDecisionRule({ decidedAs, singleOperator }: ExceptionDecisionDetail): string {
  if (singleOperator) return NO_INDEPENDENT_APPROVER;
  return decidedAs === "reviewer" ? "External reviewer" : "Independent approver";
}

/** The rule an approver's decision on a risk acceptance was made under. */
function riskDecisionRule(kind: string, singleOperator: boolean): string {
  return kind === "risk_acceptance_approved" && singleOperator ? NO_INDEPENDENT_APPROVER : "Independent approver";
}

/** The person an event names: by name when the server sent one, else its member ID, which `people` reads as "Unknown member". */
function eventPerson(person: ActivityEvent["member"], memberId: string) {
  return person ?? memberId;
}

/**
 * A due date change in three layers (DESIGN.md pattern 17: actor, action sentence, the record, then the details): who changed
 * which request, one supporting line with when, the old and the new date and the control, then the reason in body text.
 */
function DueDateChangeRow({ event, people }: { event: ActivityEvent; people: ReturnType<typeof useMemberPeople> }) {
  const actor = eventPerson(event.member, event.memberId);
  const facts = [
    <CheckTimestamp key="time" value={event.recordedAt} />,
    event.previousDueOn !== null && event.dueOn !== null
      ? <span key="due">Due <DateText value={event.previousDueOn} />, now <DateText value={event.dueOn} /></span>
      : null,
    event.controlTitle !== null ? <bdi key="control">{withNumber(event.controlTitle, "revision", event.controlRevision)}</bdi> : null,
  ].filter((fact) => fact !== null);
  return (
    <ListItem
      label={(
        <HStack gap={2} wrap="wrap" vAlign="center">
          {people(actor)}
          <Text weight="semibold">{labels.get(dueDateChanged)}</Text>
          {event.evidenceRequestPrompt !== null && <Text><bdi>{event.evidenceRequestPrompt}</bdi></Text>}
        </HStack>
      )}
      description={(
        <VStack gap={1}>
          <Text type="supporting">
            {facts.flatMap((fact, index) => (index === 0 ? [fact] : [" · ", fact]))}
          </Text>
          {event.dueChangeReason !== null && <WrittenText as="p"><bdi>{event.dueChangeReason}</bdi></WrittenText>}
        </VStack>
      )}
    />
  );
}

/**
 * One event as a sentence that starts with who did it: the operator who changed a membership,
 * otherwise the recorded member. A membership change also names the member it changed, and an
 * example role switch names the member whose session it ended.
 */
function ActivityRow({ event, people }: { event: ActivityEvent; people: ReturnType<typeof useMemberPeople> }) {
  const actor = event.actorMemberId !== null
    ? eventPerson(event.actor, event.actorMemberId)
    : eventPerson(event.member, event.memberId);
  const ids = idTargets(event);
  return (
    <ListItem
      label={(
        <HStack gap={2} wrap="wrap" vAlign="center">
          {people(actor)}
          <Text weight="semibold">{labels.get(event.kind) ?? "Recorded activity"}</Text>
        </HStack>
      )}
      description={(
        <VStack gap={1}>
          <HStack gap={3} wrap="wrap" vAlign="center">
            {event.exceptionDecision !== null ? (
              <Text type="supporting" hasTabularNumbers>
                <CheckTimestamp value={event.recordedAt} /> · Proposed by <bdi>{personInSentence(event.exceptionDecision.proposedBy)}</bdi>
                {" · "}{exceptionDecisionRule(event.exceptionDecision)}
              </Text>
            ) : event.riskAcceptance !== null ? (
              <Text type="supporting" hasTabularNumbers>
                <CheckTimestamp value={event.recordedAt} />
                {event.kind !== "risk_acceptance_proposed" && (
                  <> · Proposed by <bdi>{personInSentence(event.riskAcceptance.proposedBy)}</bdi>
                    {" · "}{riskDecisionRule(event.kind, event.riskAcceptance.singleOperator)}</>
                )}
                {event.kind === "risk_acceptance_proposed" && (
                  <> · Requested review on <DateText value={event.riskAcceptance.reviewOn} /></>
                )}
                {event.kind === "risk_acceptance_approved" && (
                  <> · Review on <DateText value={event.riskAcceptance.reviewOn} /></>
                )}
              </Text>
            ) : <Text type="supporting"><CheckTimestamp value={event.recordedAt} /></Text>}
            {event.actorMemberId !== null && (
              <HStack gap={1} vAlign="center"><Text type="supporting">Member</Text>{people(eventPerson(event.member, event.memberId))}</HStack>
            )}
            {event.previousMemberId !== null && (
              <HStack gap={1} vAlign="center">
                <Text type="supporting">Switched from</Text>
                {people(eventPerson(event.previousMember, event.previousMemberId))}
              </HStack>
            )}
            {event.auditItemId !== null && reviewerEventKinds.has(event.kind) && (
              <HStack gap={1} vAlign="center" className="oc-person">
                <Text type="supporting">Reviewer</Text>
                {people(eventPerson(event.reviewer, event.auditItemId))}
              </HStack>
            )}
          </HStack>
          <SettingChange event={event} />
          {targetLines(namedTargets(event)).map((line) => line.length === 1
            ? <ActivityText key={line[0]!.label} label={line[0]!.label} value={line[0]!.value} />
            : (
              <Text type="supporting" key={line.map(({ label }) => label).join()}>
                {line.map(({ label, value }, index) => (
                  <span key={label}>{index > 0 && " · "}{label}: <bdi>{value}</bdi></span>
                ))}
              </Text>
            ))}
          {event.githubRepositoryName !== null && (
            <Text type="supporting">Repository: <Code size="inherit" style={{ overflowWrap: "anywhere" }}><bdi>{event.githubRepositoryName}</bdi></Code></Text>
          )}
          {ids.length > 0 && (
            <HStack gap={3} wrap="wrap">
              {ids.map(({ field, label, value }) => numbered.has(field)
                ? <ActivityText key={field} label={label} value={value} />
                : <ActivityId key={field} label={label} value={value} />)}
            </HStack>
          )}
          {event.accessEndsOn !== null && (
            <Text type="supporting">
              {isOpenEnded(event.accessEndsOn) ? NO_END_DATE : <>Access until <DateText value={event.accessEndsOn} /></>}
            </Text>
          )}
          {event.accessChangeReason !== null && <ActivityText label="Reason" value={event.accessChangeReason} />}
        </VStack>
      )}
    />
  );
}

export default function WorkspaceActivity({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, loadOlder, retry } = useWorkspaceActivity(access, onAccessChange);
  const people = useMemberPeople(access);
  if (state.kind === "loading") return <WorkspacePending view="activity" />;
  if (state.kind === "unavailable") {
    return (
      <EmptyState
        title="Activity unavailable"
        description="Could not confirm access to activity in this workspace."
        headingLevel={2}
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load activity" endContent={<Button label="Retry" onClick={retry} />} />;
  }
  if (state.kind !== "ready") return null;
  if (!state.events.length) {
    return <EmptyState title="No activity yet" description="Recorded workspace events will appear here." headingLevel={2} />;
  }

  return (
    <VStack as="section" aria-label="Recorded workspace activity" gap={3}>
      <List aria-label="Activity events" hasDividers>
        {state.events.map((event) => event.kind === dueDateChanged
          ? <DueDateChangeRow key={event.id} event={event} people={people} />
          : <ActivityRow key={event.id} event={event} people={people} />)}
      </List>
      {state.paging === "error" && <Banner status="error" role="alert" title="Could not load older activity." />}
      {state.nextBefore !== null && (
        <VStack hAlign="start">
          <Button
            label={state.paging === "error" ? "Retry" : "Load older activity"}
            variant="secondary"
            isLoading={state.paging === "loading"}
            style={{ minHeight: "var(--spacing-11)" }}
            onClick={() => void loadOlder()}
          />
        </VStack>
      )}
    </VStack>
  );
}
